#!/usr/bin/env python3
"""Fail-closed image assessment. A passing candidate is not deployment authority."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import tarfile

SCHEMA = "chainguard.image-assessment.v1"
POLICY = "production-image-v1"
SCANNER = "trivy-0.77.0"
SCANNER_SHA256 = "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
SHA = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
BASE = re.compile(r"(?:docker.io/library/)?python@sha256:[a-f0-9]{64}")
EXPECTED_PYTHON = {"fastapi", "uvicorn", "pyjwt", "cryptography"}
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAX_JSON = 64 * 1024 * 1024
MAX_IMAGE = 750 * 1024 * 1024
ARTIFACT_FILES = ("image.tar", "trivy.json", "sbom.cdx.json", "db-metadata.json", "build.json")


class GateError(ValueError):
    """Invalid or insufficient evidence."""


def require(condition, reason):
    if not condition:
        raise GateError(reason)


def utcnow():
    return datetime.now(timezone.utc)


def timestamp(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.tzinfo is not None, "timestamp missing timezone")
    return dt.astimezone(timezone.utc)


def checked_file(path, limit):
    require(path.is_file() and not path.is_symlink(), "missing or unsafe evidence file")
    require(0 < path.stat().st_size <= limit, "empty or oversized evidence file")
    return path


def read_json(path):
    value = json.loads(checked_file(path, MAX_JSON).read_bytes())
    require(isinstance(value, dict), "expected JSON object")
    return value


def file_digest(path, limit=MAX_JSON):
    with checked_file(path, limit).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def json_bytes(value):
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n"


def inspect_archive(path, build, variant="legacy"):
    """Read Docker save metadata without extracting or executing the archive."""
    checked_file(path, MAX_IMAGE)
    with tarfile.open(path, "r:") as archive:
        members = {}
        for member in archive:
            require(len(members) < 10000 and member.name not in members, "invalid image archive members")
            parts = Path(member.name).parts
            require(not member.name.startswith("/") and ".." not in parts, "unsafe image archive path")
            require(member.isfile() or member.isdir(), "unsupported image archive entry")
            members[member.name] = member

        def read_member(name, limit):
            member = members.get(name)
            require(member is not None and member.isfile() and 0 < member.size <= limit,
                    "invalid image metadata member")
            with archive.extractfile(member) as stream:
                return stream.read(limit + 1)

        manifest = json.loads(read_member("manifest.json", 1024 * 1024))
        require(isinstance(manifest, list) and len(manifest) == 1, "archive must contain exactly one image")
        entry = manifest[0]
        config_bytes = read_member(entry["Config"], 4 * 1024 * 1024)
        image_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        config = json.loads(config_bytes)
        # Docker 29 containerd image IDs may be manifest/index digests rather than config digests.
        # Compare daemon-observed uncompressed layer identities to bind the saved config to the build.
        diff_ids = (config.get("rootfs") or {}).get("diff_ids")
        require(diff_ids == build["rootfs_diff_ids"], "archive layer identity does not match build")
        require(config.get("os") == "linux" and config.get("architecture") == "amd64",
                "unexpected image platform")
        runtime = config.get("config") or {}
        labels = runtime.get("Labels") or {}
        require(labels.get("org.opencontainers.image.revision") == build["commit"]
                and labels.get("org.opencontainers.image.source") == "https://github.com/" + build["repository"],
                "source labels do not match build")
        require(runtime.get("User") == "10001:10001", "unexpected runtime user")
        require(labels.get("org.chainguard.variant", "legacy") == variant, "unexpected image variant")
        require(entry.get("RepoTags") == ["chainguard:" + build["commit"]], "unexpected image tag")
        layers = entry.get("Layers")
        require(isinstance(layers, list) and len(layers) == len(diff_ids) and all(isinstance(p, str) and p in members
                and members[p].isfile() and members[p].size > 0 for p in layers), "missing image layers")
    return image_id


def validate_build(build, repository, commit, run_id):
    require(REPO.fullmatch(repository) and COMMIT.fullmatch(commit) and run_id.isdecimal(),
            "invalid expected build identity")
    require(build.get("repository") == repository and build.get("commit") == commit
            and build.get("run_id") == run_id, "unexpected build identity")
    require(isinstance(build.get("daemon_image_id"), str) and re.fullmatch(r"sha256:[a-f0-9]{64}", build["daemon_image_id"]),
            "invalid daemon image ID")
    diff_ids = build.get("rootfs_diff_ids")
    require(isinstance(diff_ids, list) and diff_ids and all(isinstance(d, str) and
            re.fullmatch(r"sha256:[a-f0-9]{64}", d) for d in diff_ids), "invalid build layer inventory")
    require(isinstance(build.get("base_image"), str) and BASE.fullmatch(build["base_image"]),
            "base image not resolved to expected registry digest")
    require(build.get("scanner") == SCANNER and build.get("scanner_sha256") == SCANNER_SHA256,
            "unexpected scanner version or checksum")
    require(isinstance(build.get("database_sha256"), str) and SHA.fullmatch(build["database_sha256"]),
            "missing database checksum")


def validate_reports(report, sbom, db, image_id, now, variant="legacy"):
    expected_python = EXPECTED_PYTHON | ({"psycopg", "psycopg-binary"} if variant == "cloud" else set())
    require(report.get("SchemaVersion") == 2 and report.get("ArtifactType") == "container_image",
            "expected Trivy container image report")
    metadata = report.get("Metadata") or {}
    require(metadata.get("ImageID") == image_id, "Trivy image identity mismatch")
    os_info = metadata.get("OS") or {}
    require(os_info.get("Family") and os_info.get("Name") and not os_info.get("EOSL"),
            "missing or end-of-life OS coverage")
    updated = timestamp(db["UpdatedAt"])
    require(now - timedelta(hours=48) <= updated <= now + timedelta(minutes=5),
            "vulnerability database stale or future-dated")
    require(db.get("Version") == 2, "unexpected vulnerability database schema")
    results = report.get("Results")
    require(isinstance(results, list) and results, "missing scanner results")
    classes = set()
    python_packages = set()
    counts = dict.fromkeys(sorted(SEVERITIES), 0)
    blockers = set()
    remediation = {}
    for result in results:
        require(isinstance(result, dict), "malformed scanner result")
        group = result.get("Class")
        require(group in {"os-pkgs", "lang-pkgs"}, "unexpected scanner result class")
        packages = result.get("Packages")
        require(isinstance(packages, list) and packages, "package inventory missing")
        classes.add(group)
        for package in packages:
            require(isinstance(package, dict) and isinstance(package.get("Name"), str)
                    and package["Name"] and isinstance(package.get("Version"), str)
                    and package["Version"], "malformed package inventory")
            if group == "lang-pkgs":
                python_packages.add(package["Name"].lower())
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        require(isinstance(vulnerabilities, list), "malformed vulnerability list")
        for finding in vulnerabilities:
            require(isinstance(finding, dict) and isinstance(finding.get("VulnerabilityID"), str)
                    and re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", finding["VulnerabilityID"]), "malformed vulnerability")
            severity = finding.get("Severity")
            require(severity in SEVERITIES, "unrecognized vulnerability severity")
            counts[severity] += 1
            if severity in {"HIGH", "CRITICAL", "UNKNOWN"}:
                blockers.add(f"{severity}: {finding['VulnerabilityID']}")
                fields = {
                    "severity": severity, "id": finding["VulnerabilityID"],
                    "package": finding.get("PkgName", ""), "installed": finding.get("InstalledVersion", ""),
                    "fixed": finding.get("FixedVersion") or "",
                }
                require(all(isinstance(v, str) and len(v) <= 512 for v in fields.values()),
                        "invalid remediation data")
                remediation[tuple(fields.values())] = fields
    require(classes == {"os-pkgs", "lang-pkgs"} and expected_python <= {x.replace("_","-") for x in python_packages},
            "OS or expected application inventory incomplete")
    require(sbom.get("bomFormat") == "CycloneDX" and sbom.get("specVersion") in {"1.4", "1.5", "1.6", "1.7"},
            "expected CycloneDX SBOM")
    components = sbom.get("components")
    require(isinstance(components, list) and components, "SBOM component inventory missing")
    names = {c.get("name", "").lower() for c in components if isinstance(c, dict) and isinstance(c.get("name"), str)}
    require(expected_python <= {x.replace("_","-") for x in names}, "SBOM application inventory incomplete")
    return counts, sorted(blockers), list(remediation[k] for k in sorted(remediation)), updated.isoformat(), len(components)


def assess(directory, repository, commit, run_id, now=None, variant="legacy"):
    now = now or utcnow()
    result = {"schema": SCHEMA, "policy": POLICY, "repository": repository, "commit": commit,
              "run_id": run_id, "deployment_authorized": False, "outcome": "DENY"}
    try:
        # Hash all evidence before inspecting it, including the actual archived image.
        result["sha256"] = {name: file_digest(directory / name, MAX_IMAGE if name == "image.tar" else MAX_JSON)
                            for name in ARTIFACT_FILES}
        build = read_json(directory / "build.json")
        validate_build(build, repository, commit, run_id)
        require(variant in {"legacy","cloud"} and build.get("variant","legacy") == variant, "image build variant mismatch")
        if variant == "cloud": result["variant"] = variant
        image_id = inspect_archive(directory / "image.tar", build, variant)
        counts, blockers, remediation, updated, components = validate_reports(
            read_json(directory / "trivy.json"), read_json(directory / "sbom.cdx.json"),
            read_json(directory / "db-metadata.json"), image_id, now, variant)
        result.update(image_id=image_id, daemon_image_id=build["daemon_image_id"],
                      base_image=build["base_image"], scanner=SCANNER,
                      scanner_sha256=SCANNER_SHA256, db_updated_at=updated,
                      database_sha256=build["database_sha256"],
                      finding_counts=counts, sbom_components=components, reasons=blockers,
                      blocking_findings=remediation,
                      outcome="DENY" if blockers else "ALLOW")
    except (GateError, OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError, OverflowError) as exc:
        result["reasons"] = [str(exc) if isinstance(exc, GateError) else "missing or malformed image evidence"]
    return result


def verify_candidate(directory, repository, commit, run_id, now=None, variant="legacy"):
    """Recompute policy and every digest; never trust a stored ALLOW field alone."""
    recorded = read_json(directory / "image-assessment.json")
    computed = assess(directory, repository, commit, run_id, now, variant)
    require(computed["outcome"] == "ALLOW" and recorded == computed,
            "candidate rejected, stale, or evidence mismatch")
    return computed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--variant", choices=("legacy","cloud"), default="legacy")
    args = parser.parse_args()
    if args.verify:
        try:
            result = verify_candidate(args.directory, args.repository, args.commit, args.run_id, variant=args.variant)
        except (GateError, OSError, ValueError, TypeError):
            print("DENY: candidate verification failed")
            return 1
    else:
        result = assess(args.directory, args.repository, args.commit, args.run_id, variant=args.variant)
        (args.directory / "image-assessment.json").write_bytes(json_bytes(result))
    print("Image candidate:", result["outcome"])
    for reason in result.get("reasons", [])[:40]:
        print(reason)
    for finding in result.get("blocking_findings", [])[:100]:
        print(json.dumps(finding, ensure_ascii=True))
    print("Findings:", result.get("finding_counts", {}))
    return 0 if result["outcome"] == "ALLOW" else 1


if __name__ == "__main__":
    raise SystemExit(main())
