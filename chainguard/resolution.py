"""Opt-in, isolated Python dependency resolution for an immutable source snapshot.

Only a sanitized registry-only requirements input is mounted into uv. No project
files, build execution, credentials, Docker socket or package installation.
The resolved inventory is a candidate, never committed dependency evidence.
"""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import os
import re
import subprocess
import tempfile
import tomllib
import uuid

from .external import IMAGE, _run, run_all
from .model import ScanStatus, Severity

MAX_DECLARATIONS = 100
MAX_PINS = 500
PYTHON_VERSION = "3.11"
TARGET = "CPython 3.11.0 / Linux x86_64"
PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}==[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}")


class ResolutionError(ValueError):
    pass


def configured_image():
    image = os.environ.get("CG_PYTHON_RESOLVER_IMAGE", "")
    return image if IMAGE.fullmatch(image) else None


def declarations(root: Path):
    """Select one ordinary PEP 621 project at root or GitHub archive wrapper."""
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    from packaging.markers import default_environment
    candidates = [p for p in root.rglob("pyproject.toml") if p.is_file() and not p.is_symlink()]
    # Do not silently skip another project in a monorepo or nested source tree.
    if len(candidates) != 1 or len(candidates[0].relative_to(root).parts) > 2:
        raise ResolutionError("single_python_project_required")
    manifest = candidates[0]
    if manifest.stat().st_size > 128 * 1024:
        raise ResolutionError("manifest_limit")
    try:
        data = tomllib.loads(manifest.read_text("utf-8"))
        project = data.get("project")
        if not isinstance(project, dict) or "dependencies" in project.get("dynamic", []):
            raise ResolutionError("unsupported_python_manifest")
        tool = data.get("tool", {})
        if not isinstance(tool, dict):
            raise ResolutionError("unsupported_python_manifest")
        uv = tool.get("uv", {})
        poetry = tool.get("poetry", {})
        if (not isinstance(uv, dict) or not isinstance(poetry, dict)
            or any(key in uv for key in ("sources", "index", "indexes", "workspace", "override-dependencies", "constraint-dependencies"))
            or "source" in poetry):
            raise ResolutionError("custom_dependency_sources")
        if "requires-python" in project and not SpecifierSet(project["requires-python"]).contains(PYTHON_VERSION):
            raise ResolutionError("python_target_mismatch")
        deps = project.get("dependencies")
        if not isinstance(deps, list) or not 1 <= len(deps) <= MAX_DECLARATIONS:
            raise ResolutionError("no_supported_runtime_dependencies")
        # Select markers for the declared assessment target; do not inherit the
        # operator's actual Python release or operating system.
        markers = default_environment()
        markers.update(python_version=PYTHON_VERSION, python_full_version=PYTHON_VERSION+".0",
                       implementation_name="cpython", implementation_version=PYTHON_VERSION+".0",
                       platform_python_implementation="CPython", sys_platform="linux",
                       platform_system="Linux", platform_machine="x86_64", os_name="posix",
                       platform_release="", platform_version="", extra="")
        active = []
        for value in deps:
            if not isinstance(value, str) or not 1 <= len(value) <= 512 or any(ord(c)<32 for c in value):
                raise ResolutionError("unsupported_python_requirement")
            req = Requirement(value)
            if req.url or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", req.name):
                raise ResolutionError("custom_dependency_sources")
            if req.marker is None or req.marker.evaluate(markers):
                # Markers were evaluated against the fixed target; preserve extras and
                # all version constraints but never forward a repo-supplied URL or option.
                active.append(req)
        if not active:
            raise ResolutionError("no_supported_runtime_dependencies")
        lines = [r.name + ("["+",".join(sorted(r.extras))+"]" if r.extras else "") + str(r.specifier)
                 for r in active]
        optional = project.get("optional-dependencies", {})
        return manifest.relative_to(root).as_posix(), active, lines, len(optional) if isinstance(optional,dict) else 0
    except ResolutionError:
        raise
    except (ValueError, TypeError, UnicodeError, OSError, AttributeError):
        raise ResolutionError("unsupported_python_manifest") from None


def validate_pins(output: bytes, requirements=None) -> str:
    """Strictly validate the package-manager output before scanning or returning it."""
    from packaging.utils import canonicalize_name
    from packaging.version import Version
    try:
        if len(output) > 128 * 1024:
            raise ResolutionError("pin_limit")
        lines = [line.strip() for line in output.decode("utf-8").splitlines() if line.strip()]
        if not 1 <= len(lines) <= MAX_PINS:
            raise ResolutionError("pin_limit")
        packages = {}
        for line in lines:
            if not PIN.fullmatch(line):
                raise ResolutionError("unsupported_resolver_output")
            name, version = line.split("==",1)
            name = canonicalize_name(name)
            parsed = Version(version)
            if name in packages:
                raise ResolutionError("unsupported_resolver_output")
            packages[name] = str(parsed)
        for req in requirements or []:
            version = packages.get(canonicalize_name(req.name))
            if version is None or not req.specifier.contains(version, prereleases=True):
                raise ResolutionError("resolver_constraint_mismatch")
        return "".join(f"{n}=={v}\n" for n,v in sorted(packages.items()))
    except ResolutionError:
        raise
    except (ValueError, UnicodeError, TypeError):
        raise ResolutionError("unsupported_resolver_output") from None


def resolver_command(image, source, name):
    if not IMAGE.fullmatch(image) or "," in str(source):
        raise ResolutionError("resolver_not_configured")
    return ["docker","run","--rm","--name",name,"--pull=never","--network=bridge",
            "--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
            "--pids-limit=64","--memory=768m","--cpus=1","--user=65534:65534",
            "--tmpfs=/tmp:rw,noexec,nosuid,size=256m","-e","HOME=/tmp",
            "--mount",f"type=bind,src={source},dst=/input,readonly","--workdir=/tmp",
            "--entrypoint","uv",image,"--no-config","--no-python-downloads","pip","compile",
            "/input/requirements.in","--no-build","--only-binary=:all:","--no-sources","--no-cache",
            "--default-index=https://pypi.org/simple","--python-version="+PYTHON_VERSION+".0",
            "--python-platform=x86_64-unknown-linux-gnu","--no-header","--no-annotate","--color=never"]


def resolve(root: Path, *, runner=_run, scanner=run_all) -> dict:
    """Fetch only registry package metadata, scan a separate derived pin inventory."""
    image = configured_image()
    base = {"state":"unavailable","target":TARGET,"ecosystem":"python",
            "provenance":"generated_candidate","registry":"https://pypi.org/simple",
            "committed":False}
    if image is None:
        return {**base,"diagnostic":"resolver_not_configured"}
    name = "cg-resolve-"+uuid.uuid4().hex
    launched = False
    try:
        manifest, requirements, lines, optional = declarations(root)
        base.update(manifest=manifest, direct_requirements=len(lines),
                    optional_groups_excluded=optional, resolver_image=image)
        with tempfile.TemporaryDirectory(prefix="cg-resolve-") as directory:
            parent = Path(directory)
            input_dir = parent/"input"; input_dir.mkdir(mode=0o755)
            path = input_dir/"requirements.in"
            path.write_text("\n".join(lines)+"\n",encoding="utf-8")
            input_dir.chmod(0o755);path.chmod(0o644)
            args = resolver_command(image,input_dir,name)
            launched = True
            code, output, _ = runner(args,120)
            if code != 0:
                raise ResolutionError("resolution_failed")
            pins = validate_pins(output,requirements)
            # Never write synthetic files into the original source snapshot.
            inventory=parent/"inventory";inventory.mkdir(mode=0o755)
            file=inventory/"requirements.txt";file.write_text(pins,encoding="utf-8")
            inventory.chmod(0o755);file.chmod(0o644)
            reports=scanner(inventory,scanners=("trivy",),include_inventory=True)
            if len(reports)!=1 or reports[0].scanner!="trivy":
                raise ResolutionError("candidate_scan_failed")
            report=reports[0]
            count=len(pins.splitlines())
            try:
                observed=validate_pins("".join(f"{n}=={v}\n" for n,v in report.package_inventory).encode())
            except ResolutionError:
                observed=None
            complete=report.status==ScanStatus.COMPLETE and report.packages==count and observed==pins
            # A generated inventory with unaccounted packages must not look clean.
            findings=[asdict(f) for f in report.findings]
            if len(findings)>500:
                raise ResolutionError("candidate_evidence_limit")
            return {**base,"state":"scanned" if complete else "scan_incomplete",
                    "diagnostic":None if complete else "candidate_scan_failed",
                    "pins":pins,"pins_sha256":sha256(pins.encode()).hexdigest(),
                    "resolved_packages":count,"scanned_packages":report.packages or 0,
                    "findings":findings,
                    "blocking_findings":sum(f.severity in (Severity.HIGH,Severity.CRITICAL,Severity.UNKNOWN) for f in report.findings)}
    except ResolutionError as exc:
        return {**base,"state":"unavailable","diagnostic":str(exc)}
    except (TimeoutError, subprocess.TimeoutExpired):
        return {**base,"diagnostic":"resolution_timeout"}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {**base,"diagnostic":"resolution_failed"}
    finally:
        if launched:
            try:subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,timeout=10,check=False)
            except (OSError,subprocess.SubprocessError):pass
