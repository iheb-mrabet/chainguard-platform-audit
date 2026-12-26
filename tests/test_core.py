import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from chainguard.adapters import ReportError, load_report
from chainguard.cli import main
from chainguard.detect import detect
from chainguard.model import Finding, ScanEvidence, ScanStatus, Severity
from chainguard.policy import evaluate

BASE = Path(__file__).resolve().parents[1]
FIXTURES = BASE / "tests" / "data" / "reports"


def clean():
    return [load_report(name, FIXTURES / f"{name}-clean.json")
            for name in ("gitleaks", "semgrep", "trivy")]


class DetectionTests(unittest.TestCase):
    def test_source_manifests(self):
        self.assertEqual(detect(BASE / "tests" / "data" / "source-manifests"), ("container", "python"))

    def test_polyglot_and_ignored_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("package.json", "package.xml", "CMakeLists.txt", "main.tf"):
                (root / name).touch()
            (root / "node_modules").mkdir()
            (root / "node_modules" / "requirements.txt").touch()
            self.assertEqual(detect(root), ("cpp", "javascript", "python", "ros", "terraform"))

    def test_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            (Path(outside) / "requirements.txt").touch()
            (root / "external").symlink_to(outside, target_is_directory=True)
            (root / "package.json").symlink_to(Path(outside) / "requirements.txt")
            self.assertEqual(detect(root), ())

    def test_invalid_repo(self):
        with self.assertRaises(ValueError):
            detect(BASE / "not-present")

    def test_inventory_bound(self):
        with patch("chainguard.detect.MAX_ENTRIES", 0):
            with self.assertRaises(ValueError):
                detect(BASE / "tests" / "data" / "source-manifests")


class AdapterTests(unittest.TestCase):
    def report(self, scanner, value):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(value))
            return load_report(scanner, path)

    def test_clean_reports(self):
        self.assertTrue(all(not report.findings for report in clean()))

    def test_semgrep_severity(self):
        result = load_report("semgrep", FIXTURES / "semgrep-high.json")
        self.assertEqual(result.findings[0].severity, Severity.HIGH)

    def test_trivy_severity(self):
        result = load_report("trivy", FIXTURES / "trivy-high.json")
        self.assertEqual(result.findings[0].severity, Severity.HIGH)

    def test_secret_does_not_leave_adapter(self):
        result = self.report("gitleaks", [{"RuleID": "secret", "Secret": "sensitive-value",
                                          "Match": "also-sensitive", "File": "private-file"}])
        self.assertEqual(result.findings[0].category, "secret")
        self.assertNotIn("sensitive", repr(result))
        self.assertNotIn("private-file", repr(result))

    def test_scanner_locations_and_package_remediation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            root.mkdir()
            (root / "requirements.txt").write_text("sample==1.0\n")
            (root / "app.py").write_text("print(1)\n")
            report = Path(tmp) / "report.json"
            report.write_text(json.dumps({"SchemaVersion": 2, "Results": [{
                "Target": "/src/requirements.txt", "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-TEST", "Severity": "HIGH", "PkgName": "sample",
                    "InstalledVersion": "1.0", "FixedVersion": "1.1", "Description": "private text"}]}]}))
            finding = load_report("trivy", report, root).findings[0]
            self.assertEqual((finding.file, finding.package, finding.installed_version, finding.fixed_version),
                             ("requirements.txt", "sample", "1.0", "1.1"))
            self.assertNotIn("private text", repr(finding))
            report.write_text(json.dumps({"results": [{"check_id": "test", "path": "/src/app.py",
                "start": {"line": 1}, "extra": {"severity": "ERROR", "lines": "private text"}}], "errors": []}))
            finding = load_report("semgrep", report, root).findings[0]
            self.assertEqual((finding.file, finding.line), ("app.py", 1))
            self.assertNotIn("private text", repr(finding))

    def test_secret_location_is_bounded_to_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            root.mkdir()
            (Path(tmp) / "outside.txt").touch()
            (root / "inside.txt").touch()
            (root / "link.txt").symlink_to(Path(tmp) / "outside.txt")
            report = Path(tmp) / "report.json"
            for path, expected in [("/src/inside.txt", "inside.txt"), ("/src/../outside.txt", None),
                                   (str(Path(tmp) / "outside.txt"), None), ("/src/link.txt", None)]:
                report.write_text(json.dumps([{"RuleID": "test", "File": path,
                                               "StartLine": 1, "Secret": "sensitive marker"}]))
                finding = load_report("gitleaks", report, root).findings[0]
                self.assertEqual(finding.file, expected)
                self.assertNotIn("sensitive marker", repr(finding))

    def test_semgrep_errors(self):
        with self.assertRaises(ReportError):
            self.report("semgrep", {"results": [], "errors": [{"message": "failed"}]})

    def test_semgrep_requires_expected_fields(self):
        with self.assertRaises(ReportError):
            self.report("semgrep", {"results": []})

    def test_trivy_schema_mismatch(self):
        with self.assertRaises(ReportError):
            self.report("trivy", {"SchemaVersion": 1, "Results": []})

    def test_trivy_empty_filesystem_report_remains_incomplete_across_stacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"source";root.mkdir()
            for name in ("package.json","pyproject.toml","package.xml","CMakeLists.txt","Cargo.toml","pom.xml"):
                (root/name).touch()
            report=Path(tmp)/"report.json"
            body={"SchemaVersion":2,"ArtifactName":"/src","ArtifactType":"filesystem"}
            report.write_text(json.dumps(body))
            self.assertEqual(load_report("trivy",report,root,integrated=True).manifest_families,
                             ("javascript","jvm","native","python","ros","rust"))
            self.assertEqual(load_report("trivy",report,root,integrated=True).status,ScanStatus.INCOMPLETE)
            # Missing Results is not accepted for an arbitrary imported report.
            with self.assertRaises(ReportError):
                load_report("trivy",report)
            # Non-empty inventory is accepted, even when there are no CVEs.
            body["Results"]=[{"Class":"lang-pkgs","Type":"pip","Target":"requirements.txt",
                                "Packages":[{"Name":"sample","Version":"1.0"}]}]
            report.write_text(json.dumps(body))
            result=load_report("trivy",report,root,integrated=True)
            self.assertEqual((result.status,result.package_targets,result.packages),
                             (ScanStatus.COMPLETE,1,1))
            body["ArtifactName"]="/different"
            report.write_text(json.dumps(body))
            with self.assertRaises(ReportError):
                load_report("trivy",report,root,integrated=True)

    def test_integrated_trivy_public_advisories_and_exact_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"source";root.mkdir();(root/"requirements.txt").write_text("example==1.0\n")
            report=Path(tmp)/"report.json"
            body={"SchemaVersion":2,"ArtifactName":"/src","ArtifactType":"filesystem","Results":[{
                "Type":"pip","Target":"requirements.txt","Packages":[{"Name":"example","Version":"1.0"}],
                "Vulnerabilities":[{"VulnerabilityID":"CVE-2000-0001","Severity":"HIGH","PkgName":"example",
                 "InstalledVersion":"1.0","FixedVersion":"2.0","Title":"Example advisory","Description":"Detailed advisory"}]}]}
            report.write_text(json.dumps(body))
            evidence=load_report("trivy",report,root,integrated=True,include_inventory=True)
            self.assertEqual(evidence.package_inventory,(("example","1.0"),))
            self.assertEqual(evidence.findings[0].advisory_title,"Example advisory")
            self.assertEqual(evidence.findings[0].advisory_description,"Detailed advisory")
            self.assertIsNone(load_report("trivy",report,root).findings[0].advisory_title)
            self.assertEqual(load_report("trivy",report,root,integrated=True).package_inventory,())

    def test_trivy_null_results_are_not_an_empty_successful_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"source";root.mkdir()
            report=Path(tmp)/"report.json"
            report.write_text(json.dumps({"SchemaVersion":2,"ArtifactName":"/src",
                                         "ArtifactType":"filesystem","Results":None}))
            with self.assertRaises(ReportError):
                load_report("trivy",report,root,integrated=True)

    def test_unsupported_trivy_categories(self):
        with self.assertRaises(ReportError):
            self.report("trivy", {"SchemaVersion": 2, "Results": [{"Secrets": [{"id": "test"}]}]})

    def test_malformed_gitleaks(self):
        with self.assertRaises(ReportError):
            self.report("gitleaks", {"results": []})

    def test_invalid_identifier(self):
        with self.assertRaises(ReportError):
            self.report("gitleaks", [{"RuleID": "contains raw text"}])

    def test_unknown_severity(self):
        result = self.report("semgrep", {"errors": [], "results": [
            {"check_id": "test", "extra": {"severity": "UNEXPECTED"}}]})
        self.assertEqual(result.findings[0].severity, Severity.UNKNOWN)

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{")
            with self.assertRaises(ReportError):
                load_report("trivy", path)

    def test_report_size_limit(self):
        with patch("chainguard.adapters.MAX_REPORT_BYTES", 1):
            with self.assertRaises(ReportError):
                load_report("gitleaks", FIXTURES / "gitleaks-clean.json")

    def test_no_symlink_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "report.json"
            link.symlink_to(FIXTURES / "gitleaks-clean.json")
            with self.assertRaises(ReportError):
                load_report("gitleaks", link)


class PolicyTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(evaluate("production", clean()).outcome, "ALLOW")

    def test_missing(self):
        result = evaluate("production", clean()[:-1])
        self.assertEqual(result.outcome, "DENY")
        self.assertIn("required scanner missing: trivy", result.reasons)

    def test_duplicate(self):
        reports = clean()
        self.assertEqual(evaluate("production", reports + [reports[0]]).outcome, "DENY")

    def test_error(self):
        reports = clean()[:-1] + [ScanEvidence("trivy", ScanStatus.ERROR)]
        self.assertEqual(evaluate("development", reports).outcome, "DENY")

    def test_secret_blocks_both_environments(self):
        reports = [load_report("gitleaks", FIXTURES / "gitleaks-secret.json")] + clean()[1:]
        for env in ("development", "production"):
            self.assertEqual(evaluate(env, reports).outcome, "DENY")

    def test_environment_aware_high(self):
        reports = clean()[:-1] + [load_report("trivy", FIXTURES / "trivy-high.json")]
        self.assertEqual(evaluate("development", reports).outcome, "ALLOW")
        self.assertEqual(evaluate("production", reports).outcome, "DENY")

    def test_unknown_blocks_both(self):
        reports = clean()[:-1] + [ScanEvidence("trivy", ScanStatus.COMPLETE,
            (Finding("trivy", "test", Severity.UNKNOWN, "dependency"),))]
        self.assertEqual(evaluate("development", reports).outcome, "DENY")

    def test_critical_blocks_both(self):
        reports = clean()[:-1] + [ScanEvidence("trivy", ScanStatus.COMPLETE,
            (Finding("trivy", "test", Severity.CRITICAL, "dependency"),))]
        self.assertEqual(evaluate("development", reports).outcome, "DENY")

    def test_source_mismatch(self):
        reports = clean()[:-1] + [ScanEvidence("trivy", ScanStatus.COMPLETE,
            (Finding("semgrep", "test", Severity.LOW, "code"),))]
        self.assertEqual(evaluate("development", reports).outcome, "DENY")

    def test_invalid_environment(self):
        with self.assertRaises(ValueError):
            evaluate("staging", clean())

    def test_stable_decision(self):
        reports = clean()
        self.assertEqual(evaluate("production", reports), evaluate("production", reversed(reports)))


class CLITests(unittest.TestCase):
    def invoke(self, args):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            code = main(args)
        return code, json.loads(stdout.getvalue())

    def test_allow_exit_code(self):
        args = ["evaluate", "--environment", "production"]
        for scanner in ("gitleaks", "semgrep", "trivy"):
            args.extend(["--" + scanner, str(FIXTURES / f"{scanner}-clean.json")])
        code, result = self.invoke(args)
        self.assertEqual((code, result["outcome"]), (0, "ALLOW"))

    def test_missing_exit_code(self):
        code, result = self.invoke(["evaluate", "--environment", "production"])
        self.assertEqual((code, result["outcome"]), (1, "DENY"))

    def test_malformed_no_leak(self):
        args = ["evaluate", "--environment", "production", "--gitleaks", "/missing/private.json"]
        code, result = self.invoke(args)
        self.assertEqual(code, 1)
        self.assertNotIn("private.json", str(result))
        self.assertIn("scanner incomplete: gitleaks", result["reasons"])


if __name__ == "__main__":
    unittest.main()
