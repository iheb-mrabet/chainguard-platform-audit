"""Comparison evidence must distinguish missing measurements from negative results."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from scripts.sast_benchmark import external_report, run


class SastBenchmarkTests(TestCase):
    def test_baseline_and_safe_controls(self):
        rows = {row["case"]: row for row in run()["cases"]}
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows["direct-unsafe"]["baseline"], {"outcome": "DENY", "sql_reported": True})
        for case in ("direct-safe", "class-safe", "cross-file-safe"):
            self.assertFalse(rows[case]["expected_sql_flaw"])
            self.assertEqual(rows[case]["baseline"], {"outcome": "ALLOW", "sql_reported": False})
        for row in rows.values():
            self.assertEqual(row["codeql"], {"state": "not_measured"})
            self.assertTrue(all(len(value) == 64 for value in row["source_sha256"].values()))

    def test_import_never_confuses_unmeasured_and_negative(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "case.sarif"
            self.assertEqual(external_report(path), {"state": "not_measured"})
            record = {"tool": {"driver": {"name": "CodeQL", "version": "fixture",
                                         "rules": [{"id": "py/sql-injection"}]}},
                      "results": []}
            report = {"version": "2.1.0", "runs": [record]}
            path.write_text(json.dumps(report))
            imported = external_report(path)
            self.assertEqual(imported["state"], "operator_supplied")
            self.assertFalse(imported["sql_reported"])
            record["results"].append({"ruleId": "py/sql-injection"})
            path.write_text(json.dumps(report))
            self.assertTrue(external_report(path)["sql_reported"])
            record["tool"]["driver"]["rules"] = []
            path.write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                external_report(path)
            record["tool"]["driver"]["rules"] = [{"id": "py/sql-injection"}]
            record["invocations"] = [{"executionSuccessful": False}]
            path.write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                external_report(path)
