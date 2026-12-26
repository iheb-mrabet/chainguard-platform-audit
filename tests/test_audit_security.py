"""Regression cases for the independent source-gate audit."""
from io import BytesIO
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from chainguard.archive import ArchiveError
from chainguard.worker import scan_source
from chainguard.cloud.runtime_validation import runtime_passed,execute


def scan(files):
    out=BytesIO()
    with ZipFile(out,"w") as archive:
        for path,body in files.items():
            archive.writestr(path,body)
    return scan_source(out.getvalue(),"production","baseline")


class AuditRegression(TestCase):
    def assert_blocked(self,files,rule):
        result=scan(files)
        self.assertEqual(result["outcome"],"DENY")
        self.assertIn(rule,{f["rule"] for f in result["findings"]})
        return result

    def test_sql_interpolation(self):
        for query in ('cursor.execute(f"SELECT * FROM t WHERE id={data}")',
                      'cursor.execute("SELECT * FROM t WHERE id=%s" % data)',
                      'q = "SELECT * FROM t WHERE id={}".format(data)\ncursor.execute(q)',
                      'q = "SELECT * FROM t WHERE id=" + data\ncursor.execute(q)'):
            with self.subTest(query=query):
                self.assert_blocked({"app.py":query},"sql-injection")
        self.assertEqual(scan({"app.py":'cursor.execute("SELECT * FROM t WHERE id=?", (data,))'})["outcome"],"ALLOW")

    def test_alias_and_reflection(self):
        dangerous="ev"+"al"
        for source in (f"e = {dangerous}; e(data)",
                       f"from builtins import {dangerous} as e\ne(data)",
                       'import builtins as b\ngetattr(b,"e"+"val")(data)',
                       '__builtins__["e"+"val"](data)',
                       '__import__("builtins").' + dangerous + '(data)'):
            with self.subTest(source=source):
                self.assert_blocked({"app.py":source},"unsafe-call")
        self.assertEqual(scan({"app.py":"import ast\nvalue = ast.literal_" + dangerous + "(data)"})["outcome"],"ALLOW")

    def test_committed_build_dist_vendor(self):
        for directory in ("build","dist","vendor","node_modules",".venv"):
            result=self.assert_blocked({"app.py":"x=1",f"{directory}/app.py":"ev"+"al(input())",
                                       f"{directory}/settings.txt":'pass'+'word = "'+'audit'+'-secret-123456"'}, "unsafe-call")
            self.assertEqual(result["coverage"]["ignored_entries"],0)
            self.assertIn("hardcoded-credential",{f["rule"] for f in result["findings"]})
        with self.assertRaises(ArchiveError):
            scan({"app.py":"x=1",".git/config":"bad"})

    def test_js_regex_exec_and_xss(self):
        self.assertEqual(scan({"app.js":"const matches = /a/.exec(s);"})["outcome"],"ALLOW")
        self.assert_blocked({"app.js":"target.innerHTML = userInput;"},"dom-xss")
        self.assertEqual(scan({"app.js":"target.textContent = userInput;"})["outcome"],"ALLOW")

    def test_http_path_traversal(self):
        self.assert_blocked({"app.py":'filename = request.args["name"]\nopen(filename)'}, "path-traversal")
        self.assertEqual(scan({"app.py":'open("fixed.txt")'})["outcome"],"ALLOW")

    def test_go_and_unsupported_source(self):
        self.assertEqual(scan({"main.go":"package main\nfunc main() {}"})["outcome"],"ALLOW")
        self.assert_blocked({"main.go":'package main\nfunc main(){exec.Command("sh","-c",data)}'},"shell-exec")
        result=scan({"app.py":"x=1","main.rs":"fn main() {}"})
        self.assertEqual(result["outcome"],"DENY")
        self.assertEqual(result["coverage"]["unsupported_source_languages"],["rust"])
        result=scan({"app.py":"x=1","binary.py":b"\x00"})
        self.assertEqual(result["outcome"],"DENY")
        self.assertEqual(result["coverage"]["unreadable_source_files"],1)

    def test_no_test_no_approval(self):
        base={"language":"python","syntax":"passed","baseline_tests":"passed","candidate_tests":"passed","tests_executed":True}
        self.assertTrue(runtime_passed(base,"python"))
        for changes in ({"baseline_tests":"not_run"},{"candidate_tests":"not_run"},
                        {"tests_executed":False},{"candidate_tests":"failed"},{"baseline_tests":"failed"}):
            self.assertFalse(runtime_passed({**base,**changes},"python"))
        self.assertFalse(runtime_passed(None,"python"))

    def test_runtime_runner_consumes_full_result(self):
        with patch("chainguard.cloud.runtime_validation._run",return_value=(0,b"ok",b"")), patch("chainguard.cloud.runtime_validation.subprocess.run"):
            self.assertEqual(execute("fixture@sha256:"+"a"*64,Path("/tmp/source"),"python",["--version"]),"passed")
            self.assertEqual(execute("fixture@sha256:"+"a"*64,Path("/tmp/source"),"node",["--test"]),"failed")

    def test_semgrep_missing_targets_is_not_complete(self):
        import json
        from tempfile import TemporaryDirectory
        from chainguard.adapters import load_report
        from chainguard.external import command
        from chainguard.model import ScanStatus
        with TemporaryDirectory() as directory:
            root=Path(directory)/"source";root.mkdir()
            (root/"build").mkdir();(root/"build"/"app.py").write_text("x=1")
            (root/"main.py").write_text("x=2")
            report=Path(directory)/"report.json"
            args=command("semgrep","fixture@sha256:"+"a"*64,root,"fixture")
            self.assertIn("/src/build/app.py",args)
            self.assertIn("/src/main.py",args)
            for paths,status in ((["/src/main.py"],ScanStatus.INCOMPLETE),
                                 (["/src/main.py","/src/build/app.py"],ScanStatus.COMPLETE)):
                report.write_text(json.dumps({"errors":[],"results":[],"paths":{"scanned":paths}}))
                self.assertEqual(load_report("semgrep",report,root,integrated=True).status,status)
