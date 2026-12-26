"""Run every self-written rule against vulnerable and safe source in the approved OCI image.

No repository is executed. CI/WSL operators can run this with CG_SEMGREP_IMAGE
set to the same digest-pinned image used by the source gate.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import shutil
import unittest

from chainguard.external import run_all,IMAGE
from chainguard.model import ScanStatus

CASES = (
    ("cg-python-eval", ".py", "result = ev"+"al(raw)\n", "result = int(raw)\n"),
    ("cg-javascript-eval", ".js", "const value = ev"+"al(raw);", "const value = JSON.parse(raw);"),
    ("cg-c-family-unsafe-buffer", ".c", 'void f(char *d,char *s){strcpy(d,s);}', 'void f(char *d,char *s){d[0]=0;}'),
    ("cg-java-runtime-exec", ".java", 'class App { void f(String s) throws Exception { Runtime.getRuntime().exec(s); }}', 'class App { void f(String s) { System.out.println(s); }}'),
    ("cg-python-sql-interpolation", ".py", 'cursor.execute("SELECT id FROM t WHERE name=%s" % raw)', 'cursor.execute("SELECT id FROM t WHERE name=%s", (raw,))'),
    ("cg-python-path-traversal", ".py", 'open(request.args["name"])', 'open("fixed.txt")'),
    ("cg-javascript-dom-xss", ".js", 'target.innerHTML = raw;', 'target.textContent = raw;'),
    ("cg-go-shell-command", ".go", 'package main\nimport "os/exec"\nfunc main(){exec.Command("sh","-c",raw)}', 'package main\nfunc main(){}'),
    ("cg-python-sql-taint", ".py", 'from flask import request\nx = request.args.get("id")\nq = "SELECT * FROM t WHERE id=" + x\ndb.execute(q)', 'from flask import request\nx = request.args.get("id")\ndb.execute("SELECT * FROM t WHERE id=?", (x,))'),
    ("cg-python-path-taint", ".py", 'from flask import request\nx = request.args.get("name")\nopen(x)', 'from flask import request\nx = request.args.get("name")\nopen("fixed.txt")'),
    ("cg-python-command-taint", ".py", 'import os\nx = input()\nos.system("echo " + x)', 'import subprocess\nx = input()\nsubprocess.run(["echo", x], shell=False)'),
    ("cg-javascript-sql-taint", ".js", 'function handler(req) { const x=req.query.id; const q="SELECT * FROM t WHERE id="+x; db.query(q); }', 'function handler(req) { const x=req.query.id; db.query("SELECT * FROM t WHERE id=?", [x]); }'),
    ("cg-javascript-path-taint", ".js", 'const fs=require("fs"); function handler(req){ const x=req.params.name; fs.readFile(x, cb); }', 'const fs=require("fs"); function handler(req){ const x=req.params.name; fs.readFile("fixed.txt", cb); }'),
    ("cg-javascript-command-taint", ".js", 'const cp=require("child_process"); function handler(req){ const x=req.query.cmd; cp.exec("echo "+x); }', 'const cp=require("child_process"); function handler(req){ const x=req.query.cmd; cp.execFile("echo", [x]); }'),
    ("cg-go-sql-taint", ".go", 'package main\nfunc handler(r *http.Request){ x:=r.URL.Query().Get("id"); q:="SELECT * FROM t WHERE id="+x; db.Query(q) }', 'package main\nfunc handler(r *http.Request){x:=r.URL.Query().Get("id"); db.Query("SELECT * FROM t WHERE id=?", x)}'),
    ("cg-go-path-taint", ".go", 'package main\nimport "os"\nfunc handler(r *http.Request){ x:=r.FormValue("file"); os.Open(x) }', 'package main\nimport "os"\nfunc handler(r *http.Request){ x:=r.FormValue("file"); os.Open("fixed.txt") }'),
    ("cg-go-command-taint", ".go", 'package main\nimport "os/exec"\nfunc handler(r *http.Request){ x:=r.FormValue("cmd"); exec.Command("sh","-c","echo "+x) }', 'package main\nimport "os/exec"\nfunc handler(r *http.Request){ x:=r.FormValue("cmd"); exec.Command("echo",x) }'),

)


@unittest.skipUnless(shutil.which("docker") and IMAGE.fullmatch(os.environ.get("CG_SEMGREP_IMAGE","")),
                     "approved Semgrep OCI image and Docker required")
class SemgrepRuleTests(unittest.TestCase):
    def test_vulnerable_and_safe_examples_for_every_rule(self):
        with TemporaryDirectory() as directory:
            root=Path(directory);root.chmod(0o755)
            for i,(_,suffix,bad,good) in enumerate(CASES):
                for kind,body in (("bad",bad),("safe",good)):
                    p=root/(str(i)+"_"+kind+suffix);p.write_text(body);p.chmod(0o644)
            evidence,=run_all(root,scanners=("semgrep",))
            self.assertEqual(evidence.status,ScanStatus.COMPLETE,evidence.diagnostic)
            observed={(f.rule.split(".")[-1],f.file) for f in evidence.findings}
            for i,(rule,suffix,_,_) in enumerate(CASES):
                with self.subTest(rule=rule):
                    self.assertIn((rule,str(i)+"_bad"+suffix),observed)
                    self.assertNotIn((rule,str(i)+"_safe"+suffix),observed)
