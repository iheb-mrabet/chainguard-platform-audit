"""Regression pairs derived from the second independent audit."""
from unittest import TestCase

from tests.test_audit_security import scan


class TaintRegressions(TestCase):
    def assert_pair(self, path, bad, good, rule):
        result = scan({path: bad})
        self.assertEqual(result["outcome"], "DENY", result)
        self.assertIn(rule, {f["rule"] for f in result["findings"]})
        result = scan({path: good})
        self.assertEqual(result["outcome"], "ALLOW", result)

    def test_python_query_helpers(self):
        for bad in (
            'def build(value):\n    return "SELECT * FROM users WHERE name=" + value\ncursor.execute(build(raw))',
            'def construct(value):\n    q = f"SELECT * FROM users WHERE id={value}"\n    return q\ndef wrap(v):\n    return construct(v)\nquery = wrap(user_input)\ndb.execute(query)',
            'def build(value):\n    prefix = "SELECT * FROM t WHERE id="\n    return prefix + value\nquery = build(raw)\nconnection.execute(query)',
        ):
            with self.subTest(bad=bad):
                self.assert_pair("app.py", bad, 'def build():\n    return "SELECT * FROM t WHERE id=?"\nconnection.execute(build(), (raw,))', "sql-injection")

    def test_flask_import_and_callable_alias(self):
        for source in (
            'from flask import request\nfilename = request.args.get("file")\nopen(filename)',
            'from flask import request as inbound\nreader = inbound.args.get\nfilename = reader("file")\nopen(filename)',
            'import flask as web\ndef extract():\n    return web.request.args.get("file")\npath = extract()\nopen(path)',
        ):
            with self.subTest(source=source):
                self.assert_pair("app.py",source,'from flask import request\nfilename = request.args.get("file")\nopen("fixed.txt")',"path-traversal")

    def test_node_real_import_bindings(self):
        for bad in (
            'const cp = require("child_process"); cp.exec("ls " + input);',
            'import * as tools from "node:child_process"; tools.execSync(input);',
            'import {exec as launch} from "child_process"; launch(input);',
            'const {exec: launch} = require("node:child_process"); launch(input);',
            'const cp = require("child_process"); const tools = cp; const launch = tools.exec; launch(input);',
            'require("child_process").exec(input);',
        ):
            with self.subTest(bad=bad):
                self.assert_pair("app.js",bad,'const cp = require("child_process"); cp.execFile("ls", ["-l"]); const m = /a/.exec(input);',"shell-exec")

    def test_module_names_in_comments_do_not_count(self):
        for good in (
            '// const cp = require("child_process");\ncp.exec(input);',
            'const cp = /a/; cp.exec(input);',
            'const text = "const cp = require(\'child_process\');"; cp.exec(input);',
            'const childProcess = /a/; childProcess.exec(input);',
        ):
            with self.subTest(good=good):
                self.assertEqual(scan({"app.js":good})["outcome"],"ALLOW")

    def test_javascript_sql(self):
        for bad in (
            'db.query("SELECT * FROM t WHERE id=" + input);',
            'const prefix = "SELECT * FROM t WHERE id="; const query = prefix + input; db.execute(query);',
            'const query = `SELECT * FROM t WHERE id=${input}`; const alias = query; db.query(alias);',
            'let query = "SELECT * FROM t WHERE id="; query += input; db.query(query);',
        ):
            with self.subTest(bad=bad):
                self.assert_pair("app.js",bad,'db.query("SELECT * FROM t WHERE id=?", [input]);',"sql-injection")

    def test_go_sql(self):
        for bad in (
            'db.Query("SELECT * FROM t WHERE id=" + input)',
            'q := "SELECT * FROM t WHERE id=" + input\n db.Exec(q)',
            'prefix := "SELECT * FROM t WHERE id="\n q := prefix + input\n db.QueryContext(ctx, q)',
            'q := fmt.Sprintf("SELECT * FROM t WHERE id=%s", input)\n db.QueryRow(q)',
        ):
            with self.subTest(bad=bad):
                self.assert_pair("main.go","package main\nfunc test(){\n"+bad+"\n}",'package main\nfunc test(){db.Query("SELECT * FROM t WHERE id=?", input)}',"sql-injection")
