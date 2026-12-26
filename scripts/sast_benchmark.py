#!/usr/bin/env python3
"""Offline synthetic SQL-flow comparison. Never used to authorize a commit."""
import argparse
import hashlib
import json
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from chainguard.worker import scan_source

# Each case is isolated; these are synthetic source strings, not executable tests.
# Both unsafe and parameterized counterparts use the same request source and DB sink.
HEADER = """from flask import request
import sqlite3

def cursor():
    return sqlite3.connect(":memory:").cursor()
"""
UNSAFE = 'return "SELECT * FROM users WHERE id=" + value'
SAFE = 'return "SELECT * FROM users WHERE id=?"'


def fixtures():
    return {
        "direct-unsafe": (True, {"app.py": HEADER + """
def lookup():
    value = request.args.get("id")
    cursor().execute("SELECT * FROM users WHERE id=" + value)
"""}),
        "direct-safe": (False, {"app.py": HEADER + """
def lookup():
    value = request.args.get("id")
    cursor().execute("SELECT * FROM users WHERE id=?", (value,))
"""}),
        "class-unsafe": (True, {"app.py": HEADER + f"""
class Lookup:
    def query(self):
        value = request.args.get("id")
        {UNSAFE}

    def run(self):
        statement = self.query()
        cursor().execute(statement)
"""}),
        "class-safe": (False, {"app.py": HEADER + f"""
class Lookup:
    def query(self):
        {SAFE}

    def run(self):
        value = request.args.get("id")
        cursor().execute(self.query(), (value,))
"""}),
        "cross-file-unsafe": (True, {
            "app.py": HEADER + """
from queries import query

def lookup():
    statement = query()
    cursor().execute(statement)
""",
            "queries.py": f"""from flask import request

def query():
    value = request.args.get("id")
    {UNSAFE}
""",
        }),
        "cross-file-safe": (False, {
            "app.py": HEADER + """
from queries import query

def lookup():
    value = request.args.get("id")
    cursor().execute(query(), (value,))
""",
            "queries.py": f"def query():\n    {SAFE}\n",
        }),
    }


def digest(data):
    return hashlib.sha256(data).hexdigest()


def baseline(files):
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        for name, body in files.items():
            archive.writestr(name, body)
    result = scan_source(stream.getvalue(), "production", "baseline")
    return {"outcome": result["outcome"],
            "sql_reported": any(f["rule"] == "sql-injection" for f in result["findings"])}


def external_report(path):
    """Read an operator-supplied single-case CodeQL SARIF; not authenticated evidence."""
    if not path.is_file():
        return {"state": "not_measured"}
    with path.open("rb") as stream:
        raw = stream.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError(f"{path.name}: report exceeds limit")
    report = json.loads(raw)
    runs = report.get("runs")
    if report.get("version") != "2.1.0" or not isinstance(runs, list) or not runs:
        raise ValueError(f"{path.name}: expected SARIF 2.1.0")
    reported = False
    versions = set()
    for run in runs:
        driver = run.get("tool", {}).get("driver", {})
        results = run.get("results")
        if driver.get("name") != "CodeQL" or not isinstance(results, list):
            raise ValueError(f"{path.name}: expected a CodeQL result list")
        if any(invocation.get("executionSuccessful") is False
               for invocation in run.get("invocations", [])):
            raise ValueError(f"{path.name}: unsuccessful execution")
        # A negative result is meaningful only if the selected SQL query is listed.
        if not any(rule.get("id") == "py/sql-injection" for rule in driver.get("rules", [])):
            raise ValueError(f"{path.name}: SQL rule not listed; result is not comparable")
        versions.add(str(driver.get("semanticVersion") or driver.get("version") or "unreported"))
        reported |= any(result.get("ruleId") == "py/sql-injection" for result in results)
    return {"state": "operator_supplied", "sql_reported": reported,
            "versions": sorted(versions), "report_sha256": digest(raw)}


def run(sarif_dir=None):
    rows = []
    for case, (unsafe, files) in fixtures().items():
        rows.append({"case": case, "expected_sql_flaw": unsafe,
                     "source_sha256": {name: digest(body.encode()) for name, body in files.items()},
                     "baseline": baseline(files),
                     "codeql": external_report(sarif_dir / (case + ".sarif"))
                     if sarif_dir is not None else {"state": "not_measured"}})
    return {"scope": "Synthetic SQL cases only; baseline profile, no gate or release authorization",
            "external_evidence": "Manually supplied, not authenticated or tied to a verified execution",
            "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="Create a new directory of isolated fixtures")
    parser.add_argument("--sarif-dir", type=Path, help="Optional directory of one CodeQL SARIF per case")
    args = parser.parse_args()
    if args.export:
        args.export.mkdir(parents=True, exist_ok=False)
        for case, (_, files) in fixtures().items():
            folder = args.export / case
            folder.mkdir()
            for name, body in files.items():
                (folder / name).write_text(body, encoding="utf-8")
    print(json.dumps(run(args.sarif_dir), indent=2))


if __name__ == "__main__":
    main()
