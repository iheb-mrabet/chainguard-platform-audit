"""Bounded lexical checks for JS/TS and Go. Not a complete language parser.

Track actual Node child_process bindings and local SQL construction. The
integrated Semgrep rules supply independent source-to-sink analysis.
"""
import re
from collections import namedtuple

Token = namedtuple("Token", "kind value line")
LEX = re.compile(
    r"(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|"
    r"(?P<string>\"(?:\\[\s\S]|[^\"\\])*\"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`)|"
    r"(?P<id>[A-Za-z_$][\w$]*)|(?P<newline>\n)|(?P<space>[^\S\n]+)|"
    r"(?P<punct>:=|\+=|=>|===|==|!=|\?\.|.)"
)
SQL = re.compile(r"\b(?:SELECT\s+|INSERT\s+INTO\s+|UPDATE\s+|DELETE\s+FROM\s+|DROP\s+|ALTER\s+|WITH\s+)", re.I)
MODULES = {"child_process", "node:child_process"}
METHODS = {"exec", "execSync"}


def tokenize(text):
    line = 1
    tokens = []
    for m in LEX.finditer(text):
        k, v = m.lastgroup, m.group()
        if k not in {"comment", "space"}:
            tokens.append(Token(k, v, line))
        elif k == "comment" and "\n" in v:
            tokens.append(Token("newline", "\n", line))
        line += v.count("\n")
        if len(tokens) > 200000:
            raise ValueError("lexical token limit")
    return tokens


def checks(text, language):
    tokens = tokenize(text)
    v = [t.value for t in tokens]
    n = len(v)
    findings = set()

    def expr(start, stop=None):
        """Collect expression until statement/argument end at depth zero."""
        end = start
        stack = []
        while end < n and (stop is None or end < stop):
            if end - start > 4096:
                raise ValueError("lexical expression limit")
            item = v[end]
            if item in ("(", "[", "{"):
                stack.append(item)
            elif item in (")", "]", "}"):
                if not stack:
                    break
                stack.pop()
            elif not stack and item in (";", ",", "\n"):
                # Line breaks around explicit operators are continuation.
                if item != "\n" or not (end > start and v[end-1] in ("+", "=", ":=", "+=") or end+1 < n and v[end+1] == "+"):
                    break
            end += 1
        return [t for t in tokens[start:end] if t.kind != "newline"], end

    assignments = []
    modules, functions = set(), set()
    sql_text, sql_dynamic = set(), set()
    for i, t in enumerate(tokens):
        if t.kind == "id" and i+1 < n and v[i+1] in {"=", ":=", "+="}:
            rhs, _ = expr(i+2)
            assignments.append((t.value, v[i+1], rhs))
        if language != "go" and t.kind == "id" and t.value in {"import", "require"}:
            # ESM module names and named imports, CJS require destructuring.
            if t.value == "import":
                end = i+1
                while end < min(i+128,n) and v[end] not in {";", "\n", "from"}:
                    end += 1
                if end+1 < n and v[end] == "from" and tokens[end+1].kind == "string" and v[end+1][1:-1] in MODULES:
                    spec = v[i+1:end]
                    if spec and tokens[i+1].kind == "id":
                        modules.add(spec[0])
                    if "*" in spec and "as" in spec:
                        as_index = spec.index("as")
                        if as_index+1 < len(spec):
                            modules.add(spec[as_index+1])
                    if "{" in spec:
                        named(spec[spec.index("{")+1:], functions, "as")
            elif i+3 < n and v[i+1] == "(" and tokens[i+2].kind == "string" and v[i+2][1:-1] in MODULES and v[i+3] == ")":
                if i+6 < n and v[i+4] in {".", "?."} and v[i+5] in METHODS and v[i+6] == "(":
                    findings.add(("shell-exec", t.line))
                if i >= 2 and v[i-1] == "=" and v[i-2] == "}":
                    start = i-3
                    while start >= max(0,i-128) and v[start] not in {"{", ";"}:
                        start -= 1
                    if start >= 0 and v[start] == "{":
                        named(v[start+1:i-2], functions, ":")

    def analyze(rhs):
        words = [t.value for t in rhs]
        has_sql = any(t.kind == "string" and SQL.search(t.value) or t.kind == "id" and t.value in sql_text for t in rhs)
        dynamic = (any(t.kind == "id" and t.value in sql_dynamic for t in rhs)
                   or has_sql and (
                       any(t.kind == "string" and t.value.startswith("`") and "${" in t.value for t in rhs)
                       or "+" in words and any(t.kind == "id" for t in rhs)
                       or language == "go" and "Sprintf" in words
                   ))
        return has_sql, dynamic

    for _ in range(32):
        old = tuple(map(len,(modules,functions,sql_text,sql_dynamic)))
        for target, op, rhs in assignments:
            words = [t.value for t in rhs]
            if language != "go":
                if len(rhs) == 4 and words[0:2] == ["require","("] and rhs[2].kind == "string" and words[2][1:-1] in MODULES and words[3] == ")":
                    modules.add(target)
                if len(rhs) == 1 and words[0] in modules:
                    modules.add(target)
                if len(rhs) == 1 and words[0] in functions or len(rhs) == 3 and words[0] in modules and words[1] == "." and words[2] in METHODS:
                    functions.add(target)
            sql, dynamic = analyze(rhs)
            if sql:
                sql_text.add(target)
            if dynamic or op == "+=" and target in sql_text and any(t.kind == "id" for t in rhs):
                sql_dynamic.add(target)
        if old == tuple(map(len,(modules,functions,sql_text,sql_dynamic))):
            break
    else:
        raise ValueError("lexical summary iteration limit")

    for i,t in enumerate(tokens):
        if t.kind != "id" or i+1 >= n:
            continue
        if language != "go" and (
            t.value in functions and v[i+1] == "(" and (i == 0 or v[i-1] not in {".","?."})
            or t.value in modules and i+3 < n and v[i+1] in {".","?."} and v[i+2] in METHODS and v[i+3]=="("
        ):
            findings.add(("shell-exec",t.line))
        sinks = {"query","execute","run"} if language != "go" else {"Query","QueryRow","Exec","QueryContext","QueryRowContext","ExecContext"}
        if t.value in sinks and i>0 and v[i-1] in {".","?."} and v[i+1] == "(":
            query, end = expr(i+2)
            if language == "go" and t.value.endswith("Context") and end < n and v[end] == ",":
                query, _ = expr(end+1)
            if analyze(query)[1]:
                findings.add(("sql-injection",t.line))
    return sorted(findings, key=lambda x:(x[1],x[0]))


def named(spec, functions, separator):
    for i, item in enumerate(spec):
        if item in METHODS and (i==0 or spec[i-1] in {",","{"}):
            functions.add(spec[i+2] if i+2<len(spec) and spec[i+1]==separator else item)
