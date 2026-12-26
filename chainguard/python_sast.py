"""Conservative, bounded Python checks; not a whole-program taint analysis."""
import ast
import re

DYNAMIC = {"eval", "exec", "builtins.eval", "builtins.exec", "__builtins__.eval",
           "__builtins__.exec", "builtins.__dict__", "__builtins__.__dict__", "os.system", "pickle.load", "pickle.loads"}
SQL = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|WITH)\b", re.I)


def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return name(node.value) + "." + node.attr
    if isinstance(node, ast.Call) and name(node.func) in {"__import__", "importlib.import_module"}:
        if node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "builtins":
            return "builtins"
    return ""


def literal(node, constants=None, depth=0):
    if depth > 16:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if len(node.value) <= 8192 else None
    if isinstance(node, ast.Name):
        return (constants or {}).get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = literal(node.left, constants, depth + 1)
        right = literal(node.right, constants, depth + 1)
        if left is not None and right is not None and len(left) + len(right) <= 8192:
            return left + right
    return None


def checks(tree):
    nodes = list(ast.walk(tree))
    assignments = []
    returns = []
    aliases = {}
    constants = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                aliases[item.asname or item.name] = (node.module or "") + "." + item.name
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assignments.extend((target.id, node.value) for target in targets if isinstance(target, ast.Name))

    # Summarize local function returns, without attributing nested returns to
    # their enclosing function. This is intentionally file-local and bounded.
    for fn in nodes:
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        pending = list(fn.body)
        while pending:
            child = pending.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Return) and child.value is not None:
                returns.append((fn.name, child.value))
            else:
                pending.extend(ast.iter_child_nodes(child))

    def qualified(node):
        value = name(node)
        first, sep, rest = value.partition(".")
        return aliases.get(first, first) + sep + rest

    def request_input(node):
        return any(isinstance(n, (ast.Name, ast.Attribute)) and
                   re.match(r"^(?:flask\.request|request|req)\.(?:args|form|GET|POST|query_params|path_params|values)(?:\.|$)", qualified(n))
                   for n in ast.walk(node))

    def dynamic_sql(node):
        # psycopg's typed SQL composition quotes values/identifiers rather than
        # interpolating arbitrary strings. Review only recognized composition.
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format" and isinstance(node.func.value, ast.Call)
                and qualified(node.func.value.func) == "psycopg.sql.SQL"
                and all(isinstance(arg, ast.Call) and qualified(arg.func) in
                        {"psycopg.sql.Identifier", "psycopg.sql.Literal"} for arg in node.args)
                and not node.keywords):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(n, ast.FormattedValue) for n in node.values)
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, (ast.Add, ast.Mod)) and literal(node, constants) is None
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"format", "format_map"}

    sql_vars, sql_text_vars, tainted = set(), set(), set()
    sql_functions, sql_text_functions, taint_functions = set(), set(), set()

    def summarized(node, variables, functions):
        return (isinstance(node, ast.Name) and node.id in variables
                or isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in functions)

    def has_sql(node):
        return any(
            isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL.search(n.value)
            or summarized(n, sql_text_vars, sql_text_functions)
            for n in ast.walk(node))

    def risky_query(node):
        return ((dynamic_sql(node) and has_sql(node))
                or summarized(node, sql_vars, sql_functions))

    def taint(node):
        return request_input(node) or any(
            summarized(n, tainted, taint_functions) for n in ast.walk(node))

    # Monotone summaries across aliases and local return values. A cap failure is
    # incomplete evidence, not a clean scan. Parameter binding at the sink remains safe.
    for _ in range(32):
        before = tuple(map(len, (sql_vars, sql_text_vars, tainted, sql_functions,
                                 sql_text_functions, taint_functions)))
        for entries, risky, sql_text, sources in (
            (assignments, sql_vars, sql_text_vars, tainted),
            (returns, sql_functions, sql_text_functions, taint_functions),
        ):
            for var, value in entries:
                if risky_query(value):
                    risky.add(var)
                if has_sql(value):
                    sql_text.add(var)
                if taint(value):
                    sources.add(var)
        if before == tuple(map(len, (sql_vars, sql_text_vars, tainted, sql_functions,
                                     sql_text_functions, taint_functions))):
            break
    else:
        raise ValueError("Python summary iteration limit")
    # Any assignment of a dangerous callable is itself suspicious, including aliases.
    # Avoid pretending that scope shadowing or reflection is fully resolved.
    findings = set()
    for n in nodes:
        if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load) and qualified(n) in DYNAMIC:
            findings.add(("unsafe-call", n.lineno))
        if isinstance(n, ast.Call):
            q = qualified(n.func)
            if q in {"getattr", "builtins.getattr"} and n.args and qualified(n.args[0]) in {"builtins", "__builtins__"}:
                if len(n.args) < 2 or literal(n.args[1], constants) in {None, "eval", "exec"}:
                    findings.add(("unsafe-call", n.lineno))
            if q.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant)
                                                   and k.value.value is True for k in n.keywords):
                findings.add(("shell-true", n.lineno))
            if isinstance(n.func, ast.Attribute) and n.func.attr in {"execute", "executemany", "executescript"} and n.args:
                query = n.args[0]
                if risky_query(query) or taint(query):
                    findings.add(("sql-injection", n.lineno))
            if q in {"open", "builtins.open", "Path", "pathlib.Path"} and n.args:
                arg = n.args[0]
                if taint(arg):
                    findings.add(("path-traversal", n.lineno))
        if isinstance(n, ast.Subscript) and literal(n.slice, constants) == "__builtins__":
            findings.add(("unsafe-call", n.lineno))
        if isinstance(n, ast.Subscript) and qualified(n.value) in {"builtins", "__builtins__"}:
            if literal(n.slice, constants) in {None, "eval", "exec"}:
                findings.add(("unsafe-call", n.lineno))
    return sorted(findings, key=lambda x: (x[1], x[0]))
