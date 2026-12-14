"""cg-rules: CodeGuardian's own deterministic AST rules for Python.

They complement Bandit/Semgrep/Ruff (and keep the system useful when those tools
are not installed, e.g. on a laptop). No LLM is involved; every result points at
real lines in the file.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from common.models import Category, Finding, Severity

SECRET_NAME = re.compile(r"(passw(or)?d|passwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)", re.I)
PLACEHOLDER = re.compile(r"^(|x+|\*+|changeme|change_me|<.*>|\$\{.*\}|your[_-].*|example|test|dummy|none|null)$", re.I)

RULES = {
    # id: (category, severity, title, cwe, owasp, fix)
    "CG-SQLI": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "SQL injection through dynamically built query",
        "CWE-89",
        "A03:2021 Injection",
        'Use a parameterised query, e.g. cursor.execute("SELECT ... WHERE name = %s", (name,)).',
    ),
    "CG-CMDI": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "OS command injection",
        "CWE-78",
        "A03:2021 Injection",
        "Pass an argument list to subprocess.run([...]) without shell=True and validate inputs against an allow-list.",
    ),
    "CG-EVAL": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "Code injection through eval/exec",
        "CWE-95",
        "A03:2021 Injection",
        "Never evaluate untrusted input. Use ast.literal_eval for literals or an explicit parser.",
    ),
    "CG-PICKLE": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "Insecure deserialisation with pickle/marshal",
        "CWE-502",
        "A08:2021 Software and Data Integrity Failures",
        "Do not unpickle untrusted data. Use JSON with schema validation, or sign and verify payloads.",
    ),
    "CG-YAML": (
        Category.VULNERABILITY,
        Severity.MAJOR,
        "Unsafe YAML load",
        "CWE-502",
        "A08:2021 Software and Data Integrity Failures",
        "Use yaml.safe_load(data) or yaml.load(data, Loader=yaml.SafeLoader).",
    ),
    "CG-WEAKHASH": (
        Category.VULNERABILITY,
        Severity.MAJOR,
        "Weak hash algorithm (MD5/SHA-1)",
        "CWE-327",
        "A02:2021 Cryptographic Failures",
        "Use hashlib.sha256 for integrity; for passwords use bcrypt, scrypt or argon2 with a salt.",
    ),
    "CG-SECRET": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "Hard-coded secret",
        "CWE-798",
        "A07:2021 Identification and Authentication Failures",
        "Load the secret from Azure Key Vault or an environment variable and rotate the exposed value.",
    ),
    "CG-TLS": (
        Category.VULNERABILITY,
        Severity.MAJOR,
        "TLS certificate verification disabled",
        "CWE-295",
        "A02:2021 Cryptographic Failures",
        "Remove verify=False; trust a custom CA bundle with verify='/path/ca.pem' if needed.",
    ),
    "CG-DEBUG": (
        Category.VULNERABILITY,
        Severity.MINOR,
        "Debug mode enabled",
        "CWE-489",
        "A05:2021 Security Misconfiguration",
        "Read debug flags from configuration and keep them off in production.",
    ),
    "CG-OFFBYONE": (
        Category.BUG,
        Severity.MAJOR,
        "Off-by-one: index range runs past the end of the sequence",
        "CWE-193",
        None,
        "Use range(len(seq)) or iterate directly with `for item in seq`.",
    ),
    "CG-NONE": (
        Category.BUG,
        Severity.MAJOR,
        "Possible None dereference",
        "CWE-476",
        None,
        "Check the result for None before using it, or provide a default value.",
    ),
    "CG-LEAK": (
        Category.BUG,
        Severity.MINOR,
        "Resource leak: file opened without a context manager",
        "CWE-772",
        None,
        "Use `with open(...) as f:` so the file is always closed.",
    ),
    "CG-MUTDEFAULT": (
        Category.BUG,
        Severity.MINOR,
        "Mutable default argument",
        "CWE-1188",
        None,
        "Default to None and create the list/dict inside the function.",
    ),
    "CG-SWALLOW": (
        Category.ERROR,
        Severity.MINOR,
        "Exception silently swallowed",
        "CWE-390",
        None,
        "Catch specific exceptions and log or re-raise them.",
    ),
    "CG-LONGFUNC": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Function is too long",
        None,
        None,
        "Split the function into smaller functions with one responsibility each.",
    ),
    "CG-PARAMS": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Too many parameters",
        None,
        None,
        "Group related parameters into a dataclass or configuration object.",
    ),
    "CG-NESTING": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Deeply nested code",
        None,
        None,
        "Use guard clauses / early returns to flatten the logic.",
    ),
    "CG-COMPLEXITY": (
        Category.CODE_SMELL,
        Severity.INFO,
        "High cyclomatic complexity",
        None,
        None,
        "Extract branches into helper functions or use a lookup table.",
    ),
    "CG-UNUSEDIMPORT": (Category.CODE_SMELL, Severity.INFO, "Unused import", None, None, "Remove the unused import."),
    "CG-NAMING": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Poor naming",
        None,
        None,
        "Use descriptive snake_case names for functions and variables (PEP 8).",
    ),
    "CG-DUPLICATE": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Duplicated code",
        None,
        None,
        "Extract the shared logic into one function and call it from both places.",
    ),
    "CG-DEADCODE": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Unreachable code",
        None,
        None,
        "Delete statements that follow return/raise.",
    ),
    "CG-GLOBAL": (
        Category.CODE_SMELL,
        Severity.INFO,
        "Use of global state",
        None,
        None,
        "Pass state explicitly or encapsulate it in a class.",
    ),
}

SQL_RE = re.compile(r"\b(select|insert|update|delete)\b.+\b(from|into|set|where)\b", re.I | re.S)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _is_dynamic_str(node: ast.AST) -> bool:
    """f-string with placeholders, '...' % x, '...' + x, or '...'.format(x)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return _has_str_const(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)
    return False


def _has_str_const(node: ast.AST) -> bool:
    return any(
        isinstance(n, (ast.Constant, ast.JoinedStr))
        and (isinstance(getattr(n, "value", None), str) or isinstance(n, ast.JoinedStr))
        for n in ast.walk(node)
    )


def _str_of(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _is_const(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_const(e) for e in node.elts)
    return False


class _Analyzer(ast.NodeVisitor):
    def __init__(self, path: str, lines: list[str]):
        self.path, self.lines = path, lines
        self.results: list[tuple[str, int, int, str]] = []  # rule, start, end, detail
        self.dynamic_vars: list[dict[str, bool]] = [{}]
        self.with_opens: set[int] = set()

    # ---------- helpers
    def add(self, rule: str, node: ast.AST, detail: str = "", end: int | None = None):
        start = getattr(node, "lineno", 1)
        self.results.append((rule, start, end or start, detail))

    def _dyn(self, node: ast.AST) -> bool:
        if _is_dynamic_str(node):
            return True
        return isinstance(node, ast.Name) and any(scope.get(node.id) for scope in self.dynamic_vars)

    # ---------- scopes and smells
    def visit_FunctionDef(self, node):  # noqa: N802
        length = (node.end_lineno or node.lineno) - node.lineno + 1
        if length > 50:
            self.add("CG-LONGFUNC", node, f"{node.name} is {length} lines long")
        nargs = (
            len(node.args.args)
            + len(node.args.kwonlyargs)
            - (1 if node.args.args and node.args.args[0].arg in ("self", "cls") else 0)
        )
        if nargs > 6:
            self.add("CG-PARAMS", node, f"{node.name} takes {nargs} parameters")
        if (len(node.name) <= 2 and node.name not in ("_",)) or re.search(r"[A-Z]", node.name):
            self.add("CG-NAMING", node, f"function name '{node.name}'")
        depth = _max_depth(node.body)
        if depth > 4:
            self.add("CG-NESTING", node, f"{node.name} nests {depth} levels deep")
        cc = _complexity(node)
        if cc > 10:
            self.add("CG-COMPLEXITY", node, f"{node.name} has complexity {cc}")
        for d in node.args.defaults + node.args.kw_defaults:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                self.add("CG-MUTDEFAULT", d, f"in {node.name}")
        self._dead_code(node.body)
        self.dynamic_vars.append({})
        self.generic_visit(node)
        self.dynamic_vars.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _dead_code(self, body):
        for i, stmt in enumerate(body[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise)):
                self.add("CG-DEADCODE", body[i + 1], end=body[-1].end_lineno)
                break

    def visit_Global(self, node):  # noqa: N802
        self.add("CG-GLOBAL", node, ", ".join(node.names))

    def visit_With(self, node):  # noqa: N802
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                self.with_opens.add(id(item.context_expr))
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node):  # noqa: N802
        if all(
            isinstance(s, (ast.Pass, ast.Continue)) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
            for s in node.body
        ):
            if node.type is None or _dotted(node.type) in ("Exception", "BaseException"):
                self.add("CG-SWALLOW", node, end=node.body[-1].end_lineno)
        self.generic_visit(node)

    # ---------- assignments: secrets and taint-lite for SQL strings
    def visit_Assign(self, node):  # noqa: N802
        self._check_secret(node.targets, node.value, node)
        for t in node.targets:
            if isinstance(t, ast.Name):
                self.dynamic_vars[-1][t.id] = _is_dynamic_str(node.value) and bool(SQL_RE.search(_str_of(node.value)))
        self.generic_visit(node)

    def visit_AnnAssign(self, node):  # noqa: N802
        if node.value is not None:
            self._check_secret([node.target], node.value, node)
        self.generic_visit(node)

    def visit_AugAssign(self, node):  # noqa: N802
        if isinstance(node.target, ast.Name) and _has_str_const(node.value):
            self.dynamic_vars[-1][node.target.id] = self.dynamic_vars[-1].get(node.target.id, False)
        self.generic_visit(node)

    def _check_secret(self, targets, value, node):
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        for t in targets:
            name = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else "")
            val = value.value
            if name and SECRET_NAME.search(name) and len(val) >= 8 and not PLACEHOLDER.match(val) and " " not in val:
                self.add("CG-SECRET", node, f"{name} holds a literal credential")

    def visit_keyword(self, node):  # noqa: N802
        if (
            node.arg
            and SECRET_NAME.search(node.arg)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and len(node.value.value) >= 8
            and not PLACEHOLDER.match(node.value.value)
        ):
            self.add("CG-SECRET", node.value, f"{node.arg}= literal")
        self.generic_visit(node)

    # ---------- calls
    def visit_Call(self, node):  # noqa: N802
        name = _dotted(node.func)
        short = name.split(".")[-1]
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        first = node.args[0] if node.args else None

        if short in ("execute", "executemany", "executescript", "raw", "text") and first is not None:
            if self._dyn(first) and (SQL_RE.search(_str_of(first)) or isinstance(first, ast.Name)):
                self.add("CG-SQLI", node, f"{short}() receives a dynamically built SQL string")
        if name in ("os.system", "os.popen", "commands.getoutput") and first is not None and not _is_const(first):
            self.add("CG-CMDI", node, f"{name} with non-constant command")
        if name.startswith("subprocess.") and isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True:
            if first is not None and not _is_const(first):
                self.add("CG-CMDI", node, f"{name}(shell=True) with non-constant command")
        if name in ("eval", "exec") and first is not None and not _is_const(first):
            self.add("CG-EVAL", node, f"{name} on dynamic input")
        if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads"):
            self.add("CG-PICKLE", node, name)
        if name == "yaml.load":
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in _str_of(loader):
                self.add("CG-YAML", node)
        if name in ("hashlib.md5", "hashlib.sha1") or (
            name == "hashlib.new" and first is not None and _str_of(first).strip("'\"").lower() in ("md5", "sha1")
        ):
            if not (isinstance(kw.get("usedforsecurity"), ast.Constant) and kw["usedforsecurity"].value is False):
                self.add("CG-WEAKHASH", node, name)
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self.add("CG-TLS", node, name)
        if short == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
            self.add("CG-DEBUG", node)
        if name == "open" and id(node) not in self.with_opens:
            self.add("CG-LEAK", node)
        if name in ("range",) and node.args:
            last = node.args[-1] if len(node.args) <= 2 else node.args[1]
            if (
                isinstance(last, ast.BinOp)
                and isinstance(last.op, ast.Add)
                and isinstance(last.left, ast.Call)
                and _dotted(last.left.func) == "len"
                and isinstance(last.right, ast.Constant)
                and last.right.value == 1
            ):
                self.add("CG-OFFBYONE", node, _str_of(node))
        self.generic_visit(node)

    def visit_Attribute(self, node):  # noqa: N802
        v = node.value
        if isinstance(v, ast.Call):
            fn = _dotted(v.func)
            if (fn.endswith(".get") and len(v.args) == 1 and not v.keywords) or fn in (
                "re.match",
                "re.search",
                "re.fullmatch",
            ):
                self.add("CG-NONE", node, f"{fn}(...).{node.attr}")
        self.generic_visit(node)

    def visit_Subscript(self, node):  # noqa: N802
        v = node.value
        if isinstance(v, ast.Call) and _dotted(v.func).endswith(".get") and len(v.args) == 1 and not v.keywords:
            self.add("CG-NONE", node, f"{_dotted(v.func)}(...)[...]")
        if (
            isinstance(node.slice, ast.Call)
            and _dotted(node.slice.func) == "len"
            and node.slice.args
            and _str_of(node.slice.args[0]) == _str_of(v)
        ):
            self.add("CG-OFFBYONE", node, _str_of(node))
        self.generic_visit(node)


def _max_depth(body, depth=0) -> int:
    best = depth
    for stmt in body:
        if isinstance(stmt, (ast.If, ast.For, ast.While, ast.With, ast.Try, ast.AsyncFor, ast.AsyncWith)):
            inner = [getattr(stmt, "body", []), getattr(stmt, "finalbody", [])]
            orelse = getattr(stmt, "orelse", [])
            if isinstance(stmt, ast.If) and len(orelse) == 1 and isinstance(orelse[0], ast.If):
                best = max(best, _max_depth(orelse, depth))  # elif keeps the same depth
            else:
                inner.append(orelse)
            for h in getattr(stmt, "handlers", []):
                inner.append(h.body)
            for b in inner:
                best = max(best, _max_depth(b, depth + 1))
    return best


def _complexity(fn) -> int:
    cc = 1
    for n in ast.walk(fn):
        if isinstance(n, (ast.If, ast.For, ast.While, ast.IfExp, ast.ExceptHandler, ast.AsyncFor)):
            cc += 1
        elif isinstance(n, ast.BoolOp):
            cc += len(n.values) - 1
    return cc


def _unused_imports(tree: ast.Module, source: str) -> list[tuple[int, str]]:
    imported: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name).split(".")[0]] = node.lineno
        elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
            for a in node.names:
                if a.name != "*":
                    imported[a.asname or a.name] = node.lineno
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {_dotted(n).split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    exported = re.findall(r"__all__\s*=.*", source)
    return [
        (line, name) for name, line in imported.items() if name not in used and not any(name in e for e in exported)
    ]


def _duplicates(tree: ast.Module) -> list[tuple[ast.AST, str]]:
    seen: dict[str, ast.AST] = {}
    dups = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and len(node.body) >= 4:
            key = ast.dump(ast.Module(body=node.body, type_ignores=[]))
            if key in seen:
                dups.append((node, getattr(seen[key], "name", "?")))
            else:
                seen[key] = node
    return dups


def analyse_file(root: Path, rel: str) -> list[Finding]:
    path = root / rel
    source = path.read_text(encoding="utf-8", errors="ignore")
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        line = exc.lineno or 1
        return [
            Finding(
                id="",
                category=Category.ERROR,
                severity=Severity.MAJOR,
                title="Syntax error",
                file_path=rel,
                start_line=line,
                end_line=line,
                evidence=lines[line - 1].strip() if 0 < line <= len(lines) else "",
                explanation=f"The file does not parse: {exc.msg}. It will fail at import time.",
                rule_id="CG-SYNTAX",
                suggested_fix="Fix the syntax error.",
                tool="cg-rules",
            )
        ]
    an = _Analyzer(rel, lines)
    an.visit(tree)
    for line, name in _unused_imports(tree, source):
        an.results.append(("CG-UNUSEDIMPORT", line, line, f"'{name}' is imported but never used"))
    for node, other in _duplicates(tree):
        an.results.append(("CG-DUPLICATE", node.lineno, node.lineno, f"body of {node.name} duplicates {other}"))

    out, seen = [], set()
    for rule, start, end, detail in an.results:
        if (rule, start) in seen:
            continue
        seen.add((rule, start))
        # honour inline suppression comments (Bandit-style "nosec" or "codeguardian: ignore")
        if 0 < start <= len(lines) and re.search(r"#\s*(nosec|codeguardian:\s*ignore)", lines[start - 1]):
            continue
        cat, sev, title, cwe, owasp, fix = RULES[rule]
        ev_end = start if rule in ("CG-LONGFUNC", "CG-NESTING", "CG-COMPLEXITY", "CG-DEADCODE", "CG-DUPLICATE") else end
        evidence = "\n".join(ln.rstrip() for ln in lines[start - 1 : min(ev_end, start + 4)]).strip()
        out.append(
            Finding(
                id="",
                category=cat,
                severity=sev,
                title=title,
                file_path=rel,
                start_line=start,
                end_line=max(start, end),
                evidence=evidence,
                explanation=detail or title,
                rule_id=rule,
                cwe=cwe,
                owasp=owasp,
                suggested_fix=fix,
                tool="cg-rules",
            )
        )
    return out
