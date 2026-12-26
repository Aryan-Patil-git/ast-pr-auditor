"""Deterministic AST-aware static rules.

Every rule is a small function over a :class:`ParsedFile`.  Rules only inspect
the tree-sitter AST (never raw regular expressions over the whole file, except
for literal-string checks on the exact AST node text), which keeps them fast and
free of comment/string false positives.  ``run_rules`` executes all rules that
apply to the file's language and returns findings sorted by location.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, Optional

from tree_sitter import Node

from ..models import Finding, RuleInfo, normalize_severity
from ..parser import ParsedFile, RiskyNode, Symbol, call_callee, last_segment, walk_named

CheckFn = Callable[[ParsedFile], list[Finding]]


@dataclass(frozen=True)
class Rule:
    info: RuleInfo
    check: CheckFn


_RULES: list[Rule] = []


def _register(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    languages: tuple[str, ...],
    description: str,
    cwe: tuple[str, ...] = (),
) -> Callable[[CheckFn], CheckFn]:
    def decorator(fn: CheckFn) -> CheckFn:
        _RULES.append(
            Rule(
                RuleInfo(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category=category,
                    languages=languages,
                    description=description,
                    cwe=cwe,
                ),
                fn,
            )
        )
        return fn

    return decorator


def all_rules() -> list[RuleInfo]:
    return [rule.info for rule in _RULES]


def rule_by_id(rule_id: str) -> Optional[RuleInfo]:
    for rule in _RULES:
        if rule.info.rule_id == rule_id:
            return rule.info
    return None


def rules_for_language(language: str) -> list[Rule]:
    return [rule for rule in _RULES if language in rule.info.languages]


def run_rules(parsed: ParsedFile) -> list[Finding]:
    """Run every deterministic rule applicable to *parsed* and return findings."""
    findings: list[Finding] = []
    for rule in rules_for_language(parsed.language):
        findings.extend(rule.check(parsed))
    findings.sort(key=Finding.sort_key)
    return findings


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _text(node: Optional[Node]) -> str:
    if node is None:
        return ""
    return node.text.decode("utf-8", errors="replace") if node.text else ""


_WS_RE = re.compile(r"\s+")
_OP_SPACE_RE = re.compile(r"\s*(::|->|\.)\s*")


def _collapse(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _compact(text: str) -> str:
    return _OP_SPACE_RE.sub(r"\1", _collapse(text))


def _strip_all_ws(text: str) -> str:
    return _WS_RE.sub("", text)


def _snippet(pf: ParsedFile, line: int, limit: int = 200) -> Optional[str]:
    text = pf.line_text(line).strip()
    return text[:limit] if text else None


def _finding(
    pf: ParsedFile,
    *,
    rule_id: str,
    severity: str,
    category: str,
    line: int,
    explanation: str,
    suggested_fix: str,
    symbol: Optional[str] = None,
    end_line: Optional[int] = None,
    column: int = 1,
    snippet: Optional[str] = ...,  # type: ignore[assignment]
) -> Finding:
    resolved_symbol = symbol if symbol is not None else pf.enclosing_symbol_name(line)
    if snippet is ...:  # type: ignore[comparison-overlap]
        snippet = _snippet(pf, line)
    return Finding(
        rule_id=rule_id,
        severity=normalize_severity(severity),
        category=category,
        file=pf.file_path,
        line=max(int(line), 1),
        column=max(int(column), 1),
        end_line=max(int(end_line or line), 1),
        enclosing_symbol=resolved_symbol,
        explanation=explanation,
        suggested_fix=suggested_fix,
        snippet=snippet,
        source="rule",
    )


def _node_in_range(inner: Node, outer: Optional[Node]) -> bool:
    if outer is None:
        return False
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _contains(outer: Node, inner: Node) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _function_node_for_byte(pf: ParsedFile, byte_offset: int) -> Optional[tuple[Symbol, Node]]:
    best: Optional[tuple[Symbol, Node]] = None
    best_span: Optional[int] = None
    for sym, node in pf.function_nodes():
        if node.start_byte <= byte_offset <= node.end_byte:
            span = node.end_byte - node.start_byte
            if best_span is None or span < best_span:
                best = (sym, node)
                best_span = span
    return best


# ===========================================================================
# Python rules
# ===========================================================================


@_register(
    "PY001",
    "Dynamic code execution (eval/exec)",
    "critical",
    "code-injection",
    ("python",),
    "Calls to built-in eval()/exec() execute arbitrary Python code; untrusted input becomes remote code execution.",
    ("CWE-95",),
)
def check_python_eval_exec(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for call in pf.calls:
        if call.callee_expr not in ("eval", "exec"):
            continue
        if call.callee_expr == "eval":
            explanation = (
                "eval() compiles and runs its argument as a Python expression. If any part of the "
                "string can be influenced by a user, request, file or database value, an attacker "
                "can execute arbitrary Python code in this process (CWE-95)."
            )
            fix = (
                "Replace eval() with ast.literal_eval() for parsing literal data, json.loads() "
                "for structured data, or an explicit dispatch table. Never evaluate strings built "
                "from untrusted input."
            )
        else:
            explanation = (
                "exec() runs its argument as arbitrary Python statements. User-controlled input "
                "reaching exec() gives an attacker full code execution inside the application "
                "(CWE-95)."
            )
            fix = (
                "Avoid exec() and implement the behaviour with ordinary functions or a small "
                "explicit dispatch table. If code generation is unavoidable, never let untrusted "
                "input reach the executed string."
            )
        findings.append(
            _finding(
                pf,
                rule_id="PY001",
                severity="critical",
                category="code-injection",
                line=call.line,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings


_UNSAFE_DESERIALIZATION: dict[str, tuple[str, str]] = {
    "pickle.loads": ("pickle", "pickle"),
    "pickle.load": ("pickle", "pickle"),
    "pickle.Unpickler": ("pickle", "pickle"),
    "_pickle.loads": ("pickle", "pickle"),
    "_pickle.load": ("pickle", "pickle"),
    "cPickle.loads": ("pickle", "pickle"),
    "cPickle.load": ("pickle", "pickle"),
    "dill.loads": ("dill", "dill"),
    "dill.load": ("dill", "dill"),
    "marshal.loads": ("marshal", "marshal"),
    "marshal.load": ("marshal", "marshal"),
    "shelve.open": ("shelve", "shelve"),
    "jsonpickle.decode": ("jsonpickle", "jsonpickle"),
    "yaml.load": ("yaml", "PyYAML"),
    "yaml.load_all": ("yaml", "PyYAML"),
    "yaml.unsafe_load": ("yaml", "PyYAML"),
    "yaml.unsafe_load_all": ("yaml", "PyYAML"),
}


@_register(
    "PY002",
    "Unsafe deserialization",
    "high",
    "insecure-deserialization",
    ("python",),
    "pickle, marshal, dill, shelve, jsonpickle and yaml.load can construct arbitrary objects and execute attacker-controlled code.",
    ("CWE-502",),
)
def check_python_deserialization(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for node in walk_named(pf.tree.root_node):
        if node.type != "call":
            continue
        fn = node.child_by_field_name("function")
        if fn is None:
            continue
        full = _compact(_text(fn))
        entry = _UNSAFE_DESERIALIZATION.get(full)
        if entry is None:
            continue
        _, library = entry
        call_text = _text(node)
        if library == "PyYAML":
            if "SafeLoader" in call_text or "CSafeLoader" in call_text or "BaseLoader" in call_text:
                continue
            # yaml.load(stream, Loader=yaml.SafeLoader) is handled above; any other loader is unsafe.
        explanation = (
            f"`{full}()` deserializes data by reconstructing arbitrary Python objects. An attacker "
            "who controls the serialized bytes can trigger arbitrary code execution during "
            f"deserialization ({library}, CWE-502)."
        )
        fix = (
            "Use a data-only format such as JSON (json.loads) whenever possible. If "
            f"{library} serialization is required, only deserialize data from a trusted source, "
            "authenticate it first (e.g., HMAC signature) and prefer safer APIs such as "
            "yaml.safe_load()."
        )
        findings.append(
            _finding(
                pf,
                rule_id="PY002",
                severity="high",
                category="insecure-deserialization",
                line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                column=node.start_point[1] + 1,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings


_SHELL_TRUE_RE = re.compile(r"\bshell\s*=\s*(?:True|1)\b")
_PY_ALWAYS_SHELL = {
    "system",
    "popen",
    "getoutput",
    "getstatusoutput",
    "create_subprocess_shell",
}
_PY_SHELL_KEYWORD_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}


@_register(
    "PY003",
    "Shell command injection risk",
    "high",
    "command-injection",
    ("python",),
    "os.system/os.popen, asyncio.create_subprocess_shell and subprocess calls with shell=True invoke a shell and allow command injection.",
    ("CWE-78",),
)
def check_python_subprocess(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for risky in pf.risky_of("subprocess"):
        full = _compact(risky.name)
        base = last_segment(full)
        text = risky.text
        if base in _PY_ALWAYS_SHELL:
            via_shell = True
        elif base in _PY_SHELL_KEYWORD_FUNCS:
            via_shell = bool(_SHELL_TRUE_RE.search(text))
        else:
            via_shell = False
        if not via_shell:
            continue
        if base == "system":
            explanation = (
                f"`{full}()` executes its command string through the system shell. If any part of "
                "the command comes from user input, shell metacharacters (; | && $() ``) let an "
                "attacker run arbitrary commands (CWE-78)."
            )
            fix = (
                "Use subprocess.run([...], shell=False, check=True) with an explicit argument list "
                "instead of a shell command string, and validate any dynamic arguments."
            )
        else:
            explanation = (
                f"`{full}()` is invoked with shell=True, so the command string is interpreted by "
                "the system shell. Untrusted input containing shell metacharacters can execute "
                "arbitrary commands (CWE-78)."
            )
            fix = (
                "Pass an argument list and keep shell=False (for example "
                "subprocess.run(['git', 'status'], check=True)); avoid the shell entirely or "
                "strictly allow-list inputs."
            )
        findings.append(
            _finding(
                pf,
                rule_id="PY003",
                severity="high",
                category="command-injection",
                line=risky.line,
                end_line=risky.end_line,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings


_SECRET_KEY_RE = re.compile(
    r"^(?:.*_)?(?:password|passwd|pwd|passphrase|secret|token|api_?key|apikey|access_?key|"
    r"private_?key|auth_?key|authorization|client_?secret|secret_?key|db_?password|db_?pass|db_?passwd)$"
)
_SECRET_KEY_EXCLUDE_SUFFIXES = (
    "_type",
    "_name",
    "_url",
    "_uri",
    "_path",
    "_file",
    "_filename",
    "_env",
    "_var",
    "_field",
    "_header",
    "_headers",
    "_id",
    "_prefix",
    "_suffix",
    "_length",
    "_len",
    "_min",
    "_max",
    "_regex",
    "_pattern",
    "_hint",
    "_label",
    "_placeholder",
    "_format",
    "_algo",
    "_algorithm",
    "_ttl",
    "_expiry",
    "_timeout",
    "_count",
    "_size",
    "_enabled",
    "_required",
    "_help",
    "_description",
    "_msg",
    "_message",
    "_hash",  # password_hash is a digest, not a secret literal we can judge
)
_SECRET_PLACEHOLDER_MARKERS = (
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "your_",
    "your-",
    "yourkey",
    "<your",
    "example",
    "placeholder",
    "dummy",
    "sample",
    "fake",
    "redacted",
    "notasecret",
    "not_a_secret",
    "todo",
    "fixme",
    "xxxx",
    "****",
    "...",
    "insert_",
    "enter_",
)
_SECRET_PLACEHOLDER_VALUES = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "none",
    "null",
    "true",
    "false",
    "undefined",
    "development",
    "production",
    "testing",
    "default",
    "localhost",
    "test1234",
    "test123",
    "passw0rd",
}


def _normalize_secret_key(key: str) -> str:
    key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key.strip())
    key = re.sub(r"[^A-Za-z0-9]+", "_", key).strip("_").lower()
    return key


def is_secret_key(key: str) -> bool:
    normalized = _normalize_secret_key(key)
    if not normalized:
        return False
    if normalized.endswith(_SECRET_KEY_EXCLUDE_SUFFIXES):
        return False
    return bool(_SECRET_KEY_RE.match(normalized))


def _string_literal_content(node: Optional[Node]) -> Optional[str]:
    """Return the literal content of a Python string node, or None if not a plain literal."""
    if node is None:
        return None
    if node.type == "concatenated_string":
        parts: list[str] = []
        for child in node.named_children:
            content = _string_literal_content(child)
            if content is None:
                return None
            parts.append(content)
        return "".join(parts)
    if node.type != "string":
        return None
    for child in node.named_children:
        if child.type == "interpolation":
            return None
    raw = _text(node)
    match = re.match(r"^[rRbBuUfF]*('''|\"\"\"|'|\")(.*)\1$", raw, re.S)
    if not match:
        return None
    return match.group(2)


_AUTH_SCHEME_PREFIX_RE = re.compile(r"^(?:Bearer|Basic|Token|ApiKey)\s+(\S+)$", re.I)


def looks_like_secret(value: str) -> bool:
    value = value.strip()
    auth_match = _AUTH_SCHEME_PREFIX_RE.match(value)
    if auth_match:
        value = auth_match.group(1)
    if len(value) < 6:
        return False
    if any(ch in value for ch in (" ", "\n", "\t", "\r")):
        return False
    lower = value.lower()
    if lower in _SECRET_PLACEHOLDER_VALUES:
        return False
    if any(marker in lower for marker in _SECRET_PLACEHOLDER_MARKERS):
        return False
    if value.startswith(("$", "<", "{", "%", "env:", "ENV", "${", "{{")):
        return False
    if re.fullmatch(r"(.)\1+", value):
        return False
    if re.fullmatch(r"(?:x+\*+|x{4,}|\*+|\.+)", lower):
        return False
    return True


@_register(
    "PY004",
    "Hardcoded secret literal",
    "high",
    "hardcoded-secret",
    ("python",),
    "A password, token, API key or similar secret is assigned a string literal directly in source code.",
    ("CWE-798",),
)
def check_python_hardcoded_secret(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []

    def emit(node: Node, key: str, value: str) -> None:
        explanation = (
            f"A hardcoded secret is assigned to '{key}' (literal value, {len(value)} characters). "
            "Anyone with repository access or a copy of the git history can read it, and rotating "
            "the credential requires a code change (CWE-798)."
        )
        fix = (
            "Load the secret at runtime from an environment variable or a secrets manager "
            "(for example os.environ['...']) and never commit real credentials. Rotate the exposed "
            "value and purge it from git history."
        )
        findings.append(
            _finding(
                pf,
                rule_id="PY004",
                severity="high",
                category="hardcoded-secret",
                line=node.start_point[0] + 1,
                column=node.start_point[1] + 1,
                explanation=explanation,
                suggested_fix=fix,
                snippet=f"<redacted: secret literal assigned to {key}>",
            )
        )

    def consider(node: Node, key: Optional[str], value_node: Optional[Node]) -> None:
        if not key or not is_secret_key(key):
            return
        content = _string_literal_content(value_node)
        if content is not None and looks_like_secret(content):
            emit(node, key, content)

    for node in walk_named(pf.tree.root_node):
        node_type = node.type
        if node_type == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                continue
            key: Optional[str] = None
            if left.type == "identifier":
                key = _text(left)
            elif left.type == "attribute":
                attr = left.child_by_field_name("attribute")
                key = _text(attr) if attr is not None else None
            elif left.type == "subscript":
                subscript = left.child_by_field_name("subscript")
                if subscript is not None and subscript.type == "string":
                    key = _string_literal_content(subscript)
            consider(node, key, right)
        elif node_type in ("keyword_argument", "default_parameter", "typed_default_parameter"):
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            consider(node, _text(name_node) if name_node is not None else None, value_node)
        elif node_type == "pair":
            key_node = node.child_by_field_name("key")
            value_node = node.child_by_field_name("value")
            if key_node is not None and key_node.type == "string":
                key = _string_literal_content(key_node)
                consider(node, key, value_node)
    findings.sort(key=Finding.sort_key)
    return findings


def _python_dynamic_string_reason(expr: Optional[Node], dynamic_vars: Optional[dict[str, str]] = None) -> Optional[str]:
    """Return why *expr* is a dynamically built string, or None for literals/unknowns."""
    if expr is None:
        return None
    node_type = expr.type
    if node_type == "parenthesized_expression":
        children = expr.named_children
        return _python_dynamic_string_reason(children[0], dynamic_vars) if children else None
    if node_type == "binary_operator":
        operator = expr.child_by_field_name("operator")
        op = _text(operator) if operator is not None else ""
        if op == "+":
            return "string concatenation with '+'"
        if op == "%":
            return "'%' string formatting"
        return None
    if node_type == "string":
        if any(child.type == "interpolation" for child in expr.named_children):
            return "f-string interpolation"
        return None
    if node_type == "call":
        fn = expr.child_by_field_name("function")
        if fn is not None and fn.type == "attribute":
            attr = fn.child_by_field_name("attribute")
            if attr is not None and _text(attr) == "format":
                obj = fn.child_by_field_name("object")
                if obj is not None and obj.type == "call":
                    obj_fn = obj.child_by_field_name("function")
                    if obj_fn is not None and last_segment(_compact(_text(obj_fn))) == "SQL":
                        return None
                return "str.format()"
        return None
    if node_type == "identifier" and dynamic_vars:
        return dynamic_vars.get(_text(expr))
    return None


def _python_sql_arg_reason(expr: Optional[Node], dynamic_vars: dict[str, str]) -> Optional[str]:
    reason = _python_dynamic_string_reason(expr, dynamic_vars)
    if reason is not None:
        return reason
    if expr is not None and expr.type == "call":
        fn = expr.child_by_field_name("function")
        if fn is not None and fn.type == "identifier" and _text(fn) in ("text", "raw"):
            args = expr.child_by_field_name("arguments")
            if args is not None and args.named_children:
                return _python_sql_arg_reason(args.named_children[0], dynamic_vars)
    return None


def _python_dynamic_vars_in_scope(scope: Node) -> dict[str, str]:
    dynamic: dict[str, str] = {}
    for node in walk_named(scope, skip_types=("function_definition", "class_definition", "lambda")):
        if node.type == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                reason = _python_dynamic_string_reason(right, None)
                if reason is not None:
                    dynamic[_text(left)] = reason
                else:
                    dynamic.pop(_text(left), None)
        elif node.type == "augmented_assignment":
            left = node.child_by_field_name("left")
            operator = node.child_by_field_name("operator")
            if left is not None and left.type == "identifier" and _text(operator) == "+=":
                dynamic[_text(left)] = "in-place '+=' concatenation"
    return dynamic


@_register(
    "PY005",
    "SQL injection via dynamic query string",
    "high",
    "sql-injection",
    ("python",),
    "A SQL statement passed to execute()/executemany()/raw() is built with concatenation, %, f-strings, .format() or a variable holding such an expression.",
    ("CWE-89",),
)
def check_python_sql_injection(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for risky in pf.risky_of("sql_call"):
        call_node = pf.node_for_risky(risky)
        if call_node is None:
            continue
        args = call_node.child_by_field_name("arguments")
        if args is None or not args.named_children:
            continue
        scope: Node = pf.tree.root_node
        ancestor = call_node.parent
        while ancestor is not None:
            if ancestor.type in ("function_definition", "lambda"):
                scope = ancestor
                break
            ancestor = ancestor.parent
        dynamic_vars = _python_dynamic_vars_in_scope(scope)
        reason = _python_sql_arg_reason(args.named_children[0], dynamic_vars)
        if reason is None:
            continue
        explanation = (
            f"The SQL statement passed to `{_compact(risky.name)}()` is built with {reason}. "
            "When any interpolated value comes from a request, parameter or database row, an "
            "attacker can change the query structure (SQL injection, CWE-89)."
        )
        fix = (
            "Use parameterized queries with placeholders and pass values separately, e.g. "
            "cursor.execute('SELECT ... WHERE name = ?', (name,)) or SQLAlchemy text() with "
            ":param bindings. Never embed values by concatenation, %, f-strings or .format()."
        )
        findings.append(
            _finding(
                pf,
                rule_id="PY005",
                severity="high",
                category="sql-injection",
                line=risky.line,
                end_line=risky.end_line,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings


_LOCK_RELEASE_OK = {"release", "unlock"}  # noqa: F841 - kept for documentation clarity


@_register(
    "PY006",
    "Lock acquired without release",
    "medium",
    "concurrency",
    ("python",),
    "lock.acquire() is called in a function that never calls lock.release() on the same lock; an early return or exception leaves the lock held.",
    ("CWE-667",),
)
def check_python_lock_release(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    acquire_nodes: list[tuple[RiskyNode, str, tuple[Symbol, Node]]] = []
    for risky in pf.risky_of("lock_acquire"):
        full = _strip_all_ws(_compact(risky.name))
        receiver = full.rsplit(".", 1)[0] if "." in full else full
        located = _function_node_for_byte(pf, risky.start_byte)
        if located is None:
            continue
        acquire_nodes.append((risky, receiver, located))
    release_by_function: dict[tuple[int, int], list[tuple[str, str]]] = {}
    for risky in pf.risky_of("lock_release"):
        full = _strip_all_ws(_compact(risky.name))
        receiver = full.rsplit(".", 1)[0] if "." in full else full
        located = _function_node_for_byte(pf, risky.start_byte)
        if located is None:
            continue
        sym, node = located
        release_by_function.setdefault((node.start_byte, node.end_byte), []).append((receiver, risky.name))
    for risky, receiver, (sym, node) in acquire_nodes:
        key = (node.start_byte, node.end_byte)
        releases = release_by_function.get(key, [])
        if any(rel_receiver == receiver for rel_receiver, _ in releases):
            continue
        lock_label = receiver or "lock"
        explanation = (
            f"`{risky.name}()` acquires lock `{lock_label}` inside `{sym.qualified_name}`, but no "
            "matching release()/unlock() call exists in the same function. Every return or "
            "exception after this line would leave the lock held, so other threads deadlock "
            "(CWE-667)."
        )
        fix = (
            "Use a context manager (`with lock:`) so the lock is always released, or wrap the "
            "critical section in try/finally and call release() in the finally block."
        )
        findings.append(
            _finding(
                pf,
                rule_id="PY006",
                severity="medium",
                category="concurrency",
                line=risky.line,
                end_line=risky.end_line,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
                symbol=sym.qualified_name,
            )
        )
    return findings


# ===========================================================================
# C / C++ rules
# ===========================================================================

_C_LANGUAGES = ("c", "cpp")

_C_ALLOC_FUNCS = {
    "malloc",
    "calloc",
    "realloc",
    "aligned_alloc",
    "valloc",
    "strdup",
    "strndup",
    "_strdup",
}

_C_BENIGN_POINTER_USES = {
    "free",
    "memset",
    "memcpy",
    "memmove",
    "strcpy",
    "strncpy",
    "strlcpy",
    "strcat",
    "strncat",
    "snprintf",
    "sprintf",
    "vsnprintf",
    "printf",
    "fprintf",
    "puts",
    "fputs",
    "fgets",
    "fread",
    "strlen",
    "strnlen",
    "strcmp",
    "strncmp",
    "strchr",
    "strrchr",
    "strstr",
    "atoi",
    "atol",
    "strtol",
    "strtoul",
    "sscanf",
    "assert",
    "bzero",
    "explicit_bzero",
}

_DANGEROUS_BUFFER_EXPLANATIONS: dict[str, tuple[str, str]] = {
    "strcpy": (
        "`strcpy()` copies until the source NUL terminator without knowing the destination size; "
        "a longer source overwrites adjacent memory (stack/heap buffer overflow, CWE-120).",
        "Use `snprintf(dst, sizeof dst, \"%s\", src)` or a length-checked copy such as "
        "`strlcpy`/`strncpy` followed by explicit NUL termination.",
    ),
    "strcat": (
        "`strcat()` appends without checking the remaining space in the destination buffer; a long "
        "source overflows the buffer (CWE-120).",
        "Use `snprintf(dst + strlen(dst), sizeof dst - strlen(dst), \"%s\", src)` or track the "
        "remaining capacity explicitly with a bounded copy.",
    ),
    "sprintf": (
        "`sprintf()` writes a formatted string into the destination with no length limit; long "
        "formatted output overflows the buffer (CWE-120).",
        "Use `snprintf(dst, sizeof dst, fmt, ...)` and check that the return value is not negative "
        "and smaller than the destination size.",
    ),
    "vsprintf": (
        "`vsprintf()` formats a va_list into the destination with no length limit; long output "
        "overflows the buffer (CWE-120).",
        "Use `vsnprintf(dst, sizeof dst, fmt, ap)` and check its return value.",
    ),
    "gets": (
        "`gets()` reads an unbounded line from stdin into the buffer and cannot be used safely; it "
        "is a classic remote stack overflow primitive (CWE-242).",
        "Replace `gets(buf)` with `fgets(buf, sizeof buf, stdin)` and strip the trailing newline.",
    ),
}


def _unwrap_c_expr(node: Optional[Node]) -> Optional[Node]:
    current = node
    while current is not None and current.type in ("parenthesized_expression", "cast_expression"):
        if current.type == "cast_expression":
            inner = current.child_by_field_name("value")
            if inner is None:
                named = current.named_children
                inner = named[-1] if named else None
        else:
            named = current.named_children
            inner = named[0] if named else None
        if inner is None:
            return current
        current = inner
    return current


def _c_call_arguments(call_node: Node) -> list[Node]:
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return []
    return list(args.named_children)


def _c_is_string_literal_expr(expr: Optional[Node]) -> bool:
    node = _unwrap_c_expr(expr)
    if node is None:
        return False
    if node.type in ("string_literal", "raw_string_literal"):
        return True
    if node.type == "concatenated_string":
        children = list(node.named_children)
        return bool(children) and all(_c_is_string_literal_expr(child) for child in children)
    return False


def _c_pointer_identifier(node: Optional[Node]) -> Optional[str]:
    if node is None:
        return None
    if node.type in ("identifier", "field_identifier"):
        return _text(node)
    if node.type in ("parameter_declaration", "function_declarator", "function_definition"):
        return None
    inner = node.child_by_field_name("declarator")
    if inner is not None:
        return _c_pointer_identifier(inner)
    if node.type in (
        "pointer_declarator",
        "reference_declarator",
        "parenthesized_declarator",
        "init_declarator",
        "array_declarator",
    ):
        for child in node.named_children:
            resolved = _c_pointer_identifier(child)
            if resolved:
                return resolved
    return None


def _c_calls_in_function(pf: ParsedFile, fnode: Node) -> Iterator[tuple[Node, str, str]]:
    language = pf.language
    for node in walk_named(fnode, skip_types=("lambda_expression",)):
        if node.type != "call_expression":
            continue
        base, full = call_callee(node, language)
        if base:
            yield node, base, full or base


@_register(
    "C001",
    "Dangerous unbounded string function",
    "high",
    "buffer-overflow",
    _C_LANGUAGES,
    "Use of strcpy, strcat, sprintf, vsprintf or gets, which perform no destination bounds checking (gets is critical).",
    ("CWE-120", "CWE-242"),
)
def check_c_dangerous_functions(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for sym, fnode in pf.function_nodes():
        for node, base, full in _c_calls_in_function(pf, fnode):
            if base not in _DANGEROUS_BUFFER_EXPLANATIONS:
                continue
            explanation, fix = _DANGEROUS_BUFFER_EXPLANATIONS[base]
            severity = "critical" if base == "gets" else "high"
            findings.append(
                _finding(
                    pf,
                    rule_id="C001",
                    severity=severity,
                    category="buffer-overflow",
                    line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    column=node.start_point[1] + 1,
                    explanation=explanation,
                    suggested_fix=fix,
                    symbol=sym.qualified_name,
                )
            )
    return findings


_C_COMMAND_FUNCS = {"system", "popen", "_popen", "_wsystem"}


@_register(
    "C002",
    "Shell command execution",
    "high",
    "command-injection",
    _C_LANGUAGES,
    "system()/popen() pass a command string to the system shell; untrusted input can inject arbitrary commands.",
    ("CWE-78",),
)
def check_c_command_execution(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for sym, fnode in pf.function_nodes():
        for node, base, full in _c_calls_in_function(pf, fnode):
            if base not in _C_COMMAND_FUNCS:
                continue
            explanation = (
                f"`{full}()` runs a command through the system shell. If any part of the command "
                "string is derived from user or network input, shell metacharacters allow an "
                "attacker to execute arbitrary programs (CWE-78)."
            )
            fix = (
                "Avoid invoking a shell: use fork + execve/execvp or posix_spawn with an explicit "
                "argv array, and allow-list the program and its arguments."
            )
            findings.append(
                _finding(
                    pf,
                    rule_id="C002",
                    severity="high",
                    category="command-injection",
                    line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    column=node.start_point[1] + 1,
                    explanation=explanation,
                    suggested_fix=fix,
                    symbol=sym.qualified_name,
                )
            )
    return findings


_C_SQL_ARG_INDEX: dict[str, int] = {
    "mysql_query": 1,
    "mysql_real_query": 1,
    "PQexec": 1,
    "PQexecParams": 1,
    "PQexecPrepared": 1,
    "sqlite3_exec": 1,
    "sqlite3_prepare": 1,
    "sqlite3_prepare_v2": 1,
    "SQLExecDirectA": 1,
    "SQLExecDirectW": 1,
    "PQprepare": 2,
}


@_register(
    "C005",
    "Non-literal SQL query",
    "high",
    "sql-injection",
    _C_LANGUAGES,
    "A SQL execution API receives a query that is not a string literal (built from a variable, call or concatenation), the typical shape of SQL injection.",
    ("CWE-89",),
)
def check_c_sql_injection(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for sym, fnode in pf.function_nodes():
        literal_vars: dict[str, bool] = {}
        for inner in walk_named(fnode, skip_types=("lambda_expression",)):
            if inner.type == "init_declarator":
                name = _c_pointer_identifier(inner.child_by_field_name("declarator"))
                value = inner.child_by_field_name("value")
                if name and value is not None:
                    literal_vars[name] = _c_is_string_literal_expr(value)
            elif inner.type == "assignment_expression":
                left = inner.child_by_field_name("left")
                right = inner.child_by_field_name("right")
                if left is not None and left.type == "identifier" and right is not None:
                    literal_vars[_text(left)] = _c_is_string_literal_expr(right)
        for node, base, full in _c_calls_in_function(pf, fnode):
            if base not in _C_SQL_ARG_INDEX:
                continue
            args = _c_call_arguments(node)
            index = _C_SQL_ARG_INDEX[base]
            if len(args) <= index:
                continue
            query_expr = _unwrap_c_expr(args[index])
            if query_expr is None:
                continue
            if _c_is_string_literal_expr(query_expr):
                continue
            if query_expr.type == "identifier" and literal_vars.get(_text(query_expr)) is True:
                continue
            explanation = (
                f"The SQL query passed to `{base}()` is not a string literal (it comes from a "
                "variable, function call or expression). If any piece of it is attacker-controlled "
                "this is SQL injection (CWE-89)."
            )
            fix = (
                "Use prepared statements with bound parameters (sqlite3_prepare_v2 + "
                "sqlite3_bind_*, mysql_stmt_prepare, PQexecParams) and never build SQL text by "
                "concatenating or formatting input."
            )
            findings.append(
                _finding(
                    pf,
                    rule_id="C005",
                    severity="high",
                    category="sql-injection",
                    line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    column=node.start_point[1] + 1,
                    explanation=explanation,
                    suggested_fix=fix,
                    symbol=sym.qualified_name,
                )
            )
    return findings


def _c_alloc_target(alloc_node: Node) -> Optional[str]:
    cur = alloc_node
    while cur.parent is not None and cur.parent.type in ("parenthesized_expression", "cast_expression"):
        cur = cur.parent
    parent = cur.parent
    if parent is None:
        return None
    if parent.type == "init_declarator":
        value = parent.child_by_field_name("value")
        if value is None or not _contains(value, alloc_node):
            return None
        declaration = parent.parent
        if declaration is not None:
            decl_text = _text(declaration)
            if any(token in decl_text for token in ("unique_ptr", "shared_ptr", "auto_ptr", "weak_ptr")):
                return None
        return _c_pointer_identifier(parent.child_by_field_name("declarator"))
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        right = parent.child_by_field_name("right")
        if left is None or right is None or not _contains(right, alloc_node):
            return None
        if left.type == "identifier":
            return _text(left)
        return None
    return None


def _c_pointer_released(fnode: Node, var: str) -> bool:
    for node in walk_named(fnode, skip_types=("lambda_expression",)):
        if node.type == "call_expression":
            base, _ = call_callee(node, "c")
            if base == "free":
                args = _c_call_arguments(node)
                if len(args) == 1:
                    arg = _unwrap_c_expr(args[0])
                    if arg is not None and arg.type == "identifier" and _text(arg) == var:
                        return True
        elif node.type == "delete_expression":
            children = node.named_children
            if children:
                operand = _unwrap_c_expr(children[-1])
                if operand is not None and operand.type == "identifier" and _text(operand) == var:
                    return True
    return False


def _c_occurrence_escapes(ident: Node, fnode: Node) -> bool:
    laundered = False
    cur: Node = ident
    while True:
        parent = cur.parent
        if parent is None or parent is fnode or parent.type == "compound_statement":
            return False
        ptype = parent.type
        if ptype in ("parenthesized_expression", "cast_expression"):
            cur = parent
            continue
        if ptype == "pointer_expression":
            op = parent.child_by_field_name("operator")
            if op is not None and _text(op) == "*":
                laundered = True
            cur = parent
            continue
        if ptype in ("field_expression", "subscript_expression", "unary_expression", "sizeof_expression"):
            laundered = True
            cur = parent
            continue
        if ptype == "binary_expression":
            laundered = True
            cur = parent
            continue
        if ptype == "call_expression":
            fn = parent.child_by_field_name("function")
            if fn is not None and _contains(fn, cur):
                return True
            base, _ = call_callee(parent, "c")
            if base in _C_BENIGN_POINTER_USES:
                laundered = True
                cur = parent
                continue
            return True
        if ptype == "init_declarator":
            declarator = parent.child_by_field_name("declarator")
            if _node_in_range(cur, declarator):
                return False
            return not laundered
        if ptype == "assignment_expression":
            right = parent.child_by_field_name("right")
            if _node_in_range(cur, right):
                return not laundered
            return False
        if ptype == "return_statement":
            return not laundered
        if ptype in ("initializer_list", "initializer_pair", "compound_literal_expression"):
            return True
        if ptype == "conditional_expression":
            condition = parent.child_by_field_name("condition")
            if _node_in_range(cur, condition):
                laundered = True
            cur = parent
            continue
        if ptype == "lambda_expression":
            return True
        if ptype in (
            "expression_statement",
            "if_statement",
            "while_statement",
            "for_statement",
            "switch_statement",
            "do_statement",
            "condition_clause",
            "declaration",
            "labeled_statement",
            "case_statement",
            "else_clause",
            "break_statement",
            "continue_statement",
        ):
            return False
        cur = parent


def _c_pointer_escapes(fnode: Node, var: str, alloc_node: Node) -> bool:
    for node in walk_named(fnode, skip_types=("lambda_expression",)):
        if node.type != "identifier" or _text(node) != var:
            continue
        if _contains(alloc_node, node):
            continue
        # Skip the declarator that introduces the variable itself.
        parent = node.parent
        is_declaration = False
        while parent is not None and parent is not fnode:
            if parent.type == "init_declarator":
                declarator = parent.child_by_field_name("declarator")
                if _node_in_range(node, declarator):
                    is_declaration = True
                break
            if parent.type in (
                "declaration",
                "parameter_declaration",
                "function_definition",
                "compound_statement",
                "expression_statement",
            ):
                break
            parent = parent.parent
        if is_declaration:
            continue
        if _c_occurrence_escapes(node, fnode):
            return True
    return False


@_register(
    "C003",
    "Heap memory leak",
    "high",
    "memory-leak",
    _C_LANGUAGES,
    "Memory from malloc/calloc/realloc/strdup or new is stored in a local pointer that is never freed, returned or stored elsewhere in the function.",
    ("CWE-401",),
)
def check_c_memory_leak(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for sym, fnode in pf.function_nodes():
        for node in walk_named(fnode, skip_types=("lambda_expression",)):
            func: Optional[str] = None
            if node.type == "call_expression":
                base, full = call_callee(node, pf.language)
                if base in _C_ALLOC_FUNCS:
                    simplified = (full or "").replace("std::", "").lstrip(":")
                    if simplified == base:
                        func = base
            elif node.type == "new_expression":
                func = "new"
            if func is None:
                continue
            var = _c_alloc_target(node)
            if var is None:
                continue
            if _c_pointer_released(fnode, var):
                continue
            if _c_pointer_escapes(fnode, var, node):
                continue
            releaser = "delete[]" if func == "new" and "[" in _text(node) else ("delete" if func == "new" else "free")
            explanation = (
                f"Memory allocated with `{func}()` into local pointer `{var}` is never freed, "
                f"returned, or stored anywhere in `{sym.qualified_name}`. Every call to this "
                "function leaks that allocation, eventually exhausting memory (CWE-401)."
            )
            fix = (
                f"Release `{var}` with `{releaser}({var})` on every exit path (including error "
                "paths), return ownership to the caller, or manage it with an RAII smart pointer / "
                "cleanup attribute."
            )
            findings.append(
                _finding(
                    pf,
                    rule_id="C003",
                    severity="high",
                    category="memory-leak",
                    line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    column=node.start_point[1] + 1,
                    explanation=explanation,
                    suggested_fix=fix,
                    symbol=sym.qualified_name,
                )
            )
    return findings


_ACQUIRE_TO_RELEASE: dict[str, tuple[str, ...]] = {
    "pthread_mutex_lock": ("pthread_mutex_unlock",),
    "pthread_rwlock_wrlock": ("pthread_rwlock_unlock",),
    "pthread_rwlock_rdlock": ("pthread_rwlock_unlock",),
    "pthread_spin_lock": ("pthread_spin_unlock",),
    "mtx_lock": ("mtx_unlock",),
    "EnterCriticalSection": ("LeaveCriticalSection",),
    "AcquireSRWLockExclusive": ("ReleaseSRWLockExclusive",),
    "AcquireSRWLockShared": ("ReleaseSRWLockShared",),
}


def _c_arg_identity(arg: Optional[Node]) -> str:
    if arg is None:
        return ""
    unwrapped = _unwrap_c_expr(arg) or arg
    return _compact(_text(unwrapped)).lstrip("&").strip()


@_register(
    "C004",
    "Lock acquired without release",
    "medium",
    "concurrency",
    _C_LANGUAGES,
    "A pthread/Win32/C++ mutex lock is acquired without a matching unlock in the same function; early returns or exceptions deadlock other threads.",
    ("CWE-667",),
)
def check_c_lock_release(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    releases: list[tuple[Symbol, Node, str, str, str, RiskyNode]] = []
    for risky in pf.risky_of("lock_release"):
        node = pf.node_for_risky(risky)
        located = _function_node_for_byte(pf, risky.start_byte)
        if node is None or located is None:
            continue
        sym, fnode = located
        base = last_segment(_compact(risky.name))
        args = _c_call_arguments(node)
        releases.append((sym, fnode, base, _c_arg_identity(args[0] if args else None), _compact(risky.name), risky))

    for risky in pf.risky_of("lock_acquire"):
        node = pf.node_for_risky(risky)
        located = _function_node_for_byte(pf, risky.start_byte)
        if node is None or located is None:
            continue
        sym, fnode = located
        full = _compact(risky.name)
        base = last_segment(full)
        args = _c_call_arguments(node)
        released = False
        if base == "lock":
            receiver = full[: -len("lock")].rstrip(".:>") if full.endswith("lock") else ""
            expected_unlock = f"{receiver}.unlock" if receiver and not full.endswith("::lock") else f"{receiver}::unlock"
            for rel_sym, rel_node, rel_base, _rel_ident, rel_full, _ in releases:
                if rel_node is fnode and rel_base == "unlock" and rel_full in (expected_unlock, f"{receiver}.unlock", f"{receiver}::unlock"):
                    released = True
                    break
            lock_label = receiver or "mutex"
            expected_name = "unlock()"
        else:
            identity = _c_arg_identity(args[0] if args else None)
            lock_label = identity or "mutex"
            expected_names = _ACQUIRE_TO_RELEASE.get(base, ())
            expected_name = expected_names[0] if expected_names else "unlock"
            for rel_sym, rel_node, rel_base, rel_ident, _rel_full, _ in releases:
                if rel_node is fnode and rel_base in expected_names and (not identity or rel_ident == identity):
                    released = True
                    break
        if released:
            continue
        explanation = (
            f"`{full}()` acquires lock `{lock_label}` inside `{sym.qualified_name}`, but no "
            f"matching `{expected_name}` call exists in the same function. Any return or error "
            "path after this line leaves the lock held, so other threads block forever (CWE-667)."
        )
        fix = (
            "Release the lock on every exit path (a single cleanup block or goto-based unwinding), "
            "or use an RAII guard such as std::lock_guard / std::unique_lock in C++."
        )
        findings.append(
            _finding(
                pf,
                rule_id="C004",
                severity="medium",
                category="concurrency",
                line=risky.line,
                end_line=risky.end_line,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
                symbol=sym.qualified_name,
            )
        )
    return findings


# ===========================================================================
# Rust rules
# ===========================================================================


@_register(
    "RS001",
    "Unsafe Rust code",
    "medium",
    "memory-safety",
    ("rust",),
    "An unsafe block or unsafe fn bypasses Rust's memory-safety guarantees and needs manual justification and review.",
    ("CWE-242",),
)
def check_rust_unsafe(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for risky in pf.risky_of("unsafe"):
        if risky.name.startswith("unsafe fn"):
            explanation = (
                f"`{risky.name}` is an unsafe function: callers must manually uphold its safety "
                "invariants, and a mistake inside causes undefined behaviour that the borrow "
                "checker cannot catch (CWE-242)."
            )
        else:
            explanation = (
                "This `unsafe` block bypasses Rust's borrow checker and memory-safety guarantees. "
                "Dereferencing raw pointers, calling unsafe functions or transmuting types inside it "
                "can cause undefined behaviour if any invariant is violated (CWE-242)."
            )
        fix = (
            "Keep the unsafe block as small as possible, wrap it in a safe abstraction, and add a "
            "`// SAFETY:` comment documenting why the invariants hold. Prefer checked/safe APIs "
            "(bounds-checked indexing, Mutex, NonNull wrappers) where possible."
        )
        findings.append(
            _finding(
                pf,
                rule_id="RS001",
                severity="medium",
                category="memory-safety",
                line=risky.line,
                end_line=risky.end_line,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings


def _unwrap_rust(expr: Optional[Node]) -> Optional[Node]:
    current = expr
    depth = 0
    while current is not None and current.type in ("parenthesized_expression", "reference_expression") and depth < 8:
        children = current.named_children
        if not children:
            return current
        current = children[0] if current.type == "parenthesized_expression" else children[-1]
        depth += 1
    return current


def _rust_dynamic_reason(
    expr: Optional[Node], dyn_vars: Optional[dict[str, str]] = None, depth: int = 0
) -> Optional[str]:
    if expr is None or depth > 6:
        return None
    node = _unwrap_rust(expr)
    if node is None:
        return None
    node_type = node.type
    if node_type == "macro_invocation":
        macro = node.child_by_field_name("macro")
        name = last_segment(_compact(_text(macro))) if macro is not None else _compact(_text(node)).split("!", 1)[0]
        name = name.split("!", 1)[0]
        if name in ("format", "concat", "join"):
            return f"the `{name}!` macro"
        return None
    if node_type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is not None and _text(operator) == "+":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if _rust_is_stringish(left) or _rust_is_stringish(right):
                return "string concatenation with '+'"
        return None
    if node_type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is None:
            return None
        full = _compact(_text(fn))
        base = last_segment(full)
        if fn.type == "field_expression":
            receiver = fn.child_by_field_name("value")
            if base in ("to_string", "to_owned", "as_str", "concat", "join", "replace", "trim", "to_lowercase"):
                inner = _rust_dynamic_reason(receiver, dyn_vars, depth + 1)
                if inner:
                    return f"{inner} combined with .{base}()"
            return None
        if base in ("from", "from_utf8") and "String" in full:
            args = node.child_by_field_name("arguments")
            if args is not None:
                for arg in args.named_children:
                    inner = _rust_dynamic_reason(arg, dyn_vars, depth + 1)
                    if inner:
                        return f"String conversion of {inner}"
        return None
    if node_type == "identifier" and dyn_vars:
        return dyn_vars.get(_text(node))
    return None


def _rust_is_stringish(expr: Optional[Node]) -> bool:
    node = _unwrap_rust(expr)
    if node is None:
        return False
    if node.type in ("string_literal", "raw_string_literal"):
        return True
    if node.type == "macro_invocation":
        return _rust_dynamic_reason(node, None) is not None
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is not None and last_segment(_compact(_text(fn))) in ("to_string", "to_owned", "from"):
            return True
    return False


def _rust_pattern_identifier(pattern: Optional[Node]) -> Optional[str]:
    if pattern is None:
        return None
    if pattern.type == "identifier":
        return _text(pattern)
    if pattern.type in ("mut_pattern", "reference_pattern"):
        for child in pattern.named_children:
            resolved = _rust_pattern_identifier(child)
            if resolved:
                return resolved
    return None


def _rust_dynamic_vars_in_scope(scope: Node) -> dict[str, str]:
    dynamic: dict[str, str] = {}
    skip = ("function_item", "closure_expression", "impl_item", "struct_item", "enum_item", "trait_item")
    for node in walk_named(scope, skip_types=skip):
        if node.type == "let_declaration":
            name = _rust_pattern_identifier(node.child_by_field_name("pattern"))
            value = node.child_by_field_name("value")
            if name:
                reason = _rust_dynamic_reason(value, None)
                if reason is not None:
                    dynamic[name] = reason
                else:
                    dynamic.pop(name, None)
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                reason = _rust_dynamic_reason(right, None)
                if reason is not None:
                    dynamic[_text(left)] = reason
                else:
                    dynamic.pop(_text(left), None)
    return dynamic


@_register(
    "RS002",
    "SQL injection via dynamic query string",
    "high",
    "sql-injection",
    ("rust",),
    "A SQL query passed to sqlx/rusqlite/diesel execute/query APIs is built with format!, concat! or '+' instead of bound parameters.",
    ("CWE-89",),
)
def check_rust_sql_injection(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for risky in pf.risky_of("sql_call"):
        call_node = pf.node_for_risky(risky)
        if call_node is None:
            continue
        args = call_node.child_by_field_name("arguments")
        if args is None or not args.named_children:
            continue
        scope: Node = pf.tree.root_node
        ancestor = call_node.parent
        while ancestor is not None:
            if ancestor.type == "function_item":
                scope = ancestor
                break
            ancestor = ancestor.parent
        dynamic_vars = _rust_dynamic_vars_in_scope(scope)
        reason = _rust_dynamic_reason(args.named_children[0], dynamic_vars)
        if reason is None:
            continue
        explanation = (
            f"The SQL statement passed to `{_compact(risky.name)}()` is built with {reason}. "
            "When interpolated values originate from users or external data, an attacker can "
            "change the query structure (SQL injection, CWE-89)."
        )
        fix = (
            "Use bound parameters instead of formatting values into SQL, for example "
            "sqlx::query(\"SELECT ... WHERE id = $1\").bind(id) or "
            "conn.execute(\"SELECT ... WHERE id = ?1\", params![id])."
        )
        findings.append(
            _finding(
                pf,
                rule_id="RS002",
                severity="high",
                category="sql-injection",
                line=risky.line,
                end_line=risky.end_line,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings


_RUST_SHELL_COMMAND_RE = re.compile(
    r"Command\s*::\s*new\s*\(\s*\"(?:[^\"]*/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\"\s*\)"
)
_RUST_SHELL_FLAG_RE = re.compile(r"\"(?:-c|/C|/c|-Command|-command|-cmd)\"")


@_register(
    "RS003",
    "Shell command execution via std::process::Command",
    "high",
    "command-injection",
    ("rust",),
    "std::process::Command spawns a shell (sh -c, cmd /C, powershell -Command); interpolated input becomes shell code.",
    ("CWE-78",),
)
def check_rust_command_injection(pf: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for risky in pf.risky_of("subprocess"):
        call_node = pf.node_for_risky(risky)
        if call_node is None:
            continue
        full_name = _compact(risky.name)
        if not (full_name.endswith("Command::new") or full_name == "Command::new"):
            continue
        chain = call_node
        while True:
            cur = chain
            # Method chains are field_expression(receiver, field) nodes wrapping the call.
            while cur.parent is not None and cur.parent.type == "field_expression":
                field_expr = cur.parent
                value = field_expr.child_by_field_name("value")
                if value is None or not _node_in_range(cur, value):
                    break
                cur = field_expr
            parent = cur.parent
            if parent is None or parent.type != "call_expression":
                break
            fn = parent.child_by_field_name("function")
            if fn is None or not _node_in_range(cur, fn):
                break
            chain = parent
        text = _compact(_text(chain))
        if not _RUST_SHELL_COMMAND_RE.search(text) or not _RUST_SHELL_FLAG_RE.search(text):
            continue
        explanation = (
            "A shell (`sh -c` / `cmd /C` / `powershell -Command`) is spawned through "
            "`std::process::Command`. Any untrusted text placed in the command string is "
            "interpreted by the shell, allowing arbitrary command execution with shell "
            "metacharacters (CWE-78)."
        )
        fix = (
            "Spawn the target program directly instead of a shell: "
            "Command::new(program).args([...]); avoid -c//C and validate or allow-list any "
            "dynamic arguments."
        )
        findings.append(
            _finding(
                pf,
                rule_id="RS003",
                severity="high",
                category="command-injection",
                line=risky.line,
                end_line=chain.end_point[0] + 1,
                column=risky.column,
                explanation=explanation,
                suggested_fix=fix,
            )
        )
    return findings
