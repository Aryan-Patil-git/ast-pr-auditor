"""Tree-sitter parsing and AST extraction for Python, C, C++ and Rust.

Each language has a companion S-expression query file in ``queries/`` that
captures function/type definitions, call expressions, heap allocations, locks,
unsafe blocks, subprocess launches and SQL execution calls.  This module turns
those captures into plain dataclasses consumed by the SQLite index, the rules
engine and the LLM context builder.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator, Optional

from tree_sitter import Language, Node, Parser, Query, QueryCursor

QUERY_DIR = Path(__file__).resolve().parent / "queries"

LANGUAGE_ORDER: tuple[str, ...] = ("python", "c", "cpp", "rust")

EXTENSION_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cp": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".c++": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".h++": "cpp",
    ".rs": "rust",
}

LANGUAGE_LABELS: dict[str, str] = {
    "python": "Python",
    "c": "C",
    "cpp": "C++",
    "rust": "Rust",
}

CALLABLE_KINDS: tuple[str, ...] = ("function", "method")

_RISKY_CAPTURES: dict[str, str] = {
    "alloc.def": "allocation",
    "dealloc.def": "deallocation",
    "lock.acquire": "lock_acquire",
    "lock.release": "lock_release",
    "unsafe.def": "unsafe",
    "subprocess.call": "subprocess",
    "sql.call": "sql_call",
}


class ParseError(RuntimeError):
    """Raised when a file language is unsupported or its grammar is missing."""


def detect_language(file_path: str | Path) -> Optional[str]:
    return EXTENSION_LANGUAGE.get(Path(file_path).suffix.lower())


@lru_cache(maxsize=None)
def load_language(language: str) -> Language:
    """Load a tree-sitter grammar, importing the matching wheel lazily."""
    try:
        if language == "python":
            import tree_sitter_python as module  # type: ignore
        elif language == "c":
            import tree_sitter_c as module  # type: ignore
        elif language == "cpp":
            import tree_sitter_cpp as module  # type: ignore
        elif language == "rust":
            import tree_sitter_rust as module  # type: ignore
        else:
            raise ParseError(f"Unsupported language: {language!r}")
        return Language(module.language())
    except ParseError:
        raise
    except Exception as exc:  # pragma: no cover - exercised only when a wheel is missing
        raise ParseError(
            f"No tree-sitter grammar is available for {language!r} ({exc}). "
            "Install the wheels listed in requirements.txt."
        ) from exc


def available_languages() -> list[str]:
    """Return the languages whose grammars import successfully."""
    available: list[str] = []
    for name in LANGUAGE_ORDER:
        try:
            load_language(name)
            available.append(name)
        except ParseError:
            continue
    return available


@lru_cache(maxsize=None)
def load_query(language: str) -> Query:
    query_path = QUERY_DIR / f"{language}.scm"
    if not query_path.exists():  # pragma: no cover - packaging sanity check
        raise ParseError(f"Missing tree-sitter query file: {query_path}")
    source = query_path.read_text(encoding="utf-8")
    try:
        return Query(load_language(language), source)
    except Exception as exc:  # pragma: no cover
        raise ParseError(f"Failed to compile query for {language!r}: {exc}") from exc


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class Symbol:
    """A function, method or type definition extracted from source code."""

    file_path: str
    name: str
    qualified_name: str
    kind: str
    start_line: int
    end_line: int
    start_col: int = 1
    end_col: int = 1
    signature: str = ""
    language: str = ""
    parent: Optional[str] = None
    start_byte: int = 0
    end_byte: int = 0
    index: Optional[int] = None
    id: Optional[int] = None

    @property
    def is_callable(self) -> bool:
        return self.kind in CALLABLE_KINDS

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "qualified_name": self.qualified_name,
            "kind": self.kind,
            "file": self.file_path,
            "language": self.language,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "signature": self.signature,
            "parent": self.parent,
        }

    def to_row(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "qualified_name": self.qualified_name,
            "kind": self.kind,
            "file_path": self.file_path,
            "language": self.language,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "start_col": self.start_col,
            "end_col": self.end_col,
            "signature": self.signature,
            "parent": self.parent,
        }


@dataclass
class CallInfo:
    """A single call site, optionally attributed to an enclosing function."""

    caller_index: Optional[int]
    caller_qualified: Optional[str]
    callee_name: str
    callee_expr: str
    line: int
    file_path: str


@dataclass
class RiskyNode:
    """A risky AST node (allocation, lock, unsafe block, subprocess, SQL call)."""

    file_path: str
    language: str
    kind: str
    name: str
    line: int
    end_line: int
    column: int
    symbol: Optional[str]
    text: str
    start_byte: int = 0
    end_byte: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "line": self.line,
            "end_line": self.end_line,
            "enclosing_symbol": self.symbol,
        }


@dataclass
class ParsedFile:
    """Everything the auditor knows about one parsed source file."""

    file_path: str
    language: str
    source: bytes
    tree: Any
    symbols: list[Symbol] = field(default_factory=list)
    calls: list[CallInfo] = field(default_factory=list)
    risky: list[RiskyNode] = field(default_factory=list)
    sha1: str = ""
    size: int = 0
    _symbol_nodes: list[Node] = field(default_factory=list, repr=False)
    _function_nodes: list[tuple[int, Node]] = field(default_factory=list, repr=False)
    _risk_nodes: dict[tuple[str, int, int], Node] = field(default_factory=dict, repr=False)
    _lines: list[str] = field(default_factory=list, repr=False)

    # -- line helpers -------------------------------------------------------
    @property
    def lines(self) -> list[str]:
        return self._lines

    @property
    def line_count(self) -> int:
        return len(self._lines)

    def line_text(self, line: int) -> str:
        if 1 <= line <= len(self._lines):
            return self._lines[line - 1]
        return ""

    def text_of(self, node: Node) -> str:
        return _decode(self.source[node.start_byte : node.end_byte])

    # -- lookup helpers -----------------------------------------------------
    def function_nodes(self) -> list[tuple[Symbol, Node]]:
        return [(self.symbols[i], node) for i, node in self._function_nodes]

    def node_for(self, symbol: Symbol) -> Optional[Node]:
        if symbol.index is not None and 0 <= symbol.index < len(self._symbol_nodes):
            return self._symbol_nodes[symbol.index]
        return None

    def node_for_risky(self, risky: RiskyNode) -> Optional[Node]:
        return self._risk_nodes.get((risky.kind, risky.start_byte, risky.end_byte))

    def risky_of(self, *kinds: str) -> list[RiskyNode]:
        if not kinds:
            return list(self.risky)
        wanted = set(kinds)
        return [node for node in self.risky if node.kind in wanted]

    def _enclosing_index(
        self, start_byte: int, end_byte: int, *, functions_only: bool = False
    ) -> Optional[int]:
        best: Optional[int] = None
        best_span: Optional[int] = None
        for sym in self.symbols:
            if functions_only and not sym.is_callable:
                continue
            if sym.start_byte <= start_byte and sym.end_byte >= end_byte:
                span = sym.end_byte - sym.start_byte
                if best_span is None or span < best_span:
                    best = sym.index
                    best_span = span
        return best

    def enclosing_function_for_byte(self, byte_offset: int) -> Optional[Symbol]:
        idx = self._enclosing_index(byte_offset, byte_offset, functions_only=True)
        return self.symbols[idx] if idx is not None else None

    def symbol_at_line(self, line: int, *, functions_only: bool = False) -> Optional[Symbol]:
        """Return the innermost symbol whose line span contains *line*.

        Callables win over enclosing types; among equals the smallest span wins.
        """
        best: Optional[Symbol] = None
        best_key: Optional[tuple[int, int]] = None
        for sym in self.symbols:
            if functions_only and not sym.is_callable:
                continue
            if sym.start_line <= line <= sym.end_line:
                key = (0 if sym.is_callable else 1, sym.end_line - sym.start_line)
                if best_key is None or key < best_key:
                    best = sym
                    best_key = key
        return best

    def enclosing_callable(self, line: int) -> Optional[Symbol]:
        """Return the innermost function/method containing *line* (types ignored)."""
        best: Optional[Symbol] = None
        best_span: Optional[int] = None
        for sym in self.symbols:
            if not sym.is_callable:
                continue
            if sym.start_line <= line <= sym.end_line:
                span = sym.end_line - sym.start_line
                if best_span is None or span < best_span:
                    best = sym
                    best_span = span
        return best

    def enclosing_symbol_name(self, line: int) -> Optional[str]:
        sym = self.enclosing_callable(line) or self.symbol_at_line(line)
        return sym.qualified_name if sym is not None else None

    def callables(self) -> list[Symbol]:
        return [s for s in self.symbols if s.is_callable]

    def types(self) -> list[Symbol]:
        return [s for s in self.symbols if not s.is_callable]


# ---------------------------------------------------------------------------
# Text / node helpers
# ---------------------------------------------------------------------------

_WS_RE = re.compile(r"\s+")
_DOT_SPACE_RE = re.compile(r"\s*(::|->|\.)\s*")
_SEGMENT_RE = re.compile(r"(?:::|->|\.)")


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _text(node: Optional[Node]) -> str:
    if node is None:
        return ""
    return _decode(node.text)


def _collapse(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _compact_expr(text: str) -> str:
    """Collapse whitespace and remove spaces around member/scope operators."""
    return _DOT_SPACE_RE.sub(r"\1", _collapse(text))


def last_segment(expr: str) -> str:
    parts = [part for part in _SEGMENT_RE.split(expr) if part.strip()]
    return parts[-1].strip() if parts else expr.strip()


def iter_descendants(node: Node) -> Iterator[Node]:
    """Depth-first traversal of *node* and all of its named descendants."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        children = current.named_children
        for child in reversed(children):
            stack.append(child)


def walk_named(node: Node, *, skip_types: tuple[str, ...] = ()) -> Iterator[Node]:
    """Pre-order traversal that does not descend into nodes of *skip_types*."""
    stack = [node]
    while stack:
        current = stack.pop()
        if current is not node and current.type in skip_types:
            continue
        yield current
        for child in reversed(current.named_children):
            stack.append(child)


# ---------------------------------------------------------------------------
# Symbol extraction
# ---------------------------------------------------------------------------


def _python_symbol(node: Node, file_path: str, language: str, source: bytes) -> Optional[Symbol]:
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return None
    name = _text(name_node)
    enclosing: list[tuple[str, str]] = []
    ancestor = node.parent
    while ancestor is not None:
        if ancestor.type in ("class_definition", "function_definition"):
            anc_name = ancestor.child_by_field_name("name")
            if anc_name is not None:
                enclosing.append((ancestor.type, _text(anc_name)))
        ancestor = ancestor.parent
    enclosing.reverse()
    chain = [n for _, n in enclosing]
    qualified = ".".join(chain + [name])
    if node.type == "class_definition":
        kind = "class"
        class_chain = [n for t, n in enclosing if t == "class_definition"]
        parent = ".".join(class_chain) if class_chain else None
    else:
        scope = node.parent
        if scope is not None and scope.type == "decorated_definition":
            scope = scope.parent
        parent_is_class = (
            scope is not None
            and scope.type == "block"
            and scope.parent is not None
            and scope.parent.type == "class_definition"
        )
        kind = "method" if parent_is_class else "function"
        if parent_is_class and scope is not None:
            parent_node = scope.parent
            class_chain = []
            cur: Optional[Node] = parent_node
            while cur is not None:
                if cur.type == "class_definition":
                    nm = cur.child_by_field_name("name")
                    if nm is not None:
                        class_chain.append(_text(nm))
                cur = cur.parent
            class_chain.reverse()
            parent = ".".join(class_chain) if class_chain else None
        else:
            parent = None
    body = node.child_by_field_name("body")
    sig_end = body.start_byte if body is not None else node.end_byte
    signature = _collapse(_decode(source[node.start_byte : sig_end]))[:240]
    return Symbol(
        file_path=file_path,
        name=name,
        qualified_name=qualified,
        kind=kind,
        start_line=node.start_point[0] + 1,
        end_line=node.end_point[0] + 1,
        start_col=node.start_point[1] + 1,
        end_col=node.end_point[1] + 1,
        signature=signature,
        language=language,
        parent=parent,
        start_byte=node.start_byte,
        end_byte=node.end_byte,
    )


_C_TYPE_KIND = {
    "class_specifier": "class",
    "struct_specifier": "struct",
    "enum_specifier": "enum",
    "union_specifier": "union",
}


def _c_declarator_name(node: Optional[Node]) -> Optional[str]:
    if node is None:
        return None
    node_type = node.type
    if node_type in (
        "identifier",
        "field_identifier",
        "type_identifier",
        "destructor_name",
        "operator_name",
        "statement_identifier",
    ):
        return _collapse(_text(node))
    if node_type == "qualified_identifier":
        # Keep the qualifier (Shape::move) so the caller can derive name/parent.
        return _compact_expr(_text(node))
    if node_type == "template_function":
        name = node.child_by_field_name("name")
        return _c_declarator_name(name) if name is not None else _compact_expr(_text(node))
    if node_type in (
        "function_declarator",
        "pointer_declarator",
        "reference_declarator",
        "parenthesized_declarator",
        "init_declarator",
        "array_declarator",
        "attributed_declarator",
    ):
        inner = node.child_by_field_name("declarator")
        if inner is not None:
            resolved = _c_declarator_name(inner)
            if resolved:
                return resolved
    for child in node.named_children:
        if child.type in (
            "function_declarator",
            "pointer_declarator",
            "reference_declarator",
            "parenthesized_declarator",
            "identifier",
            "field_identifier",
            "qualified_identifier",
            "destructor_name",
            "operator_name",
            "template_function",
        ):
            resolved = _c_declarator_name(child)
            if resolved:
                return resolved
    return None


def _c_enclosing_types(node: Node) -> list[str]:
    chain: list[str] = []
    ancestor = node.parent
    while ancestor is not None:
        if ancestor.type in ("class_specifier", "struct_specifier", "union_specifier"):
            name_node = ancestor.child_by_field_name("name")
            if name_node is not None:
                chain.append(_compact_expr(_text(name_node)))
        ancestor = ancestor.parent
    chain.reverse()
    return chain


def _c_body_start(node: Node) -> Optional[int]:
    body = node.child_by_field_name("body")
    if body is not None:
        return body.start_byte
    for child in node.named_children:
        if child.type in ("field_declaration_list", "enumerator_list"):
            return child.start_byte
    return None


def _c_function_symbol(node: Node, file_path: str, language: str, source: bytes) -> Optional[Symbol]:
    raw_name = _c_declarator_name(node.child_by_field_name("declarator"))
    if not raw_name:
        return None
    class_chain = _c_enclosing_types(node)
    if "::" in raw_name:
        parent_part, _, base = raw_name.rpartition("::")
        parent = parent_part.strip() or None
        qualified = raw_name
        kind = "method"
    else:
        base = raw_name
        if class_chain:
            parent = "::".join(class_chain)
            qualified = "::".join(class_chain + [base])
            kind = "method"
        else:
            parent = None
            qualified = base
            kind = "function"
    body = node.child_by_field_name("body")
    sig_end = body.start_byte if body is not None else node.end_byte
    signature = _collapse(_decode(source[node.start_byte : sig_end]))[:240]
    return Symbol(
        file_path=file_path,
        name=base,
        qualified_name=qualified,
        kind=kind,
        start_line=node.start_point[0] + 1,
        end_line=node.end_point[0] + 1,
        start_col=node.start_point[1] + 1,
        end_col=node.end_point[1] + 1,
        signature=signature,
        language=language,
        parent=parent,
        start_byte=node.start_byte,
        end_byte=node.end_byte,
    )


def _c_type_symbol(node: Node, file_path: str, language: str, source: bytes) -> Optional[Symbol]:
    kind = _C_TYPE_KIND.get(node.type)
    if kind is None:
        return None
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return None
    body_start = _c_body_start(node)
    if body_start is None:
        return None  # forward declaration without a body
    name = _collapse(_text(name_node))
    chain = _c_enclosing_types(node)
    qualified = "::".join(chain + [name]) if chain else name
    parent = "::".join(chain) if chain else None
    signature = _collapse(_decode(source[node.start_byte : body_start]))[:200]
    return Symbol(
        file_path=file_path,
        name=name,
        qualified_name=qualified,
        kind=kind,
        start_line=node.start_point[0] + 1,
        end_line=node.end_point[0] + 1,
        start_col=node.start_point[1] + 1,
        end_col=node.end_point[1] + 1,
        signature=signature,
        language=language,
        parent=parent,
        start_byte=node.start_byte,
        end_byte=node.end_byte,
    )


def _rust_symbol(node: Node, file_path: str, language: str, source: bytes) -> Optional[Symbol]:
    node_type = node.type
    if node_type == "function_item":
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return None
        base = _text(name_node)
        scopes: list[tuple[str, str]] = []
        ancestor = node.parent
        while ancestor is not None:
            if ancestor.type == "impl_item":
                type_node = ancestor.child_by_field_name("type")
                if type_node is not None:
                    scopes.append(("impl", _collapse(_text(type_node))))
            elif ancestor.type == "trait_item":
                nm = ancestor.child_by_field_name("name")
                if nm is not None:
                    scopes.append(("trait", _text(nm)))
            elif ancestor.type == "function_item":
                nm = ancestor.child_by_field_name("name")
                if nm is not None:
                    scopes.append(("fn", _text(nm)))
            ancestor = ancestor.parent
        scopes.reverse()
        qualified = "::".join([s[1] for s in scopes] + [base])
        container = next((s for s in reversed(scopes) if s[0] in ("impl", "trait")), None)
        kind = "method" if container is not None else "function"
        parent = container[1] if container is not None else None
        body = node.child_by_field_name("body")
        sig_end = body.start_byte if body is not None else node.end_byte
        signature = _collapse(_decode(source[node.start_byte : sig_end]))[:240]
        return Symbol(
            file_path=file_path,
            name=base,
            qualified_name=qualified,
            kind=kind,
            start_line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            start_col=node.start_point[1] + 1,
            end_col=node.end_point[1] + 1,
            signature=signature,
            language=language,
            parent=parent,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
        )
    if node_type in ("struct_item", "enum_item", "union_item", "trait_item"):
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return None
        name = _collapse(_text(name_node))
        kind = {
            "struct_item": "struct",
            "enum_item": "enum",
            "union_item": "union",
            "trait_item": "trait",
        }[node_type]
        body = node.child_by_field_name("body")
        sig_end = body.start_byte if body is not None else node.end_byte
        signature = _collapse(_decode(source[node.start_byte : sig_end])).rstrip(";").strip()[:200]
        return Symbol(
            file_path=file_path,
            name=name,
            qualified_name=name,
            kind=kind,
            start_line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            start_col=node.start_point[1] + 1,
            end_col=node.end_point[1] + 1,
            signature=signature,
            language=language,
            parent=None,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
        )
    if node_type == "impl_item":
        type_node = node.child_by_field_name("type")
        if type_node is None:
            return None
        name = _collapse(_text(type_node))
        body = node.child_by_field_name("body")
        sig_end = body.start_byte if body is not None else node.end_byte
        signature = _collapse(_decode(source[node.start_byte : sig_end]))[:200]
        return Symbol(
            file_path=file_path,
            name=name,
            qualified_name=signature or f"impl {name}",
            kind="impl",
            start_line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            start_col=node.start_point[1] + 1,
            end_col=node.end_point[1] + 1,
            signature=signature,
            language=language,
            parent=None,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
        )
    return None


def _symbol_from_node(
    node: Node, file_path: str, language: str, source: bytes, capture: str
) -> Optional[Symbol]:
    if language == "python":
        return _python_symbol(node, file_path, language, source)
    if language in ("c", "cpp"):
        if capture == "function.def":
            return _c_function_symbol(node, file_path, language, source)
        return _c_type_symbol(node, file_path, language, source)
    if language == "rust":
        return _rust_symbol(node, file_path, language, source)
    return None


# ---------------------------------------------------------------------------
# Call extraction
# ---------------------------------------------------------------------------


def _call_callee(node: Node, language: str) -> tuple[Optional[str], Optional[str]]:
    """Return ``(base_name, full_expression)`` for a call node."""
    if language == "python":
        fn = node.child_by_field_name("function")
        if fn is None:
            return None, None
        full = _compact_expr(_text(fn))
        if fn.type == "identifier":
            return full, full
        if fn.type == "attribute":
            attr = fn.child_by_field_name("attribute")
            if attr is None:
                return last_segment(full), full
            return _text(attr), full
        return last_segment(full), full
    if language in ("c", "cpp"):
        fn = node.child_by_field_name("function")
        if fn is None:
            return None, None
        return _c_call_callee(fn)
    if language == "rust":
        fn = node.child_by_field_name("function")
        if fn is None:
            return None, None
        full = _compact_expr(_text(fn))
        if fn.type in ("identifier", "field_identifier"):
            return full, full
        if fn.type in ("scoped_identifier", "field_expression"):
            name_node = fn.child_by_field_name("name" if fn.type == "scoped_identifier" else "field")
            if name_node is not None:
                return _text(name_node), full
            return last_segment(full), full
        if fn.type == "generic_function":
            inner = fn.child_by_field_name("function")
            if inner is not None:
                base, inner_full = _call_callee_inner_rust(inner)
                return base, inner_full or full
            return last_segment(full), full
        return last_segment(full), full
    return None, None


def call_callee(node: Node, language: str) -> tuple[Optional[str], Optional[str]]:
    """Public wrapper around the per-language callee expression extractor.

    Returns ``(base_name, full_expression)`` for a call node.
    """
    return _call_callee(node, language)


def _call_callee_inner_rust(fn: Node) -> tuple[Optional[str], Optional[str]]:
    full = _compact_expr(_text(fn))
    if fn.type in ("identifier", "field_identifier"):
        return full, full
    if fn.type in ("scoped_identifier", "field_expression"):
        name_node = fn.child_by_field_name("name" if fn.type == "scoped_identifier" else "field")
        if name_node is not None:
            return _text(name_node), full
    return last_segment(full), full


def _c_call_callee(fn: Node) -> tuple[Optional[str], Optional[str]]:
    full = _compact_expr(_text(fn))
    node_type = fn.type
    if node_type in ("identifier", "field_identifier", "type_identifier"):
        return _text(fn), full
    if node_type == "field_expression":
        field = fn.child_by_field_name("field")
        if field is not None:
            return _text(field), full
        return last_segment(full), full
    if node_type == "qualified_identifier":
        name_node = fn.child_by_field_name("name")
        if name_node is not None:
            return _c_call_callee(name_node)
        return last_segment(full), full
    if node_type == "template_function":
        name_node = fn.child_by_field_name("name")
        if name_node is not None:
            base, _ = _c_call_callee(name_node)
            return base, full
        return last_segment(full), full
    if node_type in ("parenthesized_expression", "pointer_expression"):
        arg = fn.child_by_field_name("argument")
        inner = arg if arg is not None else (fn.named_children[0] if fn.named_children else None)
        if inner is not None:
            base, _ = _c_call_callee(inner)
            return base, full
    return last_segment(full), full


def _risky_name(kind: str, node: Node, language: str) -> str:
    if kind == "allocation":
        if node.type == "new_expression":
            return "new"
        base, full = _call_callee(node, language)
        return full or base or "allocation"
    if kind == "deallocation":
        if node.type == "delete_expression":
            return "delete"
        base, full = _call_callee(node, language)
        return full or base or "free"
    if kind in ("lock_acquire", "lock_release", "subprocess", "sql_call"):
        base, full = _call_callee(node, language)
        return _collapse(full or base or node.type)
    if kind == "unsafe":
        if node.type == "function_item":
            name_node = node.child_by_field_name("name")
            return f"unsafe fn {_text(name_node)}".strip()
        return "unsafe block"
    return node.type


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------


def parse_source(file_path: str, source: str | bytes, language: Optional[str] = None) -> ParsedFile:
    """Parse *source* and extract symbols, call sites and risky nodes."""
    if isinstance(source, str):
        source_bytes = source.encode("utf-8")
    else:
        source_bytes = source
    if language is None:
        language = detect_language(file_path)
    if language is None:
        raise ParseError(f"Cannot determine language for {file_path!r}")
    lang = load_language(language)
    query = load_query(language)
    parser = Parser(lang)
    tree = parser.parse(source_bytes)
    captures = QueryCursor(query).captures(tree.root_node)

    sym_pairs: list[tuple[Symbol, Node]] = []
    seen: set[tuple[int, int, str]] = set()
    for capture_name in ("function.def", "type.def"):
        for node in captures.get(capture_name, []):
            sym = _symbol_from_node(node, file_path, language, source_bytes, capture_name)
            if sym is None:
                continue
            key = (node.start_byte, node.end_byte, sym.kind)
            if key in seen:
                continue
            seen.add(key)
            sym_pairs.append((sym, node))
    sym_pairs.sort(key=lambda pair: (pair[0].start_byte, -pair[0].end_byte))
    symbols = [sym for sym, _ in sym_pairs]
    for idx, sym in enumerate(symbols):
        sym.index = idx

    parsed = ParsedFile(
        file_path=file_path,
        language=language,
        source=source_bytes,
        tree=tree,
        symbols=symbols,
        sha1=hashlib.sha1(source_bytes).hexdigest(),
        size=len(source_bytes),
        _symbol_nodes=[node for _, node in sym_pairs],
        _function_nodes=[(idx, node) for idx, (sym, node) in enumerate(sym_pairs) if sym.is_callable],
        _lines=source_bytes.decode("utf-8", errors="replace").splitlines(),
    )

    call_infos: list[CallInfo] = []
    for node in sorted(captures.get("call.expr", []), key=lambda n: n.start_byte):
        base, full = _call_callee(node, language)
        if not base:
            continue
        caller_idx = parsed._enclosing_index(node.start_byte, node.end_byte, functions_only=True)
        caller = parsed.symbols[caller_idx] if caller_idx is not None else None
        call_infos.append(
            CallInfo(
                caller_index=caller_idx,
                caller_qualified=caller.qualified_name if caller is not None else None,
                callee_name=base,
                callee_expr=(full or base)[:160],
                line=node.start_point[0] + 1,
                file_path=file_path,
            )
        )
    parsed.calls = call_infos

    risky_nodes: list[RiskyNode] = []
    seen_risky: set[tuple[str, int, int]] = set()
    for capture_name, kind in _RISKY_CAPTURES.items():
        for node in sorted(captures.get(capture_name, []), key=lambda n: n.start_byte):
            key = (kind, node.start_byte, node.end_byte)
            if key in seen_risky:
                continue
            seen_risky.add(key)
            enclosing_idx = parsed._enclosing_index(node.start_byte, node.end_byte, functions_only=False)
            enclosing = parsed.symbols[enclosing_idx] if enclosing_idx is not None else None
            risky = RiskyNode(
                file_path=file_path,
                language=language,
                kind=kind,
                name=_risky_name(kind, node, language),
                line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                column=node.start_point[1] + 1,
                symbol=enclosing.qualified_name if enclosing is not None else None,
                text=_decode(node.text)[:4000],
                start_byte=node.start_byte,
                end_byte=node.end_byte,
            )
            risky_nodes.append(risky)
            parsed._risk_nodes[(kind, node.start_byte, node.end_byte)] = node
    risky_nodes.sort(key=lambda r: (r.start_byte, r.kind))
    parsed.risky = risky_nodes
    return parsed


def parse_file(path: str | Path, file_path: Optional[str] = None) -> ParsedFile:
    """Parse a file from disk.  *file_path* overrides the repo-relative path."""
    path_obj = Path(path)
    language = detect_language(path_obj)
    if language is None:
        raise ParseError(f"Unsupported source file type: {path_obj}")
    source = path_obj.read_bytes()
    return parse_source(file_path or path_obj.as_posix(), source, language=language)
