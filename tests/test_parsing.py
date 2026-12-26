"""Tests for the tree-sitter parser layer (grammars, queries, symbols, calls, risky nodes)."""
from __future__ import annotations

import textwrap

import pytest

from ast_auditor.parser import (
    ParsedFile,
    ParseError,
    available_languages,
    call_callee,
    detect_language,
    parse_file,
    parse_source,
)


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("app.py", "python"),
        ("pkg/Module.PY", "python"),
        ("src/main.c", "c"),
        ("include/header.h", "c"),
        ("engine.cpp", "cpp"),
        ("engine.cc", "cpp"),
        ("engine.cxx", "cpp"),
        ("engine.c++", "cpp"),
        ("engine.cp", "cpp"),
        ("types.hpp", "cpp"),
        ("types.hh", "cpp"),
        ("types.hxx", "cpp"),
        ("lib.rs", "rust"),
        ("README.md", None),
        ("script.sh", None),
        ("Makefile", None),
        ("data.xyz", None),
    ],
)
def test_detect_language(path: str, language: str | None) -> None:
    assert detect_language(path) == language


def test_available_languages_all_installed() -> None:
    # Every language the tool advertises must actually load its tree-sitter grammar.
    assert set(available_languages()) == {"python", "c", "cpp", "rust"}


def test_unsupported_extension_raises_parse_error(tmp_path) -> None:
    target = tmp_path / "notes.txt"
    target.write_text("hello", encoding="utf-8")
    with pytest.raises(ParseError):
        parse_file(target)
    with pytest.raises(ParseError):
        parse_source("notes.txt", "hello")


def test_unknown_explicit_language_raises() -> None:
    with pytest.raises(ParseError):
        parse_source("x.foo", "code", language="brainfuck")


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

PYTHON_SOURCE = '''\
"""Module docstring."""
import os
from threading import Lock

LIMIT = 10


def top_level(value):
    return helper(value) + len(str(value))


class Service:
    def __init__(self, name):
        self.name = name
        self.lock = Lock()

    def run(self, items):
        results = []
        for item in items:
            results.append(helper(item))
        return results

    @staticmethod
    def helper(value):
        return value * LIMIT

    class Nested:
        def deep(self):
            return 1


def helper(value):
    return value + 1
'''


@pytest.fixture(scope="module")
def parsed_python() -> ParsedFile:
    return parse_source("pkg/service.py", PYTHON_SOURCE)


def test_python_symbols_and_qualified_names(parsed_python: ParsedFile) -> None:
    names = {(s.qualified_name, s.kind) for s in parsed_python.symbols}
    assert ("top_level", "function") in names
    assert ("helper", "function") in names
    assert ("Service", "class") in names
    assert ("Service.__init__", "method") in names
    assert ("Service.run", "method") in names
    assert ("Service.helper", "method") in names
    assert ("Service.Nested", "class") in names
    assert ("Service.Nested.deep", "method") in names
    # The module docstring and imports must not be mistaken for definitions.
    assert all(sym.name != "os" for sym in parsed_python.symbols)


def test_python_symbol_line_spans(parsed_python: ParsedFile) -> None:
    run = next(s for s in parsed_python.symbols if s.qualified_name == "Service.run")
    assert PYTHON_SOURCE.splitlines()[run.start_line - 1].strip().startswith("def run(self, items):")
    assert run.end_line >= run.start_line
    assert "def run" in run.signature


def test_python_calls_attributed_to_enclosing_callable(parsed_python: ParsedFile) -> None:
    calls = [(c.caller_qualified, c.callee_name, c.callee_expr) for c in parsed_python.calls]
    assert ("top_level", "helper", "helper") in calls
    assert ("top_level", "len", "len") in calls
    assert ("top_level", "str", "str") in calls
    assert ("Service.run", "append", "results.append") in calls
    assert ("Service.run", "helper", "helper") in calls
    # Calls outside any function (e.g. at class/module level) get no caller attribution.
    assert all(c.caller_index is None or c.caller_qualified for c in parsed_python.calls)


def test_python_enclosing_helpers(parsed_python: ParsedFile) -> None:
    line = PYTHON_SOURCE.splitlines().index("            results.append(helper(item))") + 1
    enclosing = parsed_python.enclosing_callable(line)
    assert enclosing is not None and enclosing.qualified_name == "Service.run"
    assert parsed_python.enclosing_symbol_name(line) == "Service.run"
    assert parsed_python.enclosing_callable(1) is None
    deep_line = PYTHON_SOURCE.splitlines().index("            return 1") + 1
    assert parsed_python.enclosing_callable(deep_line).qualified_name == "Service.Nested.deep"


def test_python_risky_nodes_cover_subprocess_sql_locks() -> None:
    code = textwrap.dedent(
        """\
        import os, subprocess, sqlite3
        from threading import Lock

        def work(cursor, command, user):
            cursor.execute("SELECT * FROM t WHERE id = " + user)
            os.system(command)
            subprocess.run(command, shell=True)
            subprocess.Popen(["ls"])
            lock = Lock()
            lock.acquire()
            lock.release()
        """
    )
    pf = parse_source("x.py", code)
    kinds = [(r.kind, r.name) for r in pf.risky]
    assert ("sql_call", "cursor.execute") in kinds
    assert ("subprocess", "os.system") in kinds
    assert ("subprocess", "subprocess.run") in kinds
    assert ("subprocess", "subprocess.Popen") in kinds
    assert ("lock_acquire", "lock.acquire") in kinds
    assert ("lock_release", "lock.release") in kinds
    for risky in pf.risky:
        node = pf.node_for_risky(risky)
        assert node is not None, f"missing AST node for {risky}"
        assert risky.line >= 1 and risky.symbol == "work"
        assert risky.text


def test_python_syntax_errors_are_tolerated() -> None:
    code = "def broken(:\n    pass\n\ndef fine():\n    return 1\n"
    pf = parse_source("broken.py", code)
    assert pf.tree.root_node.has_error
    assert any(s.qualified_name == "fine" for s in pf.symbols)


def test_parse_file_uses_relative_path_and_sha1(tmp_path) -> None:
    target = tmp_path / "lib.py"
    target.write_text("def alpha():\n    return 1\n", encoding="utf-8")
    pf = parse_file(target, file_path="pkg/lib.py")
    assert pf.file_path == "pkg/lib.py"
    assert pf.language == "python"
    assert pf.symbols[0].file_path == "pkg/lib.py"
    assert len(pf.sha1) == 40
    assert pf.size == target.stat().st_size
    assert pf.lines == ["def alpha():", "    return 1"]


# ---------------------------------------------------------------------------
# C
# ---------------------------------------------------------------------------

C_SOURCE = """\
#include <stdlib.h>
#include <pthread.h>

struct Conn {
    int fd;
};

static int counter = 0;

int add(int a, int b) {
    return a + b;
}

static char *make_buf(size_t n) {
    char *buf = malloc(n);
    if (buf == NULL) {
        return NULL;
    }
    free(buf);
    return NULL;
}

void lock_helpers(pthread_mutex_t *m) {
    pthread_mutex_lock(m);
    counter = add(counter, 1);
    pthread_mutex_unlock(m);
    printf("%d\\n", counter);
}
"""


@pytest.fixture(scope="module")
def parsed_c() -> ParsedFile:
    return parse_source("src/buffer.c", C_SOURCE)


def test_c_symbols(parsed_c: ParsedFile) -> None:
    names = {(s.qualified_name, s.kind) for s in parsed_c.symbols}
    assert ("add", "function") in names
    assert ("make_buf", "function") in names
    assert ("lock_helpers", "function") in names
    assert ("Conn", "struct") in names


def test_c_calls_and_risky(parsed_c: ParsedFile) -> None:
    calls = {(c.caller_qualified, c.callee_name) for c in parsed_c.calls}
    assert ("make_buf", "malloc") in calls
    assert ("make_buf", "free") in calls
    assert ("lock_helpers", "pthread_mutex_lock") in calls
    assert ("lock_helpers", "add") in calls
    assert ("lock_helpers", "pthread_mutex_unlock") in calls
    assert ("lock_helpers", "printf") in calls
    risky = {(r.kind, r.name) for r in parsed_c.risky}
    assert ("allocation", "malloc") in risky
    assert ("deallocation", "free") in risky
    assert ("lock_acquire", "pthread_mutex_lock") in risky
    assert ("lock_release", "pthread_mutex_unlock") in risky
    alloc = next(r for r in parsed_c.risky if r.kind == "allocation")
    assert parsed_c.node_for_risky(alloc).type == "call_expression"


# ---------------------------------------------------------------------------
# C++
# ---------------------------------------------------------------------------

CPP_SOURCE = """\
#include <cstring>
#include <mutex>
#include <memory>
#include <string>

class Shape {
public:
    Shape() : sides_(0) {}
    virtual ~Shape() = default;
    virtual double area() const { return 0.0; }
    double scaled_area(double factor) const { return area() * factor; }
    void lock_now() {
        mutex_.lock();
        mutex_.unlock();
        auto *raw = new int[4];
        delete[] raw;
        std::unique_ptr<Shape> owned(new Shape());
    }
private:
    int sides_;
    std::mutex mutex_;
};

double Shape::area() const {
    return 1.0;
}

void helper(const std::string &name) {
    char buf[16];
    std::strcpy(buf, name.c_str());
    std::string query = "SELECT * FROM t WHERE n = '" + name + "'";
    mysql_query(nullptr, query.c_str());
    std::puts(buf);
}
"""


@pytest.fixture(scope="module")
def parsed_cpp() -> ParsedFile:
    return parse_source("src/shape.cpp", CPP_SOURCE)


def test_cpp_symbols_and_methods(parsed_cpp: ParsedFile) -> None:
    names = {(s.qualified_name, s.kind) for s in parsed_cpp.symbols}
    assert ("Shape", "class") in names
    assert ("Shape::area", "method") in names
    assert ("Shape::scaled_area", "method") in names
    assert ("Shape::lock_now", "method") in names
    assert ("helper", "function") in names


def test_cpp_risky_nodes(parsed_cpp: ParsedFile) -> None:
    risky = [(r.kind, r.name) for r in parsed_cpp.risky]
    assert ("lock_acquire", "mutex_.lock") in risky
    assert ("lock_release", "mutex_.unlock") in risky
    assert ("allocation", "new") in risky
    assert ("deallocation", "delete") in risky
    assert ("sql_call", "mysql_query") in risky
    calls = {(c.caller_qualified, c.callee_name) for c in parsed_cpp.calls}
    assert ("Shape::scaled_area", "area") in calls
    assert ("helper", "strcpy") in calls
    assert ("helper", "mysql_query") in calls
    assert ("helper", "puts") in calls
    # `new` is an expression (tracked as a risky allocation node), not a call expression.
    assert ("allocation", "new") in risky
    assert ("Shape::lock_now", "new") not in calls


# ---------------------------------------------------------------------------
# Rust
# ---------------------------------------------------------------------------

RUST_SOURCE = """\
use std::process::Command;
use std::sync::Mutex;

struct Counter {
    value: Mutex<i32>,
}

enum Mode {
    Fast,
}

trait Describe {
    fn describe(&self) -> String;
}

impl Counter {
    fn new() -> Self {
        Counter { value: Mutex::new(0) }
    }

    fn bump(&self) {
        let mut guard = self.value.lock().unwrap();
        *guard += 1;
    }
}

impl Describe for Counter {
    fn describe(&self) -> String {
        format!("counter")
    }
}

fn average(values: &[i32]) -> f64 {
    let total: i32 = values.iter().sum();
    total as f64 / values.len() as f64
}

unsafe fn raw_read(ptr: *const u8) -> u8 {
    *ptr
}

fn spawn(cmd: &str) -> std::process::Output {
    Command::new("sh").arg("-c").arg(cmd).output().unwrap()
}

fn risky() {
    unsafe {
        let _ = std::ptr::null::<u8>();
    }
}
"""


@pytest.fixture(scope="module")
def parsed_rust() -> ParsedFile:
    return parse_source("src/lib.rs", RUST_SOURCE)


def test_rust_symbols(parsed_rust: ParsedFile) -> None:
    names = {(s.qualified_name, s.kind) for s in parsed_rust.symbols}
    assert ("Counter", "struct") in names
    assert ("Mode", "enum") in names
    assert ("Describe", "trait") in names
    assert ("Counter::new", "method") in names
    assert ("Counter::bump", "method") in names
    assert ("Counter::describe", "method") in names  # from the `impl Describe for Counter` block
    assert ("average", "function") in names
    assert ("raw_read", "function") in names
    assert ("spawn", "function") in names
    assert ("risky", "function") in names
    assert any(s.kind == "impl" for s in parsed_rust.symbols)


def test_rust_calls_and_unsafe_nodes(parsed_rust: ParsedFile) -> None:
    calls = {(c.caller_qualified, c.callee_name) for c in parsed_rust.calls}
    assert ("Counter::new", "new") in calls
    assert ("Counter::bump", "lock") in calls
    assert ("Counter::bump", "unwrap") in calls
    assert ("average", "iter") in calls
    assert ("average", "sum") in calls
    assert ("average", "len") in calls
    assert ("spawn", "new") in calls
    assert ("spawn", "arg") in calls
    assert ("spawn", "output") in calls
    unsafe_names = sorted(r.name for r in parsed_rust.risky if r.kind == "unsafe")
    assert any(name == "unsafe block" for name in unsafe_names)
    assert any(name.startswith("unsafe fn") and "raw_read" in name for name in unsafe_names)


def test_rust_command_risky_node_name(parsed_rust: ParsedFile) -> None:
    subprocess_nodes = [r for r in parsed_rust.risky if r.kind == "subprocess"]
    assert len(subprocess_nodes) == 1
    assert subprocess_nodes[0].name == "Command::new"
    assert subprocess_nodes[0].symbol == "spawn"


def test_call_callee_public_helper() -> None:
    pf = parse_source("x.py", "def f(user):\n    return user.save()\n")
    call_node = next(n for n in _walk(pf.tree.root_node) if n.type == "call")
    base, full = call_callee(call_node, "python")
    assert base == "save"
    assert full == "user.save"


def _walk(node):
    yield node
    for child in node.named_children:
        yield from _walk(child)
