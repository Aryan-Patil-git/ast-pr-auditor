"""Tests for the SQLite index, incremental reindexing and the cross-file call graph."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from ast_auditor.index import IndexStore, update_index
from ast_auditor.index.sqlite_store import IndexReport

from conftest import commit_all, init_repo, remove_tree, write_files

APP_PY = """\
from service import fetch_user, save_user


def main(name):
    user = fetch_user(name)
    return save_user(user)
"""

SERVICE_PY = """\
def fetch_user(connection, name):
    return connection.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def save_user(connection, user):
    cursor = connection.execute("INSERT INTO users(name) VALUES (?)", (user,))
    return cursor.lastrowid


def unused_helper():
    return helper()


def helper():
    return 42
"""

BUFFER_C = """\
int add(int a, int b) {
    return a + b;
}

int use_add(int x) {
    return add(x, 1);
}
"""

SERVICE_CPP = """\
class Store {
public:
    void put(int value) { value_ = value; }
    void run(int value) {
        put(value);
    }
private:
    int value_ = 0;
};
"""

STORE_RS = """\
pub fn helper() -> i32 {
    7
}

pub fn caller() -> i32 {
    helper()
}

pub fn external_only() {
    let _ = Unknown::new();
}
"""


def _make_source_repo(base: Path) -> Path:
    repo = init_repo(base / "repo")
    write_files(
        repo,
        {
            "python/app.py": APP_PY,
            "python/service.py": SERVICE_PY,
            "c/buffer.c": BUFFER_C,
            "cpp/service.cpp": SERVICE_CPP,
            "rust/store.rs": STORE_RS,
            "README.md": "# docs only\n",
            ".hidden/secret.py": "def hidden():\n    return 1\n",
            "node_modules/pkg/index.py": "def vendored():\n    return 1\n",
        },
    )
    commit_all(repo, "initial")
    return repo


@pytest.fixture()
def indexed(tmp_path: Path):
    repo = _make_source_repo(tmp_path)
    db_path = tmp_path / "index" / "index.sqlite"
    store = IndexStore(db_path)
    report = update_index(repo, store)
    yield repo, db_path, store, report
    store.close()


def test_index_creates_schema_and_rows(indexed) -> None:
    _repo, db_path, store, report = indexed
    assert db_path.exists()
    conn = sqlite3.connect(str(db_path))
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert {"meta", "files", "symbols", "references_edge", "risky_nodes"} <= tables

    stats = store.stats()
    # Ignored: README.md, hidden dir, node_modules.
    assert stats["files"] == 5
    assert stats["languages"] == {"c": 1, "cpp": 1, "python": 2, "rust": 1}
    assert stats["symbols"] >= 11
    assert stats["call_edges"] >= 5
    assert stats["risky_nodes"] >= 1  # the execute() SQL calls
    assert report.files_total == 5
    assert report.indexed == 5 and report.unchanged == 0 and report.removed == 0
    assert report.errors == []
    assert report.db_path == str(db_path)


def test_symbol_queries(indexed) -> None:
    _repo, _db, store, _report = indexed
    rows = store.find_symbols(name="fetch_user")
    assert len(rows) == 1
    row = rows[0]
    assert row["qualified_name"] == "fetch_user"
    assert row["kind"] == "function"
    assert row["file_path"] == "python/service.py"
    assert row["language"] == "python"
    assert "def fetch_user" in row["signature"]
    fetched = store.get_symbol(row["id"])
    assert fetched is not None and fetched["id"] == row["id"]

    cpp_methods = {row["qualified_name"] for row in store.symbols_in_file("cpp/service.cpp")}
    assert {"Store", "Store::put", "Store::run"} <= cpp_methods
    callables = {row["name"] for row in store.callables_in_file("python/service.py")}
    assert callables == {"fetch_user", "save_user", "unused_helper", "helper"}


def test_callers_are_resolved_across_files(indexed) -> None:
    _repo, _db, store, _report = indexed
    callers = store.callers_of("fetch_user")
    assert [(c["qualified_name"], c["file"], c["call_line"]) for c in callers] == [
        ("main", "python/app.py", 5)
    ]
    assert callers[0]["caller_id"] > 0
    assert callers[0]["callee_expr"] == "fetch_user"

    # Callers can be excluded (e.g. changed symbols) and limited.
    assert store.callers_of("fetch_user", exclude_ids=[callers[0]["caller_id"]]) == []
    assert store.callers_of("save_user", limit=1)

    # Same base name in two languages: fetch_user is only called from Python.
    assert store.callers_of("fetch_user", language="c") == []
    add_callers = store.callers_of("add", language="c")
    assert [(c["qualified_name"], c["file"]) for c in add_callers] == [("use_add", "c/buffer.c")]
    helper_callers = store.callers_of("helper")
    assert {(c["qualified_name"], c["file"], c["language"]) for c in helper_callers} == {
        ("unused_helper", "python/service.py", "python"),
        ("caller", "rust/store.rs", "rust"),
    }
    assert [c["qualified_name"] for c in store.callers_of("helper", language="rust")] == ["caller"]


def test_callees_resolution_and_rust_path_heuristic(indexed) -> None:
    _repo, _db, store, _report = indexed
    main_id = store.find_symbols(name="main")[0]["id"]
    callees = store.callees_of(main_id)
    assert [(c["callee_name"], c["resolved"]) for c in callees] == [
        ("fetch_user", True),
        ("save_user", True),
    ]
    targets = {c["callee_name"]: c["target"] for c in callees}
    assert targets["fetch_user"]["qualified_name"] == "fetch_user"
    assert targets["fetch_user"]["file"] == "python/service.py"

    # Python `service.fetch_user(...)`-style attribute calls resolve by base name.
    helper_id = store.find_symbols(name="unused_helper")[0]["id"]
    assert store.callees_of(helper_id)[0]["target"]["qualified_name"] == "helper"

    # Rust `Unknown::new()` must NOT resolve to an unrelated `new` symbol (there is none here)
    # and a qualified path with a non-crate prefix stays unresolved even if a `new` exists.
    rust_helper_id = store.find_symbols(name="external_only", file_path="rust/store.rs")[0]["id"]
    (external,) = store.callees_of(rust_helper_id)
    assert external["callee_expr"] == "Unknown::new"
    assert external["resolved"] is False and external["target"] is None


def test_rust_scoped_path_not_matched_by_bare_name(tmp_path: Path) -> None:
    repo = init_repo(tmp_path / "r")
    write_files(
        repo,
        {
            "src/lib.rs": """\
pub struct Thing;

impl Thing {
    pub fn new() -> Self {
        Thing
    }
}

pub fn keep() {
    let _ = Other::new();
    let _ = crate::Thing::new();
}
"""
        },
    )
    commit_all(repo, "init")
    store = IndexStore(tmp_path / "i.sqlite")
    try:
        update_index(repo, store)
        keep_id = store.find_symbols(name="keep")[0]["id"]
        callees = {c["callee_expr"]: c for c in store.callees_of(keep_id)}
        # `Other::new()` is unrelated to `Thing::new` and must stay unresolved.
        assert callees["Other::new"]["resolved"] is False
        # `crate::Thing::new()` carries a crate-relative prefix and may resolve by name.
        assert callees["crate::Thing::new"]["resolved"] is True
        assert callees["crate::Thing::new"]["target"]["qualified_name"] == "Thing::new"
    finally:
        store.close()


def test_risky_nodes_are_indexed_for_changed_symbols(indexed) -> None:
    _repo, _db, store, _report = indexed
    service_id = store.find_symbols(name="save_user", file_path="python/service.py")[0]["id"]
    risky = store.risky_for_symbol(service_id)
    assert [r["kind"] for r in risky] == ["sql_call"]
    assert risky[0]["name"] == "save_user" or risky[0]["symbol_name"] == "save_user"
    assert "INSERT INTO users" in risky[0]["text"]
    file_risky = store.risky_in_file("python/service.py")
    assert {r["symbol_name"] for r in file_risky} == {"fetch_user", "save_user"}


def test_incremental_index_skips_unchanged_and_updates_modified(indexed, tmp_path: Path) -> None:
    repo, _db, store, first = indexed
    second = update_index(repo, store)
    assert second.indexed == 0 and second.unchanged == 5 and second.removed == 0
    assert second.stats["symbols"] == first.stats["symbols"]

    # Modify one file: rename save_user -> store_user and add a call site.
    write_files(
        repo,
        {
            "python/service.py": SERVICE_PY.replace("save_user", "store_user"),
            "python/app.py": APP_PY.replace("save_user", "store_user"),
        },
    )
    third = update_index(repo, store)
    assert third.indexed == 2 and third.unchanged == 3 and third.removed == 0
    assert store.find_symbols(name="save_user") == []
    assert len(store.find_symbols(name="store_user")) == 1
    callers = store.callers_of("store_user")
    assert [(c["qualified_name"], c["file"]) for c in callers] == [("main", "python/app.py")]

    # Removing a file removes its symbols and edges.
    (repo / "c" / "buffer.c").unlink()
    fourth = update_index(repo, store)
    assert fourth.removed == 1 and fourth.files_total == 4
    assert store.callers_of("add") == []
    assert fourth.stats["files"] == 4

    # --full reindexes everything regardless of hashes.
    fifth = update_index(repo, store, full=True)
    assert fifth.indexed == 4 and fifth.unchanged == 0


def test_index_report_serializable(indexed) -> None:
    _repo, _db, _store, report = indexed
    data = report.to_dict()
    assert isinstance(report, IndexReport)
    assert data["files_total"] == 5
    assert data["stats"]["files"] == 5
    assert data["database"].endswith("index.sqlite")


def test_update_index_handles_missing_directory_gracefully(tmp_path: Path) -> None:
    # update_index does not raise for a repo without source files.
    repo = tmp_path / "empty"
    repo.mkdir()
    store = IndexStore(tmp_path / "empty.sqlite")
    try:
        report = update_index(repo, store)
        assert report.files_total == 0 and report.indexed == 0
        assert store.stats()["files"] == 0
    finally:
        store.close()
