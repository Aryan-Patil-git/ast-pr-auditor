"""SQLite cross-file symbol index and call graph.

Tables
------
``files``            one row per indexed source file (SHA-1 for incremental runs)
``symbols``          functions, methods, classes, structs, enums, traits, impls
``references_edge``  caller symbol -> callee name, per call site
``risky_nodes``      allocations, locks, unsafe blocks, subprocess and SQL calls
"""
from __future__ import annotations

import hashlib
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from ..discovery import iter_source_files
from ..parser import ParsedFile, ParseError, Symbol, parse_source

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    language TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime REAL,
    indexed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
    name TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    start_line INTEGER,
    end_line INTEGER,
    start_col INTEGER,
    end_col INTEGER,
    signature TEXT,
    language TEXT,
    parent TEXT
);

CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS idx_symbols_qualified ON symbols(qualified_name);
CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file_path);
CREATE INDEX IF NOT EXISTS idx_symbols_kind ON symbols(kind);

CREATE TABLE IF NOT EXISTS references_edge (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_id INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
    callee_name TEXT NOT NULL,
    callee_expr TEXT,
    file_path TEXT NOT NULL,
    line_num INTEGER
);

CREATE INDEX IF NOT EXISTS idx_edges_callee ON references_edge(callee_name);
CREATE INDEX IF NOT EXISTS idx_edges_caller ON references_edge(caller_id);

CREATE TABLE IF NOT EXISTS risky_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
    symbol_id INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
    symbol_name TEXT,
    language TEXT,
    kind TEXT NOT NULL,
    name TEXT,
    line INTEGER,
    end_line INTEGER,
    column_num INTEGER,
    text TEXT
);

CREATE INDEX IF NOT EXISTS idx_risky_file ON risky_nodes(file_path);
CREATE INDEX IF NOT EXISTS idx_risky_kind ON risky_nodes(kind);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class IndexReport:
    repo: str = ""
    db_path: str = ""
    files_total: int = 0
    indexed: int = 0
    unchanged: int = 0
    removed: int = 0
    errors: list[str] = field(default_factory=list)
    duration_sec: float = 0.0
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "database": self.db_path,
            "files_total": self.files_total,
            "indexed": self.indexed,
            "unchanged": self.unchanged,
            "removed": self.removed,
            "errors": list(self.errors),
            "duration_sec": self.duration_sec,
            "stats": self.stats,
        }


class IndexStore:
    """Thin wrapper around a SQLite database holding the repository index."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._create_schema()

    # -- lifecycle ----------------------------------------------------------
    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "IndexStore":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def _create_schema(self) -> None:
        with self.conn:
            self.conn.executescript(_SCHEMA)
            self.conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('updated_at', ?)",
                (_utc_now(),),
            )

    # -- writes -------------------------------------------------------------
    def file_hashes(self) -> dict[str, str]:
        rows = self.conn.execute("SELECT path, sha1 FROM files").fetchall()
        return {row["path"]: row["sha1"] for row in rows}

    def _symbol_id_for_risky(self, parsed: ParsedFile, risky_symbol: Optional[str], line: int) -> Optional[int]:
        if not risky_symbol:
            return None
        best: Optional[Symbol] = None
        best_key: Optional[tuple[int, int]] = None
        for sym in parsed.symbols:
            if sym.qualified_name != risky_symbol:
                continue
            if not (sym.start_line <= line <= sym.end_line):
                continue
            key = (0 if sym.is_callable else 1, sym.end_line - sym.start_line)
            if best_key is None or key < best_key:
                best = sym
                best_key = key
        return best.id if best is not None else None

    def upsert_parsed_file(self, parsed: ParsedFile, mtime: Optional[float] = None) -> None:
        """Replace all index rows for one file inside a single transaction."""
        now = _utc_now()
        with self.conn:
            self.conn.execute("DELETE FROM files WHERE path = ?", (parsed.file_path,))
            self.conn.execute(
                "INSERT INTO files(path, language, sha1, size, mtime, indexed_at) VALUES (?, ?, ?, ?, ?, ?)",
                (parsed.file_path, parsed.language, parsed.sha1, parsed.size, mtime, now),
            )
            symbol_ids: dict[int, int] = {}
            for sym in parsed.symbols:
                cursor = self.conn.execute(
                    """INSERT INTO symbols(
                           file_path, name, qualified_name, kind, start_line, end_line,
                           start_col, end_col, signature, language, parent)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        sym.file_path,
                        sym.name,
                        sym.qualified_name,
                        sym.kind,
                        sym.start_line,
                        sym.end_line,
                        sym.start_col,
                        sym.end_col,
                        sym.signature,
                        sym.language,
                        sym.parent,
                    ),
                )
                new_id = int(cursor.lastrowid)
                symbol_ids[sym.index if sym.index is not None else -1] = new_id
                sym.id = new_id
            for call in parsed.calls:
                if call.caller_index is None:
                    continue
                caller_id = symbol_ids.get(call.caller_index)
                if caller_id is None:
                    continue
                self.conn.execute(
                    """INSERT INTO references_edge(caller_id, callee_name, callee_expr, file_path, line_num)
                       VALUES (?, ?, ?, ?, ?)""",
                    (caller_id, call.callee_name, call.callee_expr, call.file_path, call.line),
                )
            for risky in parsed.risky:
                self.conn.execute(
                    """INSERT INTO risky_nodes(
                           file_path, symbol_id, symbol_name, language, kind, name,
                           line, end_line, column_num, text)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        risky.file_path,
                        self._symbol_id_for_risky(parsed, risky.symbol, risky.line),
                        risky.symbol,
                        risky.language,
                        risky.kind,
                        risky.name,
                        risky.line,
                        risky.end_line,
                        risky.column,
                        risky.text,
                    ),
                )
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('updated_at', ?)", (now,)
            )

    def remove_file(self, path: str) -> bool:
        with self.conn:
            cursor = self.conn.execute("DELETE FROM files WHERE path = ?", (path,))
        return cursor.rowcount > 0

    # -- reads --------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        def scalar(sql: str) -> int:
            row = self.conn.execute(sql).fetchone()
            return int(row[0]) if row is not None and row[0] is not None else 0

        languages = {
            row["language"] or "unknown": int(row["n"])
            for row in self.conn.execute(
                "SELECT language, COUNT(*) AS n FROM files GROUP BY language ORDER BY language"
            ).fetchall()
        }
        kinds = {
            row["kind"]: int(row["n"])
            for row in self.conn.execute(
                "SELECT kind, COUNT(*) AS n FROM symbols GROUP BY kind ORDER BY kind"
            ).fetchall()
        }
        risky_by_kind = {
            row["kind"]: int(row["n"])
            for row in self.conn.execute(
                "SELECT kind, COUNT(*) AS n FROM risky_nodes GROUP BY kind ORDER BY kind"
            ).fetchall()
        }
        return {
            "database": str(self.db_path),
            "files": scalar("SELECT COUNT(*) FROM files"),
            "symbols": scalar("SELECT COUNT(*) FROM symbols"),
            "call_edges": scalar("SELECT COUNT(*) FROM references_edge"),
            "risky_nodes": scalar("SELECT COUNT(*) FROM risky_nodes"),
            "languages": languages,
            "symbol_kinds": kinds,
            "risky_kinds": risky_by_kind,
        }

    def symbols_in_file(self, file_path: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """SELECT id, file_path, name, qualified_name, kind, start_line, end_line,
                      start_col, end_col, signature, language, parent
               FROM symbols WHERE file_path = ? ORDER BY start_line, start_col, id""",
            (file_path,),
        ).fetchall()
        return [dict(row) for row in rows]

    def callables_in_file(self, file_path: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """SELECT id, file_path, name, qualified_name, kind, start_line, end_line,
                      signature, language, parent
               FROM symbols
               WHERE file_path = ? AND kind IN ('function', 'method')
               ORDER BY start_line, start_col, id""",
            (file_path,),
        ).fetchall()
        return [dict(row) for row in rows]

    def find_symbols(
        self,
        *,
        name: Optional[str] = None,
        qualified_name: Optional[str] = None,
        kind: Optional[str] = None,
        file_path: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if name is not None:
            clauses.append("name = ?")
            params.append(name)
        if qualified_name is not None:
            clauses.append("qualified_name = ?")
            params.append(qualified_name)
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        if file_path is not None:
            clauses.append("file_path = ?")
            params.append(file_path)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT id, file_path, name, qualified_name, kind, start_line, end_line, signature, language, parent "
            f"FROM symbols{where} ORDER BY file_path, start_line LIMIT ?"
        )
        params.append(int(limit))
        return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def get_symbol(self, symbol_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            """SELECT id, file_path, name, qualified_name, kind, start_line, end_line,
                      signature, language, parent
               FROM symbols WHERE id = ?""",
            (int(symbol_id),),
        ).fetchone()
        return dict(row) if row is not None else None

    def callers_of(
        self,
        callee_name: str,
        *,
        exclude_ids: Iterable[int] = (),
        exclude_file: Optional[str] = None,
        language: Optional[str] = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Return indexed call sites that call *callee_name* (matching the base name).

        When *language* is given only callers written in that language are
        returned, so a Python ``find_user()`` does not attach to a C++ symbol of
        the same base name.
        """
        excluded = {int(i) for i in exclude_ids}
        clauses = ["r.callee_name = ?"]
        params: list[Any] = [callee_name]
        if language:
            clauses.append("s.language = ?")
            params.append(language)
        sql = f"""SELECT r.caller_id, r.callee_name, r.callee_expr, r.line_num AS call_line,
                      s.name AS caller_name, s.qualified_name AS caller_qualified,
                      s.kind AS caller_kind, s.file_path, s.start_line, s.end_line,
                      s.signature, s.language
               FROM references_edge r
               JOIN symbols s ON s.id = r.caller_id
               WHERE {' AND '.join(clauses)}
               ORDER BY s.file_path, s.start_line, r.line_num, r.id"""
        rows = self.conn.execute(sql, params).fetchall()
        seen: set[int] = set()
        results: list[dict[str, Any]] = []
        for row in rows:
            caller_id = int(row["caller_id"])
            if caller_id in excluded or caller_id in seen:
                continue
            if exclude_file is not None and row["file_path"] == exclude_file:
                continue
            seen.add(caller_id)
            results.append(
                {
                    "caller_id": caller_id,
                    "name": row["caller_name"],
                    "qualified_name": row["caller_qualified"],
                    "kind": row["caller_kind"],
                    "file": row["file_path"],
                    "start_line": row["start_line"],
                    "end_line": row["end_line"],
                    "signature": row["signature"],
                    "language": row["language"],
                    "call_line": row["call_line"],
                    "callee_expr": row["callee_expr"],
                }
            )
            if len(results) >= limit:
                break
        return results

    def callees_of(self, caller_id: int, *, limit: int = 100) -> list[dict[str, Any]]:
        """Return call sites made by *caller_id*, resolving targets in the index when possible."""
        caller = self.get_symbol(caller_id)
        caller_file = caller["file_path"] if caller is not None else None
        rows = self.conn.execute(
            """SELECT callee_name, callee_expr, line_num
               FROM references_edge WHERE caller_id = ? ORDER BY line_num, id""",
            (int(caller_id),),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            callee_expr = row["callee_expr"] or row["callee_name"]
            # A bare-name fallback is useful for method calls through a variable
            # (`service.find_user()`, `store.copy_label()`), but for paths such as
            # Rust's `Mutex::new()` or C++'s `std::puts()` it would attach unrelated
            # same-named symbols.  Only exact qualified-name matches are allowed then
            # (crate/self/super-prefixed Rust paths keep the name fallback).
            allow_name_fallback = True
            if "::" in callee_expr:
                prefix = callee_expr.split("::", 1)[0]
                if prefix not in ("crate", "self", "super", "Self"):
                    allow_name_fallback = False
            if allow_name_fallback:
                target = self.conn.execute(
                    """SELECT id, name, qualified_name, kind, file_path, start_line, end_line, signature, language
                       FROM symbols
                       WHERE (name = ? OR qualified_name = ?) AND kind IN ('function', 'method')
                       ORDER BY CASE WHEN qualified_name = ? THEN 0 ELSE 1 END,
                                CASE WHEN file_path = ? THEN 0 ELSE 1 END,
                                id
                       LIMIT 1""",
                    (row["callee_name"], callee_expr, callee_expr, caller_file),
                ).fetchone()
            else:
                target = self.conn.execute(
                    """SELECT id, name, qualified_name, kind, file_path, start_line, end_line, signature, language
                       FROM symbols
                       WHERE qualified_name = ? AND kind IN ('function', 'method')
                       ORDER BY CASE WHEN file_path = ? THEN 0 ELSE 1 END, id
                       LIMIT 1""",
                    (callee_expr, caller_file),
                ).fetchone()
            entry: dict[str, Any] = {
                "callee_name": row["callee_name"],
                "callee_expr": row["callee_expr"],
                "call_line": row["line_num"],
                "resolved": target is not None,
                "target": None,
            }
            if target is not None:
                entry["target"] = {
                    "id": target["id"],
                    "name": target["name"],
                    "qualified_name": target["qualified_name"],
                    "kind": target["kind"],
                    "file": target["file_path"],
                    "start_line": target["start_line"],
                    "end_line": target["end_line"],
                    "signature": target["signature"],
                    "language": target["language"],
                }
            results.append(entry)
            if len(results) >= limit:
                break
        return results

    def risky_in_file(self, file_path: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """SELECT id, file_path, symbol_id, symbol_name, language, kind, name, line, end_line, column_num, text
               FROM risky_nodes WHERE file_path = ? ORDER BY line, column_num, id""",
            (file_path,),
        ).fetchall()
        return [dict(row) for row in rows]

    def risky_for_symbol(self, symbol_id: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """SELECT id, file_path, symbol_id, symbol_name, language, kind, name, line, end_line, column_num, text
               FROM risky_nodes WHERE symbol_id = ? ORDER BY line, column_num, id""",
            (int(symbol_id),),
        ).fetchall()
        return [dict(row) for row in rows]


def update_index(
    repo: str | Path,
    store: IndexStore,
    *,
    full: bool = False,
) -> IndexReport:
    """Create or incrementally update the SQLite index for *repo*."""
    repo_path = Path(repo).resolve()
    started = time.perf_counter()
    report = IndexReport(repo=str(repo_path), db_path=str(store.db_path))
    existing = store.file_hashes()
    discovered = list(iter_source_files(repo_path))
    seen: set[str] = set()
    for source_file in discovered:
        seen.add(source_file.rel_path)
        try:
            raw = source_file.path.read_bytes()
        except OSError as exc:
            report.errors.append(f"{source_file.rel_path}: {exc}")
            continue
        digest = hashlib.sha1(raw).hexdigest()
        if not full and existing.get(source_file.rel_path) == digest:
            report.unchanged += 1
            continue
        try:
            parsed = parse_source(source_file.rel_path, raw, language=source_file.language)
        except ParseError as exc:
            report.errors.append(f"{source_file.rel_path}: {exc}")
            continue
        try:
            mtime = source_file.path.stat().st_mtime
        except OSError:
            mtime = None
        store.upsert_parsed_file(parsed, mtime=mtime)
        report.indexed += 1
    for stale_path in sorted(set(existing) - seen):
        if store.remove_file(stale_path):
            report.removed += 1
    report.files_total = len(discovered)
    report.duration_sec = round(time.perf_counter() - started, 3)
    report.stats = store.stats()
    return report
