"""Git diff parsing and mapping of changed lines to enclosing AST symbols.

The module shells out to the ``git`` CLI (no third-party dependency) and parses
``git diff --unified=0`` output, which gives exact changed line ranges.  Those
ranges are then mapped onto the tree-sitter symbols of the *new* file version.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..discovery import IGNORED_DIRS, MAX_SOURCE_BYTES
from ..parser import ParsedFile, Symbol, detect_language

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


class GitError(RuntimeError):
    """Raised for git invocation failures or invalid diff requests."""


@dataclass
class FileDiff:
    """A changed file with merged, inclusive 1-based line ranges on the new side."""

    path: str  # path relative to the --repo root (POSIX separators)
    git_path: str  # path relative to the git top-level (POSIX separators)
    status: str = "modified"  # added, modified, renamed, copied, deleted, binary
    old_path: Optional[str] = None
    changed_ranges: list[tuple[int, int]] = field(default_factory=list)
    is_new: bool = False
    is_binary: bool = False

    def to_dict(self) -> dict:
        return {
            "file": self.path,
            "status": self.status,
            "is_new": self.is_new,
            "changed_ranges": [[start, end] for start, end in self.changed_ranges],
        }


@dataclass
class DiffResult:
    mode: str  # working | staged | range | all
    files: list[FileDiff]
    label: str
    snapshot: Optional[str] = None  # None = working tree, ":0" = index, else git ref
    base: Optional[str] = None
    head: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "label": self.label,
            "base": self.base,
            "head": self.head,
            "files": [f.to_dict() for f in self.files],
        }


# ---------------------------------------------------------------------------
# git invocation
# ---------------------------------------------------------------------------


def run_git(repo: str | Path, args: list[str], *, text: bool = True) -> subprocess.CompletedProcess:
    command = ["git", "-C", str(repo), "-c", "core.quotepath=false", *args]
    env = os.environ.copy()
    env.setdefault("GIT_PAGER", "cat")
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=text,
            encoding="utf-8" if text else None,
            errors="replace" if text else None,
            env=env,
        )
    except FileNotFoundError as exc:  # pragma: no cover - git missing on host
        raise GitError("git executable was not found on PATH") from exc


def _git_ok(repo: str | Path, args: list[str], *, text: bool = True) -> subprocess.CompletedProcess:
    proc = run_git(repo, args, text=text)
    if proc.returncode != 0:
        stderr = proc.stderr if text else proc.stderr.decode("utf-8", "replace")
        raise GitError(f"git {' '.join(args)} failed: {stderr.strip() or 'unknown error'}")
    return proc


def is_git_repo(repo: str | Path) -> bool:
    try:
        proc = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    except GitError:
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def git_toplevel(repo: str | Path) -> Path:
    proc = _git_ok(repo, ["rev-parse", "--show-toplevel"])
    return Path(proc.stdout.strip()).resolve()


def _repo_prefix(repo_path: Path, toplevel: Path) -> str:
    """Return the repo path relative to the git top-level as POSIX ("" if equal)."""
    try:
        rel = os.path.relpath(repo_path, toplevel)
    except ValueError:  # different drives on Windows
        raise GitError(f"{repo_path} is not inside git top-level {toplevel}")
    if rel == ".":
        return ""
    rel = rel.replace("\\", "/")
    if rel.startswith(".."):
        raise GitError(f"{repo_path} is not inside git top-level {toplevel}")
    return rel.strip("/")


# ---------------------------------------------------------------------------
# unified diff parsing
# ---------------------------------------------------------------------------

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _unquote_git_path(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        try:
            decoded = inner.encode("utf-8").decode("unicode_escape")
            return decoded.encode("latin-1", "replace").decode("utf-8", "replace")
        except Exception:
            return inner
    return raw


def _strip_ab_prefix(raw: str) -> Optional[str]:
    raw = _unquote_git_path(raw.strip())
    if raw == "/dev/null":
        return None
    if raw.startswith("a/") or raw.startswith("b/"):
        return raw[2:]
    return raw


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent inclusive ranges."""
    cleaned = sorted((int(a), int(b)) for a, b in ranges if int(b) >= int(a) and int(b) >= 1)
    if not cleaned:
        return []
    merged: list[tuple[int, int]] = [cleaned[0]]
    for start, end in cleaned[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse ``git diff --unified=0`` output into :class:`FileDiff` objects."""
    blocks: list[dict] = []
    current: Optional[dict] = None
    in_hunk = False

    def new_block() -> dict:
        return {
            "old": None,
            "new": None,
            "ranges": [],
            "is_new": False,
            "is_deleted": False,
            "is_binary": False,
            "rename_from": None,
            "rename_to": None,
            "copied": False,
            "header_old": None,
            "header_new": None,
        }

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            if current is not None:
                blocks.append(current)
            current = new_block()
            # Remember the header paths so binary diffs (which have no ---/+++ lines) keep names.
            header_match = re.match(r"^a/(.+?) b/(.+)$", line[len("diff --git ") :].strip())
            if header_match:
                current["header_old"] = header_match.group(1)
                current["header_new"] = header_match.group(2)
            in_hunk = False
            continue
        if current is None:
            continue
        if in_hunk:
            if line.startswith("@@"):
                match = _HUNK_RE.match(line)
                if match:
                    new_start = int(match.group(3))
                    new_count = int(match.group(4)) if match.group(4) is not None else 1
                    if new_count > 0:
                        current["ranges"].append((new_start, new_start + new_count - 1))
                    else:
                        anchor = max(new_start, 1)
                        current["ranges"].append((anchor, anchor))
            continue
        if line.startswith("@@"):
            match = _HUNK_RE.match(line)
            in_hunk = True
            if match:
                new_start = int(match.group(3))
                new_count = int(match.group(4)) if match.group(4) is not None else 1
                if new_count > 0:
                    current["ranges"].append((new_start, new_start + new_count - 1))
                else:
                    anchor = max(new_start, 1)
                    current["ranges"].append((anchor, anchor))
            continue
        if line.startswith("new file mode"):
            current["is_new"] = True
        elif line.startswith("deleted file mode"):
            current["is_deleted"] = True
        elif line.startswith("rename from "):
            current["rename_from"] = _unquote_git_path(line[len("rename from ") :].strip())
        elif line.startswith("rename to "):
            current["rename_to"] = _unquote_git_path(line[len("rename to ") :].strip())
        elif line.startswith("copy from "):
            current["rename_from"] = _unquote_git_path(line[len("copy from ") :].strip())
            current["copied"] = True
        elif line.startswith("copy to "):
            current["rename_to"] = _unquote_git_path(line[len("copy to ") :].strip())
            current["copied"] = True
        elif line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            current["is_binary"] = True
        elif line.startswith("--- "):
            raw = line[4:].split("\t")[0]
            current["old"] = _strip_ab_prefix(raw)
            if raw.strip() == "/dev/null":
                current["is_new"] = True
        elif line.startswith("+++ "):
            raw = line[4:].split("\t")[0]
            current["new"] = _strip_ab_prefix(raw)
            if raw.strip() == "/dev/null":
                current["is_deleted"] = True
    if current is not None:
        blocks.append(current)

    results: list[FileDiff] = []
    for block in blocks:
        new_path = block["new"] or block["rename_to"] or block["header_new"]
        old_path = block["old"] or block["rename_from"] or block["header_old"]
        if block["is_deleted"] or new_path is None:
            status = "deleted"
            path = old_path or ""
            if not path:
                continue
        else:
            path = new_path
            if block["is_new"]:
                status = "added"
            elif block["is_binary"]:
                status = "binary"
            elif block["rename_to"] is not None and block["rename_from"] not in (None, path):
                status = "copied" if block["copied"] else "renamed"
            else:
                status = "modified"
        results.append(
            FileDiff(
                path=path,
                git_path=path,
                status=status,
                old_path=old_path if old_path != path else None,
                changed_ranges=merge_ranges(block["ranges"]),
                is_new=bool(block["is_new"]),
                is_binary=bool(block["is_binary"]),
            )
        )
    return results


# ---------------------------------------------------------------------------
# diff computation
# ---------------------------------------------------------------------------

_DIFF_BASE_ARGS = [
    "diff",
    "--unified=0",
    "--no-color",
    "--no-ext-diff",
    "--find-renames",
    "--diff-filter=ACMR",
]


def _has_head(repo: str | Path) -> bool:
    proc = run_git(repo, ["rev-parse", "--verify", "--quiet", "HEAD"])
    return proc.returncode == 0


def _untracked_files(repo_path: Path, toplevel: Path, prefix: str) -> list[FileDiff]:
    proc = run_git(repo_path, ["ls-files", "--others", "--exclude-standard", "-z", "--full-name"])
    if proc.returncode != 0:
        return []
    results: list[FileDiff] = []
    for raw in proc.stdout.split("\0"):
        if not raw:
            continue
        git_path = raw.replace("\\", "/")
        if prefix:
            if not git_path.startswith(prefix + "/"):
                continue
            rel = git_path[len(prefix) + 1 :]
        else:
            rel = git_path
        parts = rel.split("/")
        if any(part in IGNORED_DIRS or part.startswith(".") for part in parts[:-1]):
            continue
        if parts[-1].startswith("."):
            continue
        if detect_language(rel) is None:
            continue
        full_path = repo_path / Path(rel)
        try:
            if full_path.is_symlink() or not full_path.is_file():
                continue
            size = full_path.stat().st_size
            if size > MAX_SOURCE_BYTES:
                continue
            content = full_path.read_bytes()
        except OSError:
            continue
        line_count = len(content.decode("utf-8", errors="replace").splitlines())
        ranges = [(1, line_count)] if line_count > 0 else []
        results.append(
            FileDiff(
                path=rel,
                git_path=git_path,
                status="added",
                old_path=None,
                changed_ranges=ranges,
                is_new=True,
            )
        )
    return results


def _head_from_range(rev_range: str) -> Optional[str]:
    if "..." in rev_range:
        right = rev_range.split("...", 1)[1].strip()
        return right or None
    if ".." in rev_range:
        right = rev_range.split("..", 1)[1].strip()
        return right or None
    return None


def compute_diff(
    repo: str | Path,
    *,
    mode: str = "working",
    base: Optional[str] = None,
    head: Optional[str] = None,
    rev_range: Optional[str] = None,
    include_untracked: bool = True,
) -> DiffResult:
    """Compute the diff for *repo* according to the requested audit mode."""
    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        raise GitError(f"Repository path does not exist or is not a directory: {repo_path}")
    if not is_git_repo(repo_path):
        raise GitError(f"Not a git repository: {repo_path}")
    toplevel = git_toplevel(repo_path)
    prefix = _repo_prefix(repo_path, toplevel)
    args = list(_DIFF_BASE_ARGS)
    snapshot: Optional[str] = None
    snapshot_paths_from_fs = False
    label = ""
    used_base: Optional[str] = None
    used_head: Optional[str] = None

    if mode == "working":
        if _has_head(repo_path):
            args += ["HEAD", "--"]
            label = "working tree vs HEAD"
        else:
            args += [EMPTY_TREE, "--"]
            label = "working tree (no commits yet)"
        snapshot = None
        snapshot_paths_from_fs = True
    elif mode == "staged":
        args += ["--cached", "--"]
        snapshot = ":0"
        label = "staged changes vs HEAD"
    elif mode == "range":
        if rev_range:
            if rev_range.startswith("-"):
                raise GitError(f"Invalid revision range: {rev_range!r}")
            args += [rev_range, "--"]
            label = f"range {rev_range}"
            snapshot = _head_from_range(rev_range)
            if snapshot is not None and snapshot.startswith("-"):
                raise GitError(f"Invalid revision range: {rev_range!r}")
        elif base and head:
            args += [f"{base}...{head}", "--"]
            label = f"{base}...{head}"
            snapshot = head
            used_base, used_head = base, head
        elif base:
            args += [base, "--"]
            label = f"{base} vs working tree"
            snapshot = None
            snapshot_paths_from_fs = True
            used_base = base
        else:
            raise GitError("Range mode requires --base (optionally with --head) or --rev")
    else:
        raise GitError(f"Unknown diff mode: {mode!r}")

    proc = _git_ok(repo_path, args, text=True)
    parsed_blocks = parse_unified_diff(proc.stdout)

    files: list[FileDiff] = []
    for file_diff in parsed_blocks:
        if file_diff.is_binary or file_diff.status in ("deleted", "binary"):
            continue
        git_path = file_diff.path
        if prefix:
            if not git_path.startswith(prefix + "/"):
                continue
            rel = git_path[len(prefix) + 1 :]
        else:
            rel = git_path
        file_diff.git_path = git_path
        file_diff.path = rel
        file_diff.changed_ranges = merge_ranges(file_diff.changed_ranges)
        if not file_diff.changed_ranges:
            continue  # pure rename / mode change / empty new file
        files.append(file_diff)

    if mode == "working" and include_untracked:
        known = {f.path for f in files}
        for extra in _untracked_files(repo_path, toplevel, prefix):
            if extra.path not in known and extra.changed_ranges:
                files.append(extra)

    files.sort(key=lambda f: f.path)
    return DiffResult(
        mode=mode,
        files=files,
        label=label,
        snapshot=snapshot,
        base=used_base or (rev_range if mode == "range" else None),
        head=used_head,
    )


def read_diff_file(repo: str | Path, file_diff: FileDiff, snapshot: Optional[str]) -> Optional[bytes]:
    """Return the new-side content of a changed file, or ``None`` when unavailable."""
    repo_path = Path(repo).resolve()
    if snapshot is None:
        path = repo_path / Path(file_diff.path)
        try:
            return path.read_bytes()
        except OSError:
            return None
    spec = f"{snapshot}:{file_diff.git_path}"
    proc = run_git(repo_path, ["show", spec], text=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def read_git_file(repo: str | Path, ref: str, git_path: str) -> Optional[bytes]:
    proc = run_git(repo, ["show", f"{ref}:{git_path}"], text=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


# ---------------------------------------------------------------------------
# diff -> AST mapping
# ---------------------------------------------------------------------------


def ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def line_in_ranges(line: int, ranges: Iterable[tuple[int, int]]) -> bool:
    return any(start <= line <= end for start, end in ranges)


@dataclass
class FileChangeMap:
    """Result of mapping changed line ranges onto the symbols of one file."""

    file: str
    language: str
    changed_ranges: list[tuple[int, int]]
    changed_symbols: list[Symbol] = field(default_factory=list)
    top_level_changed: bool = False
    is_new: bool = False

    @property
    def changed_keys(self) -> set[tuple[str, int]]:
        return {(sym.qualified_name, sym.start_line) for sym in self.changed_symbols}

    def is_symbol_changed(self, sym: Symbol) -> bool:
        return (sym.qualified_name, sym.start_line) in self.changed_keys

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "language": self.language,
            "is_new": self.is_new,
            "changed_ranges": [[a, b] for a, b in self.changed_ranges],
            "top_level_changed": self.top_level_changed,
            "changed_symbols": [
                {
                    "qualified_name": s.qualified_name,
                    "kind": s.kind,
                    "start_line": s.start_line,
                    "end_line": s.end_line,
                    "signature": s.signature,
                }
                for s in self.changed_symbols
            ],
        }


def _range_fully_covered(
    start: int, end: int, intervals: list[tuple[int, int]]
) -> bool:
    if start > end:
        return True
    cursor = start
    for a, b in sorted(intervals):
        if b < cursor:
            continue
        if a > cursor:
            return False
        cursor = max(cursor, b + 1)
        if cursor > end:
            return True
    return cursor > end


def map_changes_to_ast(
    parsed: ParsedFile,
    changed_ranges: Iterable[tuple[int, int]],
    *,
    is_new: bool = False,
) -> FileChangeMap:
    """Map new-side changed line ranges to the enclosing callables of *parsed*."""
    ranges = merge_ranges(changed_ranges)
    callables = parsed.callables()
    if is_new:
        changed_symbols = list(callables)
    else:
        changed_symbols = [
            sym
            for sym in callables
            if any(ranges_overlap(sym.start_line, sym.end_line, a, b) for a, b in ranges)
        ]
    top_level_changed = False
    if is_new:
        top_level_changed = any(
            not (sym.start_line <= 1 and sym.end_line >= parsed.line_count) for sym in callables
        )
        # New files are fully audited regardless of top-level code.
    else:
        callable_intervals = [(sym.start_line, sym.end_line) for sym in callables]
        for start, end in ranges:
            if not _range_fully_covered(start, end, callable_intervals):
                top_level_changed = True
                break
    return FileChangeMap(
        file=parsed.file_path,
        language=parsed.language,
        changed_ranges=ranges,
        changed_symbols=changed_symbols,
        top_level_changed=top_level_changed,
        is_new=is_new,
    )


def finding_in_changed_scope(
    change_map: FileChangeMap, parsed: ParsedFile, line: int, end_line: Optional[int] = None
) -> bool:
    """Decide whether a finding at *line* belongs to the changed code of a file."""
    if change_map.is_new:
        return True
    enclosing = parsed.enclosing_callable(line)
    if enclosing is not None and change_map.is_symbol_changed(enclosing):
        return True
    if line_in_ranges(line, change_map.changed_ranges):
        return True
    if end_line is not None and end_line != line and line_in_ranges(end_line, change_map.changed_ranges):
        return True
    return False
