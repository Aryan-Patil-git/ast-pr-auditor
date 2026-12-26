"""Tests for unified-diff parsing, git diff modes and diff -> AST mapping."""
from __future__ import annotations

from pathlib import Path

import pytest

from ast_auditor.diff import (
    EMPTY_TREE,
    FileChangeMap,
    GitError,
    compute_diff,
    finding_in_changed_scope,
    line_in_ranges,
    map_changes_to_ast,
    merge_ranges,
    parse_unified_diff,
    ranges_overlap,
    read_diff_file,
    read_git_file,
)
from ast_auditor.parser import parse_source

from conftest import commit_all, git, init_repo, write_files

# ---------------------------------------------------------------------------
# Range helpers
# ---------------------------------------------------------------------------


def test_merge_ranges_and_overlap_helpers() -> None:
    assert merge_ranges([]) == []
    assert merge_ranges([(5, 6), (1, 2), (3, 4)]) == [(1, 6)]
    assert merge_ranges([(10, 12), (1, 1), (2, 5)]) == [(1, 5), (10, 12)]
    assert merge_ranges([(0, 0), (7, 3)]) == []
    assert ranges_overlap(1, 5, 5, 9) and not ranges_overlap(1, 4, 5, 9)
    assert line_in_ranges(3, [(1, 2), (4, 5)]) is False
    assert line_in_ranges(8, [(5, 10)]) is True


# ---------------------------------------------------------------------------
# Unified diff parser
# ---------------------------------------------------------------------------

MODIFIED_DIFF = """\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -5 +5,2 @@ def alpha():
-old
+new1
+new2
@@ -20,0 +22 @@ def beta():
+inserted at end
"""


def test_parse_modified_file_hunks_without_context_confusion() -> None:
    files = parse_unified_diff(MODIFIED_DIFF)
    assert len(files) == 1
    f = files[0]
    assert f.path == "app.py" and f.git_path == "app.py"
    assert f.status == "modified" and not f.is_new
    assert f.changed_ranges == [(5, 6), (22, 22)]
    assert f.old_path is None


def test_parse_new_file_with_content_and_headers_that_look_like_markers() -> None:
    diff = """\
diff --git a/new.py b/new.py
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/new.py
@@ -0,0 +1,4 @@
+def a():
+    return 1
+
+# -- looks like a diff header inside a hunk, must be ignored
"""
    files = parse_unified_diff(diff)
    assert len(files) == 1
    f = files[0]
    assert f.path == "new.py" and f.status == "added" and f.is_new
    assert f.changed_ranges == [(1, 4)]


def test_parse_deleted_file() -> None:
    diff = """\
diff --git a/old.py b/old.py
deleted file mode 100644
index 1234567..0000000
--- a/old.py
+++ /dev/null
@@ -1,3 +0,0 @@
-def old():
-    return 1
-
"""
    files = parse_unified_diff(diff)
    assert len(files) == 1
    f = files[0]
    assert f.path == "old.py" and f.status == "deleted"
    assert f.changed_ranges == [(1, 1)]  # anchor for a pure deletion


def test_parse_rename_and_binary_blocks() -> None:
    diff = """\
diff --git a/old.py b/new.py
similarity index 90%
rename from old.py
rename to new.py
index 1111111..2222222 100644
--- a/old.py
+++ b/new.py
@@ -1 +1 @@
-x = 1
+x = 2
diff --git a/image.png b/image.png
index 3333333..4444444 100644
Binary files a/image.png and b/image.png differ
"""
    files = parse_unified_diff(diff)
    assert [(f.path, f.status, f.old_path, f.changed_ranges) for f in files] == [
        ("new.py", "renamed", "old.py", [(1, 1)]),
        ("image.png", "binary", None, []),
    ]
    assert files[1].is_binary is True


def test_parse_empty_diff() -> None:
    assert parse_unified_diff("") == []


# ---------------------------------------------------------------------------
# diff -> AST mapping
# ---------------------------------------------------------------------------

PY_SOURCE = """\
import os

TOKEN = "demo"

def alpha(value):
    return value + 1

def beta(value):
    result = value * 2
    return result

class Service:
    def one(self):
        return 1

    def two(self):
        return 2
"""


def test_map_changed_lines_to_enclosing_function() -> None:
    pf = parse_source("app.py", PY_SOURCE)
    change_map = map_changes_to_ast(pf, [(6, 6)])
    assert [s.qualified_name for s in change_map.changed_symbols] == ["alpha"]
    assert change_map.top_level_changed is False
    assert change_map.is_new is False
    assert change_map.is_symbol_changed(change_map.changed_symbols[0])


def test_map_multiple_symbols_and_methods() -> None:
    pf = parse_source("app.py", PY_SOURCE)
    two_line = PY_SOURCE.splitlines().index("        return 2") + 1
    beta_line = PY_SOURCE.splitlines().index("    result = value * 2") + 1
    change_map = map_changes_to_ast(pf, [(beta_line, beta_line), (two_line, two_line)])
    assert [s.qualified_name for s in change_map.changed_symbols] == ["beta", "Service.two"]
    assert change_map.top_level_changed is False


def test_map_top_level_changes() -> None:
    pf = parse_source("app.py", PY_SOURCE)
    change_map = map_changes_to_ast(pf, [(3, 3)])
    assert change_map.changed_symbols == []
    assert change_map.top_level_changed is True
    # A multi-line range spanning top-level and a function is also top-level.
    change_map = map_changes_to_ast(pf, [(3, 7)])
    assert change_map.top_level_changed is True
    assert [s.qualified_name for s in change_map.changed_symbols] == ["alpha"]


def test_map_new_file_marks_all_callables_changed() -> None:
    pf = parse_source("app.py", PY_SOURCE)
    change_map = map_changes_to_ast(pf, [(1, pf.line_count)], is_new=True)
    assert change_map.is_new is True
    assert [s.qualified_name for s in change_map.changed_symbols] == [
        "alpha",
        "beta",
        "Service.one",
        "Service.two",
    ]


def test_map_cpp_methods_are_mapped_individually() -> None:
    source = """\
class Store {
public:
    void first() {
        int a = 1;
    }
    void second() {
        int b = 2;
    }
};
"""
    pf = parse_source("store.cpp", source)
    change_map = map_changes_to_ast(pf, [(7, 7)])
    assert [s.qualified_name for s in change_map.changed_symbols] == ["Store::second"]
    assert change_map.top_level_changed is False


def test_mapping_is_instance_of_file_change_map() -> None:
    pf = parse_source("app.py", PY_SOURCE)
    change_map = map_changes_to_ast(pf, [(1, 1)])
    assert isinstance(change_map, FileChangeMap)
    data = change_map.to_dict()
    assert data["file"] == "app.py" and data["language"] == "python"
    assert data["top_level_changed"] is True


def test_finding_scope_escalates_to_whole_changed_function() -> None:
    pf = parse_source("app.py", PY_SOURCE)
    alpha_first = PY_SOURCE.splitlines().index("def alpha(value):") + 1
    alpha_body = PY_SOURCE.splitlines().index("    return value + 1") + 1
    beta_body = PY_SOURCE.splitlines().index("    return result") + 1
    top_level = 3
    change_map = map_changes_to_ast(pf, [(alpha_first, alpha_first)])
    # Only the def line changed, but a finding anywhere in alpha is in scope ...
    assert finding_in_changed_scope(change_map, pf, alpha_body) is True
    # ... while findings in untouched functions are not.
    assert finding_in_changed_scope(change_map, pf, beta_body) is False
    # Findings on changed top-level lines are in scope.
    top_map = map_changes_to_ast(pf, [(top_level, top_level)])
    assert finding_in_changed_scope(top_map, pf, top_level) is True
    assert finding_in_changed_scope(top_map, pf, beta_body) is False
    # Everything is in scope for a brand new file.
    new_map = map_changes_to_ast(pf, [(1, pf.line_count)], is_new=True)
    assert finding_in_changed_scope(new_map, pf, beta_body) is True


# ---------------------------------------------------------------------------
# git integration
# ---------------------------------------------------------------------------

def _baseline(expr: str = "value + 1") -> str:
    return (
        "def helper(value):\n"
        f"    return {expr}\n"
        "\n"
        "\n"
        "def untouched(value):\n"
        "    return eval(value)  # pre-existing issue, must not be reported for unrelated changes\n"
    )


CLEAN_BASELINE = _baseline("value + 1")


@pytest.fixture()
def git_repo(tmp_path: Path) -> Path:
    repo = init_repo(tmp_path / "repo")
    write_files(
        repo,
        {
            "pkg/app.py": CLEAN_BASELINE,
            "README.md": "# readme\n",
        },
    )
    commit_all(repo, "baseline")
    return repo


def test_working_diff_includes_unstaged_and_untracked(git_repo: Path) -> None:
    write_files(git_repo, {"pkg/app.py": _baseline("value + 2")})
    write_files(git_repo, {"pkg/new_module.py": "def fresh():\n    return 1\n"})
    diff = compute_diff(git_repo, mode="working")
    assert diff.mode == "working"
    assert [(f.path, f.status, f.is_new) for f in diff.files] == [
        ("pkg/app.py", "modified", False),
        ("pkg/new_module.py", "added", True),
    ]
    assert diff.files[0].changed_ranges == [(2, 2)]
    assert diff.files[1].changed_ranges == [(1, 2)]
    content = read_diff_file(git_repo, diff.files[0], diff.snapshot)
    assert content is not None and b"return value + 2" in content

    diff_no_untracked = compute_diff(git_repo, mode="working", include_untracked=False)
    assert [f.path for f in diff_no_untracked.files] == ["pkg/app.py"]


def test_staged_diff_only_sees_index(git_repo: Path) -> None:
    write_files(git_repo, {"pkg/app.py": _baseline("value + 2")})
    git(git_repo, "add", "pkg/app.py")
    # Additional unstaged edit + untracked file must be ignored in staged mode.
    write_files(git_repo, {"pkg/staged_only.py": "def staged():\n    return 1\n"})
    git(git_repo, "add", "pkg/staged_only.py")
    write_files(git_repo, {"pkg/untracked.py": "def nope():\n    return 0\n"})
    diff = compute_diff(git_repo, mode="staged")
    assert diff.snapshot == ":0"
    assert [f.path for f in diff.files] == ["pkg/app.py", "pkg/staged_only.py"]
    content = read_diff_file(git_repo, diff.files[0], diff.snapshot)
    assert content is not None and b"value + 2" in content
    assert content is not None and b"staged_only" not in content


def test_range_diff_uses_git_objects_not_working_tree(git_repo: Path) -> None:
    base = git(git_repo, "rev-parse", "HEAD").stdout.strip()
    write_files(git_repo, {"pkg/app.py": _baseline("value + 3")})
    head = commit_all(git_repo, "change helper")
    # Dirty the working tree afterwards; range mode should still read the commit.
    write_files(git_repo, {"pkg/app.py": "def helper(value):\n    return 999\n", "pkg/dirty.py": "def dirty():\n    return 1\n"})

    diff = compute_diff(git_repo, mode="range", base=base, head=head)
    assert diff.base == base and diff.head == head
    assert diff.snapshot == head
    assert [(f.path, f.changed_ranges) for f in diff.files] == [("pkg/app.py", [(2, 2)])]
    content = read_diff_file(git_repo, diff.files[0], diff.snapshot)
    assert content is not None and b"value + 3" in content
    old_content = read_git_file(git_repo, base, "pkg/app.py")
    assert old_content is not None and b"value + 1" in old_content

    diff_rev = compute_diff(git_repo, mode="range", rev_range=f"{base}..{head}")
    assert [f.path for f in diff_rev.files] == ["pkg/app.py"]
    assert diff_rev.base == f"{base}..{head}"
    assert diff_rev.snapshot == head

    # base without head compares the commit against the working tree
    # (tracked files only; untracked files are enumerated in --working mode).
    diff_base_work = compute_diff(git_repo, mode="range", base=base)
    assert diff_base_work.snapshot is None
    assert {f.path for f in diff_base_work.files} == {"pkg/app.py"}


def test_deleted_files_are_not_returned(git_repo: Path) -> None:
    git(git_repo, "rm", "-q", "pkg/app.py")
    diff = compute_diff(git_repo, mode="working")
    assert diff.files == []


def test_repo_in_subdirectory_maps_paths_relative_to_repo(git_repo: Path) -> None:
    sub = git_repo / "pkg"
    write_files(git_repo, {"pkg/app.py": _baseline("value + 5")})
    write_files(git_repo, {"other/outside.py": "def outside():\n    return 1\n"})
    diff = compute_diff(sub, mode="working")
    assert [f.path for f in diff.files] == ["app.py"]
    assert diff.files[0].git_path == "pkg/app.py"
    assert read_diff_file(sub, diff.files[0], None) is not None


def test_range_and_staged_work_before_first_commit(tmp_path: Path) -> None:
    repo = init_repo(tmp_path / "unborn")
    write_files(repo, {"app.py": "def hello():\n    return 1\n"})
    diff = compute_diff(repo, mode="working")
    assert [f.path for f in diff.files] == ["app.py"]
    assert diff.files[0].is_new is True
    empty_tree = EMPTY_TREE
    diff_all = compute_diff(repo, mode="range", rev_range=f"{empty_tree}..{empty_tree}")
    assert diff_all.files == []


def test_not_a_git_repo_raises_git_error(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    write_files(plain, {"app.py": "def f():\n    return 1\n"})
    with pytest.raises(GitError):
        compute_diff(plain, mode="working")
    with pytest.raises(GitError):
        compute_diff(tmp_path / "missing", mode="working")
    with pytest.raises(GitError):
        compute_diff(plain, mode="bogus")  # type: ignore[arg-type]


def test_invalid_range_request_raises_git_error(git_repo: Path) -> None:
    with pytest.raises(GitError):
        compute_diff(git_repo, mode="range")  # no base and no rev
    with pytest.raises(GitError):
        compute_diff(git_repo, mode="range", rev_range="--output=/tmp/x")
    with pytest.raises(GitError):
        compute_diff(git_repo, mode="range", base="does-not-exist-ref")
