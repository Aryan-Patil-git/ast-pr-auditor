"""Git diff helpers: changed ranges, file snapshots and diff-to-AST mapping."""
from __future__ import annotations

from .git_diff import (
    EMPTY_TREE,
    DiffResult,
    FileChangeMap,
    FileDiff,
    GitError,
    compute_diff,
    finding_in_changed_scope,
    is_git_repo,
    line_in_ranges,
    map_changes_to_ast,
    merge_ranges,
    parse_unified_diff,
    ranges_overlap,
    read_diff_file,
    read_git_file,
)

__all__ = [
    "EMPTY_TREE",
    "DiffResult",
    "FileChangeMap",
    "FileDiff",
    "GitError",
    "compute_diff",
    "finding_in_changed_scope",
    "is_git_repo",
    "line_in_ranges",
    "map_changes_to_ast",
    "merge_ranges",
    "parse_unified_diff",
    "ranges_overlap",
    "read_diff_file",
    "read_git_file",
]
