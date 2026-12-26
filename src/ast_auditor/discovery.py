"""Source file discovery with sensible ignore rules."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

from .parser.treesitter import detect_language

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        "build",
        "dist",
        "target",
        "vendor",
        "third_party",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".ast-auditor",
        ".idea",
        ".vscode",
    }
)

MAX_SOURCE_BYTES = 1_000_000  # skip generated / vendored megabyte files


@dataclass(frozen=True)
class SourceFile:
    path: Path
    rel_path: str  # POSIX path relative to the repository root
    language: str
    size: int


def iter_source_files(
    root: str | Path,
    *,
    extra_ignore_dirs: Iterable[str] = (),
    max_bytes: int = MAX_SOURCE_BYTES,
) -> Iterator[SourceFile]:
    """Yield supported source files below *root* in deterministic order."""
    root_path = Path(root)
    ignored = set(IGNORED_DIRS) | set(extra_ignore_dirs)
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ignored and not d.startswith(".")
        )
        for filename in sorted(filenames):
            if filename.startswith("."):
                continue
            full_path = Path(dirpath) / filename
            language = detect_language(full_path)
            if language is None:
                continue
            try:
                if full_path.is_symlink() or not full_path.is_file():
                    continue
                size = full_path.stat().st_size
            except OSError:
                continue
            if size > max_bytes:
                continue
            rel_path = full_path.relative_to(root_path).as_posix()
            yield SourceFile(path=full_path, rel_path=rel_path, language=language, size=size)
