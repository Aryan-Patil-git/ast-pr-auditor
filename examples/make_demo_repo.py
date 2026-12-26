#!/usr/bin/env python3
"""Build a small git repository with a clean baseline commit and a vulnerable second commit.

Usage::

    python examples/make_demo_repo.py --dest /tmp/ast-auditor-demo

The script copies ``examples/vulnerable-repo/clean`` into a fresh git repository,
commits it, overlays ``examples/vulnerable-repo/vulnerable`` and commits again.
The resulting history is ideal for trying the auditor::

    ast-auditor audit --repo <dest> --base HEAD~1 --head HEAD
    ast-auditor audit --repo <dest> --all
"""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLEAN_DIR = HERE / "vulnerable-repo" / "clean"
VULNERABLE_DIR = HERE / "vulnerable-repo" / "vulnerable"

CLEAN_MESSAGE = "Baseline: clean Python, C, C++ and Rust services"
VULNERABLE_MESSAGE = "Feature: user lookup, diagnostics, caching and query helpers"


class DemoError(RuntimeError):
    """Failed to create the demo repository."""


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise DemoError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def _handle_remove_readonly(func, path, _exc_info):  # pragma: no cover - Windows read-only git objects
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def remove_tree(path: Path) -> None:
    """Remove a directory tree, clearing read-only bits (common for git objects on Windows)."""
    if not path.exists():
        return
    try:
        shutil.rmtree(path, onerror=_handle_remove_readonly)
    except TypeError:  # Python >= 3.12 renamed onerror -> onexc on some builds
        shutil.rmtree(path, onexc=_handle_remove_readonly)  # type: ignore[call-arg]
    if path.exists():
        raise DemoError(f"Could not remove existing directory: {path} (is a file open in another program?)")


def _copy_tree(source: Path, dest: Path) -> None:
    for path in sorted(source.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(source)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def build_demo_repo(dest: str | Path, *, force: bool = False) -> Path:
    """Create the demo repository at *dest* and return its resolved path."""
    dest_path = Path(dest).expanduser().resolve()
    if dest_path.exists():
        if not force:
            raise DemoError(
                f"Destination already exists: {dest_path} (pass --force to replace it)"
            )
        if dest_path.is_dir():
            remove_tree(dest_path)
        else:
            dest_path.unlink()
    dest_path.mkdir(parents=True, exist_ok=True)
    _git(dest_path, "init", "-q")
    _git(dest_path, "checkout", "-q", "-b", "main")
    _git(dest_path, "config", "user.name", "AST Auditor Demo")
    _git(dest_path, "config", "user.email", "demo@ast-auditor.local")
    _git(dest_path, "config", "commit.gpgsign", "false")

    _copy_tree(CLEAN_DIR, dest_path)
    _git(dest_path, "add", "-A")
    _git(dest_path, "commit", "-q", "-m", CLEAN_MESSAGE)

    _copy_tree(VULNERABLE_DIR, dest_path)
    _git(dest_path, "add", "-A")
    _git(dest_path, "commit", "-q", "-m", VULNERABLE_MESSAGE)
    return dest_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--dest",
        default=None,
        help="Destination directory for the demo repo (default: a new temporary directory)",
    )
    parser.add_argument("--force", action="store_true", help="Replace --dest if it already exists")
    parser.add_argument("--quiet", action="store_true", help="Only print the repository path")
    args = parser.parse_args(argv)

    dest = args.dest or str(Path(tempfile.mkdtemp(prefix="ast-auditor-demo-")) / "repo")
    try:
        repo = build_demo_repo(dest, force=args.force)
    except DemoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.quiet:
        print(repo)
        return 0

    log = _git(repo, "log", "--oneline", "--decorate")
    print(f"Created demo repository: {repo}")
    print("Commits:")
    for line in log.strip().splitlines():
        print(f"  {line}")
    print("")
    print("Try the auditor:")
    print(f"  ast-auditor index --repo \"{repo}\"")
    print(f"  ast-auditor audit --repo \"{repo}\" --base HEAD~1 --head HEAD")
    print(f"  ast-auditor audit --repo \"{repo}\" --base HEAD~1 --head HEAD --format json")
    print(f"  ast-auditor audit --repo \"{repo}\" --all --format sarif --output report.sarif")
    print(f"  git -C \"{repo}\" show HEAD --stat")
    print("")
    print("The baseline commit is clean; the second commit introduces the vulnerable versions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
