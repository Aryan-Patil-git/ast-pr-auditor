"""Shared pytest fixtures and helpers for the ast-pr-auditor test suite."""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
EXAMPLES_DIR = REPO_ROOT / "examples"
FIXTURES_DIR = EXAMPLES_DIR / "vulnerable-repo"
SCRIPTS_DIR = REPO_ROOT / "scripts"

for _path in (SRC_DIR, EXAMPLES_DIR, SCRIPTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))


@pytest.fixture(autouse=True)
def _clean_ast_auditor_env(monkeypatch: pytest.MonkeyPatch):
    """Make every test independent of AST_AUDITOR_* variables in the caller's shell."""
    for key in list(os.environ):
        if key.startswith("AST_AUDITOR_"):
            monkeypatch.delenv(key, raising=False)
    yield


@pytest.fixture(scope="session")
def demo_module():
    import make_demo_repo

    return make_demo_repo


# ---------------------------------------------------------------------------
# git helpers
# ---------------------------------------------------------------------------


def git(repo: Path, *args: str, check: bool = True, input_text: Optional[str] = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        input=input_text,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}\n{proc.stdout}")
    return proc


def init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")
    git(path, "checkout", "-q", "-b", "main")
    git(path, "config", "user.name", "Test Bot")
    git(path, "config", "user.email", "test@example.com")
    git(path, "config", "commit.gpgsign", "false")
    git(path, "config", "core.autocrlf", "false")
    return path


def write_files(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if content.startswith("\n"):
            content = textwrap.dedent(content).lstrip("\n")
        target.write_text(content, encoding="utf-8", newline="\n")


def commit_all(repo: Path, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def remove_tree(path: Path) -> None:
    def _onerror(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass

    if path.exists():
        shutil.rmtree(path, onerror=_onerror)


# ---------------------------------------------------------------------------
# CLI invocation helpers
# ---------------------------------------------------------------------------


def invoke_cli(
    argv: Sequence[str],
    *,
    stdin_text: Optional[str] = None,
    cwd: Optional[Path] = None,
) -> tuple[int, str, str]:
    """Call ``ast_auditor.main.main`` in-process and capture stdout/stderr."""
    from ast_auditor.main import main

    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    old_cwd = os.getcwd()
    if stdin_text is not None:
        sys.stdin = io.StringIO(stdin_text)
    try:
        if cwd is not None:
            os.chdir(cwd)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        sys.stdin = old_stdin
        os.chdir(old_cwd)
    return code, out.getvalue(), err.getvalue()


def run_cli_subprocess(
    argv: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    stdin_text: Optional[str] = None,
    env_extra: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    """Run ``python -m ast_auditor`` as a real subprocess (works without installation)."""
    env = os.environ.copy()
    for key in [key for key in env if key.startswith("AST_AUDITOR_")]:
        env.pop(key, None)
    env["PYTHONPATH"] = str(SRC_DIR) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "ast_auditor", *argv],
        cwd=str(cwd) if cwd else None,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
