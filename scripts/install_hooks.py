#!/usr/bin/env python3
"""Install (or remove) ast-pr-auditor git hooks for a repository.

Installs thin POSIX-shell hooks into the repository's hooks directory
(``git rev-parse --git-path hooks``, so ``core.hooksPath`` is respected):

* ``pre-commit`` -> ``ast-auditor hook pre-commit`` (audits staged changes)
* ``pre-push``   -> ``ast-auditor hook pre-push``   (audits commits being pushed)

Usage::

    python scripts/install_hooks.py                     # install both hooks in the current repo
    python scripts/install_hooks.py --repo ../my-repo
    python scripts/install_hooks.py --hooks pre-commit --fail-on critical
    python scripts/install_hooks.py --uninstall

Existing foreign hooks are never overwritten unless ``--force`` is given (a
``<hook>.bak`` backup is written first).  Set ``AST_AUDITOR_FAIL_ON`` at commit
or push time to override the threshold configured here.
"""
from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

MARKER = "ast-pr-auditor managed hook"
ALL_HOOKS = ("pre-commit", "pre-push")
FAIL_ON_CHOICES = ("never", "critical", "high", "medium", "low")


class HookInstallError(RuntimeError):
    pass


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _hooks_dir(repo: Path) -> Path:
    proc = _git(repo, "rev-parse", "--git-path", "hooks")
    if proc.returncode != 0:
        raise HookInstallError(f"Not a git repository: {repo} ({proc.stderr.strip()})")
    raw = proc.stdout.strip()
    path = Path(raw)
    if not path.is_absolute():
        path = (repo / path).resolve()
    return path


def _hook_script(stage: str, fail_on: str, python_exe: str) -> str:
    hook_cmd = f"hook {stage}"
    if stage == "pre-commit":
        description = "Audits staged changes before every commit; exit 1 blocks the commit."
        bypass = "git commit --no-verify"
    else:
        description = "Audits the commits being pushed; exit 1 blocks the push."
        bypass = "git push --no-verify"
    python_posix = python_exe.replace("\\", "/")
    return f"""#!/bin/sh
# {MARKER} ({stage}) - installed by scripts/install_hooks.py
# {description}
# Bypass once with: {bypass}
# Override the threshold with: AST_AUDITOR_FAIL_ON=critical git commit ...
set -e
export AST_AUDITOR_FAIL_ON="${{AST_AUDITOR_FAIL_ON:-{fail_on}}}"

if command -v ast-auditor >/dev/null 2>&1; then
    exec ast-auditor {hook_cmd} "$@"
fi

PYTHON_BIN="{python_posix}"
if [ -x "$PYTHON_BIN" ]; then
    exec "$PYTHON_BIN" -m ast_auditor {hook_cmd} "$@"
fi

echo "ast-pr-auditor: cannot find the ast-auditor CLI or a usable Python interpreter." >&2
echo "Reinstall the hooks with: python scripts/install_hooks.py" >&2
exit 1
"""


def _is_ours(path: Path) -> bool:
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:4096]
    except OSError:
        return False
    return MARKER in head


def install_hooks(
    repo: str | Path,
    *,
    hooks: tuple[str, ...] = ALL_HOOKS,
    fail_on: str = "high",
    force: bool = False,
    python_exe: str | None = None,
) -> dict[str, str]:
    """Install the selected hooks; returns a mapping hook name -> action taken."""
    repo_path = Path(repo).expanduser().resolve()
    if not repo_path.is_dir():
        raise HookInstallError(f"Repository path does not exist: {repo_path}")
    hooks_dir = _hooks_dir(repo_path)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    interpreter = python_exe or sys.executable
    actions: dict[str, str] = {}
    for stage in hooks:
        if stage not in ALL_HOOKS:
            raise HookInstallError(f"Unknown hook: {stage}")
        target = hooks_dir / stage
        if target.exists() and not _is_ours(target):
            if not force:
                actions[stage] = f"skipped (existing non-ast-auditor hook: {target}; use --force to back up and replace)"
                continue
            backup = target.with_name(target.name + ".bak")
            target.replace(backup)
        target.write_text(_hook_script(stage, fail_on, interpreter), encoding="utf-8", newline="\n")
        try:
            mode = target.stat().st_mode
            target.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            pass
        actions[stage] = f"installed -> {target}"
    return actions


def uninstall_hooks(repo: str | Path, *, hooks: tuple[str, ...] = ALL_HOOKS) -> dict[str, str]:
    repo_path = Path(repo).expanduser().resolve()
    hooks_dir = _hooks_dir(repo_path)
    actions: dict[str, str] = {}
    for stage in hooks:
        target = hooks_dir / stage
        if not target.exists():
            actions[stage] = "not installed"
            continue
        if not _is_ours(target):
            actions[stage] = "left untouched (not installed by ast-pr-auditor)"
            continue
        target.unlink()
        actions[stage] = f"removed {target}"
        backup = target.with_name(target.name + ".bak")
        if backup.exists():
            backup.replace(target)
            actions[stage] += " (restored backup)"
    return actions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install ast-pr-auditor pre-commit / pre-push hooks into a git repository.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--repo", default=".", help="Repository directory (default: current directory)")
    parser.add_argument(
        "--hooks",
        default=",".join(ALL_HOOKS),
        help="Comma-separated hooks to install: pre-commit, pre-push (default: both)",
    )
    parser.add_argument(
        "--fail-on",
        choices=list(FAIL_ON_CHOICES),
        default="high",
        help="Threshold baked into the hook scripts; override with AST_AUDITOR_FAIL_ON (default: high)",
    )
    parser.add_argument("--force", action="store_true", help="Back up and replace existing foreign hooks")
    parser.add_argument("--uninstall", action="store_true", help="Remove hooks previously installed by this script")
    parser.add_argument("--python", default=None, help="Python interpreter to embed in the hook script (default: this Python)")
    args = parser.parse_args(argv)

    selected = tuple(part.strip() for part in args.hooks.split(",") if part.strip())
    invalid = [hook for hook in selected if hook not in ALL_HOOKS]
    if invalid or not selected:
        print(f"error: unknown hook(s): {', '.join(invalid) or '(none)'}; choose from {', '.join(ALL_HOOKS)}", file=sys.stderr)
        return 2

    try:
        if args.uninstall:
            actions = uninstall_hooks(args.repo, hooks=selected)
        else:
            actions = install_hooks(
                args.repo,
                hooks=selected,
                fail_on=args.fail_on,
                force=args.force,
                python_exe=args.python,
            )
    except HookInstallError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for stage in selected:
        print(f"{stage}: {actions.get(stage, 'no action')}")
    if not args.uninstall and any(actions.get(stage, "").startswith("installed") for stage in selected):
        print("")
        print("Hooks installed. They run on the next `git commit` / `git push` from a shell that can see git.")
        print("Bypass once with `git commit --no-verify` / `git push --no-verify`.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
