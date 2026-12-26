"""Command line interface for ast-pr-auditor.

Subcommands::

    ast-auditor index [--repo .] [--db PATH] [--full]
    ast-auditor audit [--repo .] [--working|--staged|--base REV [--head REV]|--rev RANGE|--all]
                      [--format text|json|sarif|github] [--fail-on high] [--llm]
    ast-auditor rules [--format text|json]        (alias: list-rules)
    ast-auditor hook pre-commit|pre-push
    ast-auditor version

Exit codes: 0 = passed / no threshold breach, 1 = findings meet or exceed the
``--fail-on`` threshold, 2 = invalid usage or operational error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from .analyzer.engine import AuditOptions, AuditReport, resolve_db_path, run_audit
from .analyzer.rules import all_rules
from .analyzer.llm_runner import ENV_URL
from .diff.git_diff import EMPTY_TREE, GitError
from .index.sqlite_store import IndexStore, update_index
from .models import (
    FAIL_ON_CHOICES,
    TOOL_DISPLAY_NAME,
    TOOL_NAME,
    TOOL_VERSION,
    Finding,
)
from .output import (
    FORMATS,
    render_json,
    render_report,
    render_rules_json,
    render_rules_text,
    render_text,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

PROG = "ast-auditor"


class CLIError(Exception):
    """A user-facing CLI error (exit code 2)."""


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------


def _add_repo_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo", default=".", metavar="PATH", help="Repository directory (default: current directory)")
    parser.add_argument(
        "--db",
        default=None,
        metavar="PATH",
        help="SQLite index path (default: <repo>/.ast-auditor/index.sqlite)",
    )


def _add_fail_on(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--fail-on",
        choices=list(FAIL_ON_CHOICES),
        default=None,
        metavar="LEVEL",
        help="Exit 1 when a finding's severity is at least LEVEL: critical, high, medium, low or never (default: high)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=f"{TOOL_DISPLAY_NAME}: AST-aware pull request and security auditor for Python, C/C++ and Rust.",
        epilog="Exit codes: 0 = pass, 1 = findings at/above --fail-on threshold, 2 = error.",
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # -- index --------------------------------------------------------------
    p_index = sub.add_parser("index", help="Build or incrementally update the SQLite symbol and call-graph index")
    _add_repo_args(p_index)
    p_index.add_argument("--full", action="store_true", help="Reindex every source file (ignore cached hashes)")
    p_index.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")

    # -- audit --------------------------------------------------------------
    p_audit = sub.add_parser("audit", help="Audit changed code (diff -> enclosing AST functions -> rules + optional LLM)")
    _add_repo_args(p_audit)
    mode = p_audit.add_mutually_exclusive_group()
    mode.add_argument("--working", action="store_true", help="Audit uncommitted changes vs HEAD, including untracked files (default)")
    mode.add_argument("--staged", action="store_true", help="Audit only staged (index) changes")
    mode.add_argument("--all", action="store_true", help="Audit every source file instead of a diff")
    rev_group = p_audit.add_mutually_exclusive_group()
    rev_group.add_argument(
        "--base",
        metavar="REV",
        default=None,
        help="Base revision for a commit range; audits REV...HEAD (or --head), or REV vs the working tree without --head",
    )
    p_audit.add_argument("--head", metavar="REV", default=None, help="Head revision used with --base (three-dot diff BASE...HEAD)")
    rev_group.add_argument("--rev", metavar="RANGE", default=None, help="Explicit git revision range, e.g. main..feature or HEAD~3..HEAD")
    p_audit.add_argument("--no-untracked", action="store_true", help="Do not include untracked files in --working mode")
    p_audit.add_argument(
        "--format",
        choices=list(FORMATS),
        default="text",
        help="Output format: text, json, sarif (2.1.0) or github (Actions annotations) (default: text)",
    )
    p_audit.add_argument("--output", "-o", metavar="FILE", default=None, help="Write the report to FILE instead of stdout")
    _add_fail_on(p_audit)
    p_audit.add_argument("--no-rules", action="store_true", help="Skip the deterministic rule engine (use with --llm)")
    p_audit.add_argument("--llm", action="store_true", help=f"Run the optional LLM review stage (also enabled by {ENV_URL})")
    p_audit.add_argument("--no-llm", action="store_true", help="Disable the LLM stage even when the environment enables it")
    p_audit.add_argument("--llm-url", metavar="URL", default=None, help="OpenAI-compatible server URL (e.g. http://127.0.0.1:8080)")
    p_audit.add_argument("--llm-model", metavar="NAME", default=None, help="Model name sent to the LLM server")
    p_audit.add_argument("--llm-timeout", metavar="SECONDS", type=float, default=None, help="LLM request timeout in seconds")
    p_audit.add_argument("--llm-api-key", metavar="KEY", default=None, help="Optional bearer token for the LLM server")
    p_audit.add_argument("--llm-max-tokens", metavar="N", type=int, default=None, help="Maximum tokens generated per LLM request")
    p_audit.add_argument("--max-llm-units", metavar="N", type=int, default=12, help="Maximum number of changed review units sent to the LLM (default: 12)")
    p_audit.add_argument("--no-index", action="store_true", help="Do not update or query the SQLite index (no caller/callee context)")
    p_audit.add_argument("--full-index", action="store_true", help="Force a full reindex before auditing")

    # -- rules --------------------------------------------------------------
    for name in ("rules", "list-rules"):
        p_rules = sub.add_parser(name, help="List the deterministic rules")
        p_rules.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")

    # -- hook ---------------------------------------------------------------
    p_hook = sub.add_parser("hook", help="Git hook helpers (used by scripts/install_hooks.py)")
    hook_sub = p_hook.add_subparsers(dest="hook_command", metavar="STAGE")
    for stage, help_text in (
        ("pre-commit", "Audit staged changes; exit 1 blocks the commit"),
        ("pre-push", "Audit commits being pushed (reads git pre-push ref lines from stdin)"),
    ):
        p_stage = hook_sub.add_parser(stage, help=help_text)
        _add_repo_args(p_stage)
        _add_fail_on(p_stage)
        p_stage.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")
        p_stage.add_argument("--llm", action="store_true", help="Enable the optional LLM review stage for this hook run")
        p_stage.add_argument("--no-llm", action="store_true", help="Disable the LLM stage even when the environment enables it")
        p_stage.add_argument("--remote", default=None, help="Remote name (informational, passed by git)")

    # -- version ------------------------------------------------------------
    sub.add_parser("version", help="Print the version")
    return parser


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _wants_llm(args: argparse.Namespace) -> bool:
    if getattr(args, "no_llm", False):
        return False
    if getattr(args, "llm", False) or getattr(args, "llm_url", None):
        return True
    return bool(os.environ.get(ENV_URL, "").strip())


def _resolve_fail_on(args: argparse.Namespace, *, hook_default: Optional[str] = None) -> str:
    value = getattr(args, "fail_on", None)
    if value:
        return value
    if hook_default is not None:
        return hook_default
    return "high"


def _emit(text: str, output: Optional[str] = None) -> None:
    if output:
        target = Path(output).expanduser()
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    else:
        stream = sys.stdout
        try:
            stream.write(text)
        except UnicodeEncodeError:  # pragma: no cover - legacy Windows consoles
            stream.write(text.encode("ascii", "replace").decode("ascii"))
        stream.flush()


# ---------------------------------------------------------------------------
# index command
# ---------------------------------------------------------------------------


def _render_index_text(report_dict: dict[str, Any]) -> str:
    stats = report_dict.get("stats", {})
    langs = ", ".join(f"{k}: {v}" for k, v in stats.get("languages", {}).items()) or "none"
    lines = [
        f"{TOOL_DISPLAY_NAME} v{TOOL_VERSION} - index",
        f"Repository : {report_dict.get('repo')}",
        f"Database   : {report_dict.get('database')}",
        f"Result     : {report_dict.get('files_total', 0)} source file(s) ({langs}); "
        f"{report_dict.get('indexed', 0)} indexed, {report_dict.get('unchanged', 0)} unchanged, "
        f"{report_dict.get('removed', 0)} removed in {report_dict.get('duration_sec', 0)}s",
        f"Contents   : {stats.get('symbols', 0)} symbols, {stats.get('call_edges', 0)} call edges, "
        f"{stats.get('risky_nodes', 0)} risky AST nodes",
    ]
    errors = report_dict.get("errors") or []
    if errors:
        lines.append("Warnings   :")
        lines.extend(f"  - {error}" for error in errors)
    return "\n".join(lines) + "\n"


def cmd_index(args: argparse.Namespace) -> int:
    repo = Path(args.repo).expanduser()
    if not repo.is_dir():
        raise CLIError(f"Repository path does not exist or is not a directory: {repo}")
    repo_path = repo.resolve()
    db_path = resolve_db_path(repo_path, args.db)
    store = IndexStore(db_path)
    try:
        report = update_index(repo_path, store, full=bool(args.full))
    finally:
        store.close()
    payload = report.to_dict()
    if args.format == "json":
        _emit(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        _emit(_render_index_text(payload))
    return EXIT_OK


# ---------------------------------------------------------------------------
# audit command
# ---------------------------------------------------------------------------


def _resolve_mode(args: argparse.Namespace) -> dict[str, Any]:
    if args.all:
        return {"mode": "all"}
    if args.staged:
        return {"mode": "staged"}
    if args.rev:
        return {"mode": "range", "rev_range": args.rev}
    if args.base:
        return {"mode": "range", "base": args.base, "head": args.head}
    if args.head:
        raise CLIError("--head requires --base")
    return {"mode": "working"}


def _audit_options_from_args(args: argparse.Namespace) -> AuditOptions:
    mode_kwargs = _resolve_mode(args)
    use_llm = _wants_llm(args)
    use_rules = not bool(getattr(args, "no_rules", False))
    if not use_rules and not use_llm:
        raise CLIError("--no-rules requires the LLM stage to be enabled (use --llm or set AST_AUDITOR_LLM_URL)")
    return AuditOptions(
        repo=str(Path(args.repo).expanduser()),
        db_path=args.db,
        mode=mode_kwargs["mode"],
        base=mode_kwargs.get("base"),
        head=mode_kwargs.get("head"),
        rev_range=mode_kwargs.get("rev_range"),
        include_untracked=not bool(getattr(args, "no_untracked", False)),
        fail_on=_resolve_fail_on(args),
        use_rules=use_rules,
        use_llm=use_llm,
        llm_url=getattr(args, "llm_url", None),
        llm_model=getattr(args, "llm_model", None),
        llm_timeout=getattr(args, "llm_timeout", None),
        llm_api_key=getattr(args, "llm_api_key", None),
        llm_max_tokens=getattr(args, "llm_max_tokens", None),
        max_llm_units=int(getattr(args, "max_llm_units", 12) or 12),
        index=not bool(getattr(args, "no_index", False)),
        full_index=bool(getattr(args, "full_index", False)),
    )


def cmd_audit(args: argparse.Namespace) -> int:
    options = _audit_options_from_args(args)
    if not Path(options.repo).is_dir():
        raise CLIError(f"Repository path does not exist or is not a directory: {options.repo}")
    report = run_audit(options)
    text = render_report(report, args.format)
    _emit(text, getattr(args, "output", None))
    return EXIT_FINDINGS if report.failed else EXIT_OK


# ---------------------------------------------------------------------------
# rules command
# ---------------------------------------------------------------------------


def cmd_rules(args: argparse.Namespace) -> int:
    rules = all_rules()
    if args.format == "json":
        _emit(render_rules_json(rules))
    else:
        _emit(render_rules_text(rules))
    return EXIT_OK


# ---------------------------------------------------------------------------
# hook commands
# ---------------------------------------------------------------------------

_COMMON_HOOK_AUDIT_ATTRS = (
    "repo",
    "db",
    "fail_on",
    "format",
    "llm",
    "no_llm",
    "remote",
)


def _hook_arg_namespace(stage_args: argparse.Namespace, **overrides: Any) -> argparse.Namespace:
    """Build an ``audit``-compatible namespace from hook arguments."""
    values: dict[str, Any] = {
        "repo": stage_args.repo,
        "db": stage_args.db,
        "fail_on": stage_args.fail_on,
        "format": stage_args.format,
        "output": None,
        "working": False,
        "staged": False,
        "all": False,
        "base": None,
        "head": None,
        "rev": None,
        "no_untracked": False,
        "no_rules": False,
        "llm": bool(getattr(stage_args, "llm", False)),
        "no_llm": bool(getattr(stage_args, "no_llm", False)),
        "llm_url": None,
        "llm_model": None,
        "llm_timeout": None,
        "llm_api_key": None,
        "llm_max_tokens": None,
        "max_llm_units": 12,
        "no_index": False,
        "full_index": False,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def _fail_on_for_hook(args: argparse.Namespace) -> str:
    env_value = os.environ.get("AST_AUDITOR_FAIL_ON", "").strip().lower()
    if args.fail_on:
        return args.fail_on
    if env_value in FAIL_ON_CHOICES:
        return env_value
    return "high"


def _finding_key(finding: Finding) -> tuple[Any, ...]:
    return (finding.rule_id, finding.file, finding.line, finding.source, finding.category, finding.explanation[:120])


def _emit_hook_report(report: AuditReport, fmt: str) -> None:
    if fmt == "json":
        _emit(render_json(report) + "\n")
    else:
        _emit(render_text(report))


def cmd_hook_pre_commit(args: argparse.Namespace) -> int:
    fail_on = _fail_on_for_hook(args)
    ns = _hook_arg_namespace(args, staged=True, fail_on=fail_on)
    try:
        options = _audit_options_from_args(ns)
    except CLIError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        report = run_audit(options)
    except GitError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit_hook_report(report, args.format)
    if report.failed:
        print(
            f"{PROG}: pre-commit blocked: findings meet threshold '{fail_on}'. "
            "Fix them, or bypass once with `git commit --no-verify`.",
            file=sys.stderr,
        )
        return EXIT_FINDINGS
    return EXIT_OK


def _parse_pre_push_stdin(stream: Any) -> list[tuple[str, str, str, str]]:
    refs: list[tuple[str, str, str, str]] = []
    for raw_line in stream:
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 4:
            continue
        refs.append((parts[0], parts[1], parts[2], parts[3]))
    return refs


def _is_zero_sha(sha: str) -> bool:
    return bool(sha) and set(sha) == {"0"}


def cmd_hook_pre_push(args: argparse.Namespace) -> int:
    fail_on = _fail_on_for_hook(args)
    if sys.stdin is None:
        return EXIT_OK
    refs = _parse_pre_push_stdin(sys.stdin)
    if not refs:
        return EXIT_OK
    repo = Path(args.repo).expanduser()
    if not repo.is_dir():
        print(f"{PROG}: error: repository not found: {repo}", file=sys.stderr)
        return EXIT_ERROR

    combined_findings: list[Finding] = []
    seen: set[tuple[Any, ...]] = set()
    reports: list[AuditReport] = []
    errors: list[str] = []
    llm_state: dict[str, Any] = {}

    for _local_ref, local_sha, _remote_ref, remote_sha in refs:
        if _is_zero_sha(local_sha):
            continue  # branch deletion: nothing new to audit
        if _is_zero_sha(remote_sha):
            # New ref on the remote: every file at the pushed commit is new to the remote.
            ns = _hook_arg_namespace(args, rev=f"{EMPTY_TREE}..{local_sha}", fail_on=fail_on)
            fallback_ns = _hook_arg_namespace(args, all=True, fail_on=fail_on)
        else:
            ns = _hook_arg_namespace(args, base=remote_sha, head=local_sha, fail_on=fail_on)
            fallback_ns = _hook_arg_namespace(args, rev=f"{EMPTY_TREE}..{local_sha}", fail_on=fail_on)
        try:
            options = _audit_options_from_args(ns)
        except CLIError as exc:
            errors.append(str(exc))
            continue
        try:
            report = run_audit(options)
        except GitError:
            # The remote commit may not exist locally (e.g. shallow clone); audit the full pushed tree.
            try:
                report = run_audit(_audit_options_from_args(fallback_ns))
            except GitError as exc:
                errors.append(str(exc))
                continue
        reports.append(report)
        if report.llm:
            llm_state = report.llm
        for finding in report.findings:
            key = _finding_key(finding)
            if key not in seen:
                seen.add(key)
                combined_findings.append(finding)

    if not reports and errors:
        for error in errors:
            print(f"{PROG}: error: {error}", file=sys.stderr)
        return EXIT_ERROR

    combined = AuditReport(
        repo=str(repo.resolve()),
        mode="hook:pre-push",
        label="commits being pushed",
        fail_on=fail_on,
    )
    combined.findings = sorted(combined_findings, key=Finding.sort_key)
    combined.failed = any(f.severity and _meets(f.severity, fail_on) for f in combined.findings)
    combined.llm = llm_state
    combined.errors = errors
    combined.changed_files = sum(r.changed_files for r in reports)
    combined.audited_files = sum(r.audited_files for r in reports)
    combined.changed_symbol_count = sum(r.changed_symbol_count for r in reports)
    if reports:
        combined.index = reports[-1].index
    _emit_hook_report(combined, args.format)
    if combined.failed:
        print(
            f"{PROG}: pre-push blocked: findings meet threshold '{fail_on}'. "
            "Fix them, or bypass once with `git push --no-verify`.",
            file=sys.stderr,
        )
        return EXIT_FINDINGS
    return EXIT_OK


def _meets(severity: str, fail_on: str) -> bool:
    from .models import severity_meets_threshold

    return severity_meets_threshold(severity, fail_on)


# ---------------------------------------------------------------------------
# version command / entry point
# ---------------------------------------------------------------------------


def cmd_version(_args: argparse.Namespace) -> int:
    _emit(f"{PROG} {TOOL_VERSION}\n")
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = getattr(args, "command", None)
    try:
        if command is None:
            parser.print_help()
            return EXIT_ERROR
        if command == "index":
            return cmd_index(args)
        if command == "audit":
            return cmd_audit(args)
        if command in ("rules", "list-rules"):
            return cmd_rules(args)
        if command == "hook":
            hook_command = getattr(args, "hook_command", None)
            if hook_command == "pre-commit":
                return cmd_hook_pre_commit(args)
            if hook_command == "pre-push":
                return cmd_hook_pre_push(args)
            parser.parse_args(["hook", "--help"])
            return EXIT_ERROR
        if command == "version":
            return cmd_version(args)
        print(f"{PROG}: error: unknown command {command!r}", file=sys.stderr)
        return EXIT_ERROR
    except CLIError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except GitError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except ValueError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover
        print(f"{PROG}: interrupted", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        if os.environ.get("AST_AUDITOR_DEBUG"):
            raise
        print(f"{PROG}: error: unexpected failure: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
