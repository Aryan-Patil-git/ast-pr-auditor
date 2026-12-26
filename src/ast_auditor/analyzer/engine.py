"""Audit orchestration: git diff -> AST mapping -> deterministic rules -> context -> LLM."""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..diff.git_diff import (
    DiffResult,
    FileChangeMap,
    FileDiff,
    GitError,
    compute_diff,
    finding_in_changed_scope,
    map_changes_to_ast,
    merge_ranges,
    read_diff_file,
    ranges_overlap,
)
from ..discovery import iter_source_files
from ..index.sqlite_store import IndexReport, IndexStore, update_index
from ..models import (
    SEVERITY_ORDER,
    TOOL_NAME,
    TOOL_VERSION,
    Finding,
    severity_meets_threshold,
)
from ..parser import ParsedFile, ParseError, Symbol, detect_language, parse_source
from .llm_runner import LLMConfig, LLMError, LLMRunner, LLMUnavailable, LLMUnit
from .rules import run_rules

MAX_CALLERS = 10
MAX_CALLEES = 25


@dataclass
class AuditOptions:
    repo: str = "."
    db_path: Optional[str] = None
    mode: str = "working"  # working | staged | range | all
    base: Optional[str] = None
    head: Optional[str] = None
    rev_range: Optional[str] = None
    include_untracked: bool = True
    fail_on: str = "high"
    use_rules: bool = True
    use_llm: bool = False
    llm_url: Optional[str] = None
    llm_model: Optional[str] = None
    llm_timeout: Optional[float] = None
    llm_api_key: Optional[str] = None
    llm_max_tokens: Optional[int] = None
    max_llm_units: int = 12
    index: bool = True
    full_index: bool = False


@dataclass
class AuditReport:
    repo: str = ""
    mode: str = "working"
    label: str = ""
    base: Optional[str] = None
    head: Optional[str] = None
    fail_on: str = "high"
    failed: bool = False
    findings: list[Finding] = field(default_factory=list)
    files: list[dict[str, Any]] = field(default_factory=list)
    changed_files: int = 0
    audited_files: int = 0
    changed_symbol_count: int = 0
    index: dict[str, Any] = field(default_factory=dict)
    llm: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    duration_sec: float = 0.0

    def summary(self) -> dict[str, Any]:
        by_severity = {level: 0 for level in SEVERITY_ORDER}
        by_category: dict[str, int] = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            by_category[finding.category] = by_category.get(finding.category, 0) + 1
        rule_count = sum(1 for f in self.findings if f.source == "rule")
        llm_count = sum(1 for f in self.findings if f.source == "llm")
        return {
            "total": len(self.findings),
            "by_severity": by_severity,
            "by_category": dict(sorted(by_category.items())),
            "rule_findings": rule_count,
            "llm_findings": llm_count,
            "threshold": self.fail_on,
            "failed": self.failed,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "repo": self.repo,
            "mode": self.mode,
            "diff_label": self.label,
            "base": self.base,
            "head": self.head,
            "fail_on": self.fail_on,
            "failed": self.failed,
            "summary": self.summary(),
            "changed_files": self.changed_files,
            "audited_files": self.audited_files,
            "changed_symbol_count": self.changed_symbol_count,
            "findings": [finding.to_dict() for finding in self.findings],
            "context": {"files": self.files},
            "llm": self.llm,
            "index": self.index,
            "errors": self.errors,
            "duration_sec": self.duration_sec,
        }


def resolve_db_path(repo: Path, db_path: Optional[str]) -> Path:
    if db_path:
        candidate = Path(db_path).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        return candidate.resolve()
    return (repo / ".ast-auditor" / "index.sqlite").resolve()


def _all_files_diff(repo_path: Path) -> DiffResult:
    files: list[FileDiff] = []
    for source_file in iter_source_files(repo_path):
        try:
            raw = source_file.path.read_bytes()
        except OSError:
            continue
        line_count = len(raw.decode("utf-8", errors="replace").splitlines())
        if line_count == 0:
            continue
        files.append(
            FileDiff(
                path=source_file.rel_path,
                git_path=source_file.rel_path,
                status="added",
                changed_ranges=[(1, line_count)],
                is_new=True,
            )
        )
    return DiffResult(mode="all", files=files, label="all indexed source files", snapshot=None)


def _collect_changes(repo_path: Path, options: AuditOptions) -> DiffResult:
    if options.mode == "all":
        return _all_files_diff(repo_path)
    return compute_diff(
        repo_path,
        mode=options.mode,
        base=options.base,
        head=options.head,
        rev_range=options.rev_range,
        include_untracked=options.include_untracked,
    )


def _top_level_runs(change_map: FileChangeMap, parsed: ParsedFile) -> list[tuple[int, int]]:
    """Return inclusive constructor runs touched by the change that lie outside every callable."""
    callables = parsed.callables()
    runs: list[tuple[int, int]] = []
    for a, b in change_map.changed_ranges:
        run_start: Optional[int] = None
        previous: Optional[int] = None
        for line in range(a, b + 1):
            inside = any(s.start_line <= line <= s.end_line for s in callables)
            if inside:
                if run_start is not None and previous is not None:
                    runs.append((run_start, previous))
                run_start = None
                previous = None
            else:
                if run_start is None:
                    run_start = line
                previous = line
        if run_start is not None and previous is not None:
            runs.append((run_start, previous))
    return merge_ranges(runs)


def _run_llm_stage(
    options: AuditOptions,
    units: list[LLMUnit],
) -> tuple[list[Finding], dict[str, Any]]:
    base_info: dict[str, Any] = {
        "enabled": bool(options.use_llm),
        "configured": False,
        "status": "disabled",
        "units": len(units),
        "units_completed": 0,
        "requests": 0,
        "failures": 0,
        "findings": 0,
        "model": None,
        "endpoint": None,
        "error": None,
    }
    if not options.use_llm:
        return [], base_info
    config = LLMConfig.from_env(
        url=options.llm_url,
        model=options.llm_model,
        timeout=options.llm_timeout,
        api_key=options.llm_api_key,
    )
    if options.llm_max_tokens is not None:
        config.max_tokens = max(1, int(options.llm_max_tokens))
    base_info["configured"] = config.enabled
    base_info["model"] = config.model
    base_info["endpoint"] = config.chat_url if config.enabled else None
    if not config.enabled:
        base_info["status"] = "skipped: AST_AUDITOR_LLM_URL is not set"
        return [], base_info
    if not units:
        base_info["status"] = "skipped: no changed review units"
        return [], base_info
    runner = LLMRunner(config)
    llm_findings: list[Finding] = []
    status = "ok"
    for unit in units:
        try:
            found = runner.audit_unit(unit)
        except LLMUnavailable as exc:
            status = f"unavailable: {exc}"
            base_info["error"] = str(exc)
            base_info["failures"] += 1
            break
        except LLMError as exc:
            status = "error"
            base_info["error"] = str(exc)
            base_info["failures"] += 1
            break
        base_info["units_completed"] += 1
        llm_findings.extend(found)
    base_info["requests"] = runner.requests_sent
    base_info["findings"] = len(llm_findings)
    base_info["status"] = status
    return llm_findings, base_info


def run_audit(options: AuditOptions) -> AuditReport:
    """Run a full audit for *options* and return an :class:`AuditReport`."""
    started = time.perf_counter()
    repo_path = Path(options.repo).expanduser().resolve()
    if not repo_path.is_dir():
        raise GitError(f"Repository path does not exist or is not a directory: {repo_path}")

    diff_result = _collect_changes(repo_path, options)
    db_path = resolve_db_path(repo_path, options.db_path)
    report = AuditReport(
        repo=str(repo_path),
        mode=diff_result.mode,
        label=diff_result.label,
        base=diff_result.base,
        head=diff_result.head,
        fail_on=options.fail_on,
        changed_files=len(diff_result.files),
    )

    store = IndexStore(db_path)
    try:
        index_report: Optional[IndexReport] = None
        if options.index:
            index_report = update_index(repo_path, store, full=options.full_index)
        if index_report is not None:
            report.index = index_report.to_dict()
            report.errors.extend(f"index: {err}" for err in index_report.errors)

        # ---- pass 1: parse changed files, map diff -> AST, run rules ---------
        entries: list[dict[str, Any]] = []
        deterministic_findings: list[Finding] = []
        for file_diff in diff_result.files:
            language = detect_language(file_diff.path)
            if language is None:
                continue
            content = read_diff_file(repo_path, file_diff, diff_result.snapshot)
            if content is None:
                report.errors.append(f"{file_diff.path}: could not read the new file version")
                continue
            try:
                parsed = parse_source(file_diff.path, content, language=language)
            except ParseError as exc:
                report.errors.append(f"{file_diff.path}: {exc}")
                continue
            change_map = map_changes_to_ast(parsed, file_diff.changed_ranges, is_new=file_diff.is_new)
            in_scope: list[Finding] = []
            if options.use_rules:
                for finding in run_rules(parsed):
                    if finding_in_changed_scope(change_map, parsed, finding.line, finding.end_line):
                        in_scope.append(finding)
            deterministic_findings.extend(in_scope)
            db_callables = store.callables_in_file(file_diff.path) if options.index else []
            entries.append(
                {
                    "file_diff": file_diff,
                    "parsed": parsed,
                    "change_map": change_map,
                    "findings": in_scope,
                    "db_callables": db_callables,
                    "input_sha1": parsed.sha1,
                }
            )
            # If the file on disk differs from the audited snapshot (range/staged modes),
            # make sure the call graph reflects the audited version of this file.
            if options.index and index_report is not None:
                try:
                    on_disk = (repo_path / file_diff.path).read_bytes()
                except OSError:
                    on_disk = None
                if on_disk is None or hashlib.sha1(on_disk).hexdigest() != parsed.sha1:
                    store.upsert_parsed_file(parsed)
                    entries[-1]["db_callables"] = store.callables_in_file(file_diff.path)

        # ---- pass 2: build changed-symbol context + LLM units ---------------
        def db_symbol_for(parsed: ParsedFile, sym: Symbol, db_callables: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
            for row in db_callables:
                if row["qualified_name"] == sym.qualified_name and row["start_line"] == sym.start_line:
                    return row
            for row in db_callables:
                if row["qualified_name"] == sym.qualified_name:
                    return row
            return None

        matched: dict[tuple[str, str, int], Optional[dict[str, Any]]] = {}
        all_changed_ids: set[int] = set()
        for entry in entries:
            parsed = entry["parsed"]
            for sym in entry["change_map"].changed_symbols:
                row = db_symbol_for(parsed, sym, entry["db_callables"])
                matched[(entry["file_diff"].path, sym.qualified_name, sym.start_line)] = row
                if row is not None:
                    all_changed_ids.add(int(row["id"]))

        units: list[LLMUnit] = []
        audited = 0
        for entry in entries:
            parsed: ParsedFile = entry["parsed"]
            change_map: FileChangeMap = entry["change_map"]
            file_diff: FileDiff = entry["file_diff"]
            in_scope: list[Finding] = entry["findings"]
            audited += 1
            file_ctx: dict[str, Any] = {
                "file": file_diff.path,
                "language": parsed.language,
                "is_new": file_diff.is_new,
                "changed_ranges": [[a, b] for a, b in change_map.changed_ranges],
                "top_level_changed": change_map.top_level_changed,
                "changed_symbols": [],
            }
            for sym in change_map.changed_symbols:
                row = matched.get((file_diff.path, sym.qualified_name, sym.start_line))
                callers: list[dict[str, Any]] = []
                callees: list[dict[str, Any]] = []
                if row is not None and options.index:
                    callers = store.callers_of(
                        row["name"],
                        exclude_ids=all_changed_ids,
                        language=row.get("language"),
                        limit=MAX_CALLERS,
                    )
                    callees = store.callees_of(int(row["id"]), limit=MAX_CALLEES)
                    callers = [
                        {
                            "name": caller["name"],
                            "qualified_name": caller["qualified_name"],
                            "kind": caller["kind"],
                            "file": caller["file"],
                            "start_line": caller["start_line"],
                            "end_line": caller["end_line"],
                            "signature": caller["signature"],
                            "call_line": caller["call_line"],
                            "callee_expr": caller["callee_expr"],
                        }
                        for caller in callers
                    ]
                    callees = [
                        {
                            "callee_name": callee["callee_name"],
                            "callee_expr": callee["callee_expr"],
                            "call_line": callee["call_line"],
                            "resolved": callee["resolved"],
                            "target": callee["target"],
                        }
                        for callee in callees
                    ]
                sym_node = parsed.node_for(sym)
                risky_entries: list[dict[str, Any]] = []
                if sym_node is not None:
                    for risky in parsed.risky:
                        if sym_node.start_byte <= risky.start_byte <= sym_node.end_byte:
                            risky_entries.append({"kind": risky.kind, "name": risky.name, "line": risky.line})
                clipped_ranges = [
                    (max(a, sym.start_line), min(b, sym.end_line))
                    for a, b in change_map.changed_ranges
                    if ranges_overlap(a, b, sym.start_line, sym.end_line)
                ]
                sym_ctx = {
                    "qualified_name": sym.qualified_name,
                    "name": sym.name,
                    "kind": sym.kind,
                    "start_line": sym.start_line,
                    "end_line": sym.end_line,
                    "signature": sym.signature,
                    "changed_ranges": [[a, b] for a, b in clipped_ranges],
                    "callers": callers,
                    "callees": callees,
                    "risky_nodes": risky_entries,
                }
                file_ctx["changed_symbols"].append(sym_ctx)
                if options.use_llm:
                    existing = [
                        f.to_dict()
                        for f in in_scope
                        if sym.start_line <= f.line <= sym.end_line
                    ]
                    units.append(
                        LLMUnit(
                            file=file_diff.path,
                            language=parsed.language,
                            start_line=sym.start_line,
                            end_line=sym.end_line,
                            code_lines=parsed.lines,
                            qualified_name=sym.qualified_name,
                            kind=sym.kind,
                            signature=sym.signature,
                            changed_ranges=clipped_ranges,
                            risky=risky_entries,
                            callers=callers,
                            callees=callees,
                            existing_findings=existing,
                            is_top_level=False,
                            anchor_line=sym.start_line,
                        )
                    )
            if options.use_llm:
                for run_start, run_end in _top_level_runs(change_map, parsed):
                    existing = [
                        f.to_dict()
                        for f in in_scope
                        if run_start <= f.line <= run_end
                    ]
                    top_risky = [
                        {"kind": r.kind, "name": r.name, "line": r.line}
                        for r in parsed.risky
                        if run_start <= r.line <= run_end
                    ]
                    units.append(
                        LLMUnit(
                            file=file_diff.path,
                            language=parsed.language,
                            start_line=run_start,
                            end_line=run_end,
                            code_lines=parsed.lines,
                            qualified_name=None,
                            kind="top-level",
                            signature="",
                            changed_ranges=[(run_start, run_end)],
                            risky=top_risky,
                            existing_findings=existing,
                            is_top_level=True,
                            anchor_line=run_start,
                        )
                    )
            report.files.append(file_ctx)
            report.changed_symbol_count += len(change_map.changed_symbols)

        report.audited_files = audited
        units.sort(key=lambda u: (u.file, u.start_line, 0 if not u.is_top_level else 1))
        units = units[: max(0, int(options.max_llm_units))]
        llm_findings, llm_info = _run_llm_stage(options, units)
        report.llm = llm_info

        all_findings = sorted(deterministic_findings + llm_findings, key=Finding.sort_key)
        report.findings = all_findings
        report.failed = any(severity_meets_threshold(f.severity, options.fail_on) for f in all_findings)
    finally:
        store.close()

    report.duration_sec = round(time.perf_counter() - started, 3)
    return report
