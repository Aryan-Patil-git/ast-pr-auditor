"""Output formatters: text, JSON, SARIF 2.1.0 and GitHub Actions annotations."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, Optional

from .analyzer.engine import AuditReport
from .analyzer.rules import all_rules, rule_by_id
from .models import (
    LLM_RULE,
    SEVERITY_ORDER,
    TOOL_DISPLAY_NAME,
    TOOL_NAME,
    TOOL_VERSION,
    Finding,
    RuleInfo,
)

FORMATS: tuple[str, ...] = ("text", "json", "sarif", "github")

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _rule_info_map(findings: Iterable[Finding]) -> dict[str, RuleInfo]:
    mapping: dict[str, RuleInfo] = {info.rule_id: info for info in all_rules()}
    mapping[LLM_RULE.rule_id] = LLM_RULE
    for finding in findings:
        if finding.rule_id not in mapping:
            mapping[finding.rule_id] = RuleInfo(
                rule_id=finding.rule_id,
                title=finding.title or finding.category,
                severity=finding.severity,
                category=finding.category,
                languages=("python", "c", "cpp", "rust"),
                description=finding.explanation,
                cwe=(),
                source=finding.source,
            )
    return mapping


def render_text(report: AuditReport) -> str:
    summary = report.summary()
    lines: list[str] = []
    lines.append(f"{TOOL_DISPLAY_NAME} v{TOOL_VERSION}")
    lines.append(f"Repository : {report.repo}")
    lines.append(f"Diff       : {report.label} (mode: {report.mode})")
    if report.base or report.head:
        lines.append(f"Revisions  : base={report.base or '-'} head={report.head or '-'}")
    index = report.index or {}
    if index.get("stats"):
        stats = index["stats"]
        langs = ", ".join(f"{k}: {v}" for k, v in stats.get("languages", {}).items())
        lines.append(
            f"Index      : {stats.get('files', 0)} files, {stats.get('symbols', 0)} symbols, "
            f"{stats.get('call_edges', 0)} call edges, {stats.get('risky_nodes', 0)} risky nodes"
            + (f" ({langs})" if langs else "")
        )
        lines.append(
            f"Reindexed  : {index.get('indexed', 0)} file(s), {index.get('unchanged', 0)} unchanged, "
            f"{index.get('removed', 0)} removed"
        )
    lines.append(
        f"Changed    : {report.changed_files} changed file(s), {report.changed_symbol_count} changed "
        f"callable(s), {report.audited_files} file(s) audited"
    )
    changed_symbols: list[str] = []
    for file_ctx in report.files:
        for sym in file_ctx.get("changed_symbols", []):
            changed_symbols.append(f"{file_ctx['file']}:{sym['start_line']} {sym['qualified_name']}")
    if changed_symbols:
        lines.append("Symbols    : " + ", ".join(changed_symbols[:20]) + (" ..." if len(changed_symbols) > 20 else ""))
    lines.append(
        f"Escalated  : {report.changed_symbol_count} changed callable(s) audited; only findings inside changed "
        "functions or changed lines are reported"
    )
    lines.append(f"Threshold  : {report.fail_on}")
    lines.append("")
    by_sev = summary["by_severity"]
    sev_text = ", ".join(f"{level}: {by_sev.get(level, 0)}" for level in SEVERITY_ORDER if level != "info" or by_sev.get("info"))
    lines.append(f"Findings   : {summary['total']} ({sev_text})")
    lines.append("")
    if not report.findings:
        lines.append("No findings in the audited changes.")
    for finding in report.findings:
        line_ref = f"{finding.file}:{finding.line}"
        if finding.end_line and finding.end_line != finding.line:
            line_ref += f"-{finding.end_line}"
        if finding.column and finding.column > 1:
            line_ref += f":{finding.column}"
        lines.append(f"[{finding.severity}] {finding.rule_id} ({finding.category}) {line_ref}")
        if finding.enclosing_symbol:
            lines.append(f"    symbol: {finding.enclosing_symbol}")
        lines.append(f"    {finding.explanation}")
        lines.append(f"    fix: {finding.suggested_fix}")
        if finding.snippet:
            lines.append(f"    > {finding.snippet}")
        lines.append("")
    llm = report.llm or {}
    if llm:
        status = llm.get("status", "disabled")
        detail = ""
        if llm.get("enabled") and llm.get("configured"):
            detail = (
                f" (model={llm.get('model')}, units={llm.get('units_completed', 0)}/{llm.get('units', 0)}, "
                f"requests={llm.get('requests', 0)}, findings={llm.get('findings', 0)})"
            )
        lines.append(f"LLM stage  : {status}{detail}")
        if llm.get("error"):
            lines.append(f"LLM detail : {llm['error']}")
    if report.errors:
        lines.append("Warnings   :")
        for error in report.errors:
            lines.append(f"  - {error}")
    if report.fail_on == "never":
        lines.append("Result     : PASSED (threshold: never)")
    elif report.failed:
        lines.append(f"Result     : FAILED - findings meet or exceed threshold '{report.fail_on}'")
    else:
        lines.append(f"Result     : PASSED - no findings meet threshold '{report.fail_on}'")
    return "\n".join(lines) + "\n"


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _rule_descriptor(info: RuleInfo) -> dict[str, Any]:
    descriptor: dict[str, Any] = {
        "id": info.rule_id,
        "name": info.title.replace(" ", "_"),
        "shortDescription": {"text": info.title},
        "fullDescription": {"text": info.description},
        "defaultConfiguration": {"level": _sarif_level(info.severity)},
        "properties": {
            "category": info.category,
            "languages": list(info.languages),
            "source": info.source,
        },
    }
    if info.cwe:
        descriptor["properties"]["tags"] = ["security", info.category, *info.cwe]
    else:
        descriptor["properties"]["tags"] = ["security", info.category]
    return descriptor


def render_sarif(report: AuditReport) -> str:
    rule_map = _rule_info_map(report.findings)
    ordered_rule_ids = [rule_id for rule_id in rule_map if rule_id != LLM_RULE.rule_id]
    if any(f.rule_id == LLM_RULE.rule_id for f in report.findings) or LLM_RULE.rule_id in rule_map:
        ordered_rule_ids.append(LLM_RULE.rule_id)
    rule_index = {rule_id: idx for idx, rule_id in enumerate(ordered_rule_ids)}
    rules = [_rule_descriptor(rule_map[rule_id]) for rule_id in ordered_rule_ids]
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        end_line = finding.end_line or finding.line
        region: dict[str, Any] = {
            "startLine": max(1, int(finding.line)),
            "startColumn": max(1, int(finding.column or 1)),
            "endLine": max(1, int(end_line)),
        }
        if end_line == finding.line:
            region["endColumn"] = max(int(finding.column or 1), 1)
        fingerprint_source = f"{finding.rule_id}|{finding.file}|{finding.line}|{finding.enclosing_symbol or ''}|{finding.explanation[:80]}"
        fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()[:16]
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index.get(finding.rule_id, 0),
                "level": _sarif_level(finding.severity),
                "message": {
                    "text": f"{finding.explanation} Suggested fix: {finding.suggested_fix}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file, "uriBaseId": "%SRCROOT%"},
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {"astAuditor/v1": fingerprint},
                "properties": {
                    "severity": finding.severity,
                    "category": finding.category,
                    "source": finding.source,
                    "enclosingSymbol": finding.enclosing_symbol,
                },
            }
        )
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "fullName": TOOL_DISPLAY_NAME,
                "informationUri": "https://github.com/ast-pr-auditor/ast-pr-auditor",
                "version": TOOL_VERSION,
                "rules": rules,
            }
        },
        "automationDetails": {"id": "ast-auditor/"},
        "results": results,
        "properties": {
            "threshold": report.fail_on,
            "failed": report.failed,
            "diff": report.label,
        },
    }
    sarif = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# GitHub Actions workflow commands
# ---------------------------------------------------------------------------


def _gh_message_escape(text: str) -> str:
    return (
        str(text)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _gh_property_escape(text: str) -> str:
    return (
        _gh_message_escape(text)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def github_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "notice"


def render_github(report: AuditReport) -> str:
    """Render findings as GitHub Actions workflow commands (inline annotations)."""
    rule_map = _rule_info_map(report.findings)
    lines: list[str] = []
    for finding in report.findings:
        info = rule_map.get(finding.rule_id)
        title = f"{finding.rule_id} ({finding.severity}) {info.title if info else finding.category}"
        message = f"{finding.explanation} Suggested fix: {finding.suggested_fix}"
        props = [
            ("file", finding.file),
            ("line", str(finding.line)),
            ("endLine", str(finding.end_line or finding.line)),
            ("col", str(finding.column or 1)),
            ("title", title),
        ]
        prop_text = ",".join(f"{key}={_gh_property_escape(value)}" for key, value in props)
        lines.append(f"::{github_level(finding.severity)} {prop_text}::{_gh_message_escape(message)}")
    summary = report.summary()
    by_sev = summary["by_severity"]
    sev_text = ", ".join(f"{level}={by_sev.get(level, 0)}" for level in ("critical", "high", "medium", "low"))
    if report.findings:
        notice_text = (
            f"{summary['total']} finding(s) ({sev_text}); threshold {report.fail_on}; failed={report.failed}"
        )
        lines.append(f"::notice title=ast-auditor::{_gh_message_escape(notice_text)}")
    else:
        clean_text = f"No findings in changed code; threshold {report.fail_on}; failed={report.failed}"
        lines.append(f"::notice title=ast-auditor::{_gh_message_escape(clean_text)}")
    return "\n".join(lines) + "\n"


def render_report(report: AuditReport, fmt: str = "text") -> str:
    if fmt == "text":
        return render_text(report)
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_sarif(report)
    if fmt == "github":
        return render_github(report)
    raise ValueError(f"Unknown output format: {fmt!r}")


# ---------------------------------------------------------------------------
# Rule listing
# ---------------------------------------------------------------------------


def render_rules_text(rules: Iterable[RuleInfo]) -> str:
    rows = [("RULE", "SEVERITY", "LANGUAGES", "CATEGORY", "TITLE")]
    for info in rules:
        rows.append(
            (
                info.rule_id,
                info.severity,
                "/".join(info.languages),
                info.category,
                info.title,
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines: list[str] = []
    for idx, row in enumerate(rows):
        line = "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip()
        lines.append(line)
        if idx == 0:
            lines.append("  ".join("-" * widths[i] for i in range(len(row))))
    lines.append("")
    for info in rules:
        cwe = f" [{', '.join(info.cwe)}]" if info.cwe else ""
        lines.append(f"{info.rule_id}: {info.description}{cwe}")
    return "\n".join(lines) + "\n"


def render_rules_json(rules: Iterable[RuleInfo]) -> str:
    return json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": [r.to_dict() for r in rules]}, indent=2) + "\n"
