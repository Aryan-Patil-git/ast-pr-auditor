"""Shared data models for ast-pr-auditor."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

TOOL_NAME = "ast-auditor"
TOOL_DISPLAY_NAME = "AST-Aware PR & Security Auditor"
TOOL_VERSION = "1.0.0"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
THRESHOLD_CHOICES: tuple[str, ...] = ("never", "low", "medium", "high", "critical")
FAIL_ON_CHOICES: tuple[str, ...] = ("never", "critical", "high", "medium", "low")

# Common spellings produced by LLMs, mapped onto our five-level scale.
_SEVERITY_ALIASES: dict[str, str] = {
    "critical": "critical",
    "blocker": "critical",
    "severe": "critical",
    "catastrophic": "critical",
    "high": "high",
    "error": "high",
    "major": "high",
    "important": "high",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "warn": "medium",
    "med": "medium",
    "low": "low",
    "minor": "low",
    "info": "low",
    "informational": "low",
    "note": "low",
    "notice": "low",
    "suggestion": "low",
}


def normalize_severity(value: Any, default: str = "medium") -> str:
    """Normalize an arbitrary severity label to one of the five supported levels."""
    if isinstance(value, Severity):
        return value.value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[text]
    for key, mapped in _SEVERITY_ALIASES.items():
        if key in text:
            return mapped
    return default


def severity_meets_threshold(severity: str, fail_on: str) -> bool:
    """Return True when *severity* should fail a run configured with *fail_on*."""
    if fail_on == "never":
        return False
    threshold = SEVERITY_RANK.get(fail_on, SEVERITY_RANK["high"])
    return SEVERITY_RANK.get(severity, 0) >= threshold


@dataclass
class Finding:
    """A single audit finding produced by a deterministic rule or the LLM stage."""

    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    explanation: str
    suggested_fix: str
    enclosing_symbol: Optional[str] = None
    column: int = 1
    end_line: Optional[int] = None
    end_column: Optional[int] = None
    snippet: Optional[str] = None
    source: str = "rule"  # "rule" or "llm"
    title: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line if self.end_line is not None else self.line,
            "enclosing_symbol": self.enclosing_symbol,
            "explanation": self.explanation,
            "suggested_fix": self.suggested_fix,
            "snippet": self.snippet,
            "source": self.source,
        }

    def sort_key(self) -> tuple:
        return (
            self.file,
            self.line,
            self.column,
            SEVERITY_RANK.get(self.severity, 0) * -1,
            self.rule_id,
            self.source,
        )


@dataclass
class RuleInfo:
    """Static metadata describing a deterministic rule."""

    rule_id: str
    title: str
    severity: str
    category: str
    languages: tuple[str, ...]
    description: str
    cwe: tuple[str, ...] = ()
    source: str = "rule"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "languages": list(self.languages),
            "description": self.description,
            "cwe": list(self.cwe),
            "source": self.source,
        }


LLM_RULE = RuleInfo(
    rule_id="LLM001",
    title="LLM review finding",
    severity="medium",
    category="llm-review",
    languages=("python", "c", "cpp", "rust"),
    description=(
        "Issue reported by the optional local LLM review stage. Severity, category "
        "and explanation are produced by the model and validated by the auditor."
    ),
    cwe=(),
    source="llm",
)
