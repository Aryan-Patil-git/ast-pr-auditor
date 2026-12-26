"""Optional local LLM review stage (llama.cpp / any OpenAI-compatible server).

The runner sends *minimal AST context* for one changed function (or changed
top-level lines) and asks for strict JSON findings.  It needs no API key and is
completely optional: when ``AST_AUDITOR_LLM_URL`` is unset, or the server cannot
be reached, the audit continues with deterministic rules only.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from ..models import LLM_RULE, Finding, normalize_severity

ENV_URL = "AST_AUDITOR_LLM_URL"
ENV_MODEL = "AST_AUDITOR_LLM_MODEL"
ENV_TIMEOUT = "AST_AUDITOR_LLM_TIMEOUT"
ENV_API_KEY = "AST_AUDITOR_LLM_API_KEY"
ENV_MAX_TOKENS = "AST_AUDITOR_LLM_MAX_TOKENS"

DEFAULT_MODEL = "local-model"
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_TOKENS = 1024


class LLMError(RuntimeError):
    """The LLM stage produced an unusable response."""


class LLMUnavailable(LLMError):
    """The LLM server is not configured or cannot be reached."""


class _HTTPFailure(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


def chat_completions_url(base_url: str) -> str:
    """Normalize a server base URL or endpoint into a chat-completions URL."""
    url = base_url.strip().rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    if url.endswith("/v1"):
        return url + "/chat/completions"
    return url + "/v1/chat/completions"


def _to_float(value: Any, default: float) -> float:
    try:
        result = float(value)
        return result if result > 0 else default
    except (TypeError, ValueError):
        return default


def _to_int(value: Any, default: int) -> int:
    try:
        result = int(value)
        return result if result > 0 else default
    except (TypeError, ValueError):
        return default


@dataclass
class LLMConfig:
    url: Optional[str] = None
    model: str = DEFAULT_MODEL
    timeout: float = DEFAULT_TIMEOUT
    api_key: Optional[str] = None
    max_tokens: int = DEFAULT_MAX_TOKENS
    temperature: float = 0.0
    json_mode: bool = True

    @property
    def enabled(self) -> bool:
        return bool(self.url and self.url.strip())

    @property
    def chat_url(self) -> str:
        return chat_completions_url(self.url or "")

    @classmethod
    def from_env(
        cls,
        *,
        url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: Optional[float] = None,
        api_key: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> "LLMConfig":
        """Build a config; explicit arguments win over environment variables."""
        environ: Mapping[str, str] = os.environ if env is None else env
        resolved_url = url if url is not None else environ.get(ENV_URL)
        resolved_model = model if model is not None else environ.get(ENV_MODEL)
        resolved_key = api_key if api_key is not None else environ.get(ENV_API_KEY)
        resolved_timeout = (
            float(timeout) if timeout is not None else _to_float(environ.get(ENV_TIMEOUT), DEFAULT_TIMEOUT)
        )
        resolved_tokens = _to_int(environ.get(ENV_MAX_TOKENS), DEFAULT_MAX_TOKENS)
        return cls(
            url=(resolved_url.strip() if isinstance(resolved_url, str) and resolved_url.strip() else None),
            model=(resolved_model.strip() if isinstance(resolved_model, str) and resolved_model.strip() else DEFAULT_MODEL),
            timeout=_to_float(resolved_timeout, DEFAULT_TIMEOUT),
            api_key=(resolved_key.strip() if isinstance(resolved_key, str) and resolved_key.strip() else None),
            max_tokens=resolved_tokens,
        )


@dataclass
class LLMUnit:
    """One review unit: a changed function or the changed top-level lines of a file."""

    file: str
    language: str
    start_line: int
    end_line: int
    code_lines: list[str] = field(default_factory=list)
    qualified_name: Optional[str] = None
    kind: Optional[str] = None
    signature: str = ""
    changed_ranges: list[tuple[int, int]] = field(default_factory=list)
    risky: list[dict[str, Any]] = field(default_factory=list)
    callers: list[dict[str, Any]] = field(default_factory=list)
    callees: list[dict[str, Any]] = field(default_factory=list)
    existing_findings: list[dict[str, Any]] = field(default_factory=list)
    is_top_level: bool = False
    anchor_line: Optional[int] = None

    @property
    def default_line(self) -> int:
        return int(self.anchor_line or self.start_line)

    @property
    def label(self) -> str:
        if self.is_top_level or not self.qualified_name:
            return f"top-level code (lines {self.start_line}-{self.end_line})"
        return f"{self.kind or 'function'} {self.qualified_name} (lines {self.start_line}-{self.end_line})"


SYSTEM_PROMPT = (
    "You are a senior application security engineer reviewing a pull request. "
    "You receive code context extracted from a concrete syntax tree (tree-sitter) and must report only "
    "concrete, evidence-based defects: memory safety, memory/resource leaks, concurrency and locking bugs, "
    "injection (SQL, command, code), unsafe deserialization, unsafe Rust, hardcoded secrets, and clear "
    "authentication/authorization flaws. Do NOT report style, naming, formatting, documentation or "
    "speculative issues. Do NOT repeat issues already listed as deterministic findings. "
    "Respond with strict JSON only (no markdown, no prose) using exactly this schema: "
    '{"findings": [{"severity": "critical|high|medium|low", "category": "short-category", '
    '"file": "relative/path", "line": 123, "explanation": "why this is a real bug and how it can be triggered", '
    '"suggested_fix": "concrete code-level fix"}]}. '
    'Return {"findings": []} when you find nothing new.'
)

MAX_PROMPT_CODE_LINES = 120
MAX_FIELD_CHARS = 240


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------


def _strip_code_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z0-9_-]*\s*\n?", "", stripped)
        stripped = re.sub(r"\n?```\s*$", "", stripped)
    return stripped.strip()


def extract_json_candidates(text: str) -> list[Any]:
    """Extract JSON values from a model reply, tolerating fences and prose."""
    if not text:
        return []
    stripped = _strip_code_fences(text)
    try:
        return [json.loads(stripped)]
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    candidates: list[Any] = []
    index = 0
    length = len(stripped)
    while index < length:
        positions = [p for p in (stripped.find("{", index), stripped.find("[", index)) if p != -1]
        if not positions:
            break
        start = min(positions)
        try:
            value, end = decoder.raw_decode(stripped, start)
        except json.JSONDecodeError:
            index = start + 1
            continue
        candidates.append(value)
        index = end
    return candidates


def _items_from_candidate(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("findings", "issues", "results", "vulnerabilities"):
            if key in value and isinstance(value[key], list):
                return value[key]
        if any(key in value for key in ("explanation", "description", "message", "issue")):
            return [value]
    return []


def _coerce_line(value: Any, default_line: int, min_line: int, max_line: int) -> int:
    line: Optional[int] = None
    if isinstance(value, bool):
        line = None
    elif isinstance(value, (int, float)):
        line = int(value)
    elif isinstance(value, str):
        match = re.search(r"-?\d+", value)
        if match:
            line = int(match.group(0))
    if line is None or line <= 0:
        line = default_line
    low, high = (min_line, max_line) if min_line <= max_line else (max_line, min_line)
    return max(low, min(high, line))


def _sanitize_category(value: Any) -> str:
    if not isinstance(value, str):
        return "llm-review"
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    return cleaned[:40] or "llm-review"


def parse_llm_response(
    text: str,
    *,
    default_file: str,
    default_line: int,
    min_line: Optional[int] = None,
    max_line: Optional[int] = None,
    enclosing_symbol: Optional[str] = None,
    code_lines: Optional[list[str]] = None,
    max_findings: int = 10,
) -> list[Finding]:
    """Validate and convert a model reply into :class:`Finding` objects.

    Tolerates markdown fences, prose around the JSON, ``{"findings": [...]}``
    envelopes or bare arrays, severity synonyms and string line numbers.
    """
    low = int(min_line) if min_line is not None else int(default_line)
    high = int(max_line) if max_line is not None else int(default_line)
    items: list[Any] = []
    for candidate in extract_json_candidates(text):
        extracted = _items_from_candidate(candidate)
        if extracted:
            items = extracted
            break
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    lines = code_lines or []
    for item in items:
        if len(findings) >= max_findings:
            break
        if not isinstance(item, dict):
            continue
        explanation = item.get("explanation") or item.get("description") or item.get("message") or item.get("issue")
        if not isinstance(explanation, str) or len(explanation.strip()) < 5:
            continue
        fix = item.get("suggested_fix") or item.get("fix") or item.get("remediation") or item.get("recommendation")
        if not isinstance(fix, str) or not fix.strip():
            fix = "Review the flagged code and apply the appropriate fix."
        severity = normalize_severity(item.get("severity"), "medium")
        category = _sanitize_category(item.get("category"))
        line = _coerce_line(item.get("line", item.get("line_number")), default_line, low, high)
        key = (line, category)
        if key in seen:
            continue
        seen.add(key)
        snippet: Optional[str] = None
        if 1 <= line <= len(lines):
            snippet = lines[line - 1].strip()[:200] or None
        findings.append(
            Finding(
                rule_id=LLM_RULE.rule_id,
                severity=severity,
                category=category,
                file=default_file,
                line=line,
                column=1,
                end_line=line,
                enclosing_symbol=enclosing_symbol,
                explanation=explanation.strip()[:2000],
                suggested_fix=fix.strip()[:2000],
                snippet=snippet,
                source="llm",
                title="LLM review finding",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def _format_ranges(ranges: list[tuple[int, int]]) -> str:
    if not ranges:
        return "n/a"
    return ", ".join(f"{a}-{b}" if a != b else str(a) for a, b in ranges)


class LLMRunner:
    """OpenAI-compatible chat-completions client for the optional review stage."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        opener: Optional[Callable[..., Any]] = None,
        max_findings_per_unit: int = 10,
    ) -> None:
        self.config = config
        self._opener = opener or urllib.request.urlopen
        self.max_findings_per_unit = max_findings_per_unit
        self.requests_sent = 0

    @property
    def configured(self) -> bool:
        return self.config.enabled

    # -- prompt construction ------------------------------------------------
    def _select_code_lines(self, unit: LLMUnit) -> list[tuple[int, str]]:
        total = len(unit.code_lines)
        if total == 0:
            return []
        start = max(1, unit.start_line)
        end = min(total, max(unit.end_line, start))
        numbered = list(range(start, end + 1))
        if len(numbered) <= MAX_PROMPT_CODE_LINES:
            return [(n, unit.code_lines[n - 1]) for n in numbered]
        keep: set[int] = set(numbered[:40]) | set(numbered[-20:])
        for a, b in unit.changed_ranges:
            for n in range(max(start, a - 6), min(end, b + 6) + 1):
                keep.add(n)
        ordered = sorted(keep)
        result: list[tuple[int, str]] = []
        previous: Optional[int] = None
        for n in ordered:
            if previous is not None and n > previous + 1:
                result.append((0, f"... ({n - previous - 1} lines omitted) ..."))
            result.append((n, unit.code_lines[n - 1]))
            previous = n
        return result

    def build_user_prompt(self, unit: LLMUnit) -> str:
        sections: list[str] = []
        sections.append(f"Repository file: {unit.file}")
        sections.append(f"Language: {unit.language}")
        if unit.is_top_level or not unit.qualified_name:
            sections.append(f"Review unit: top-level code, lines {unit.start_line}-{unit.end_line}")
        else:
            sections.append(
                f"Review unit: {unit.kind or 'function'} `{unit.qualified_name}`, lines {unit.start_line}-{unit.end_line}"
            )
        if unit.signature:
            sections.append(f"Signature: {unit.signature[:MAX_FIELD_CHARS]}")
        sections.append(f"Changed line ranges in this unit: {_format_ranges(unit.changed_ranges)}")
        if unit.risky:
            sections.append("Risky AST nodes inside this unit:")
            for entry in unit.risky[:15]:
                sections.append(
                    f"- line {entry.get('line')}: [{entry.get('kind')}] {str(entry.get('name', ''))[:120]}"
                )
        if unit.callers:
            sections.append("Callers of this unit (from the SQLite call graph):")
            for caller in unit.callers[:10]:
                sections.append(
                    f"- {caller.get('file')}:{caller.get('call_line', caller.get('start_line'))} "
                    f"`{caller.get('qualified_name')}`: {str(caller.get('signature', ''))[:MAX_FIELD_CHARS]}"
                )
        if unit.callees:
            sections.append("Functions called by this unit (from the SQLite call graph):")
            for callee in unit.callees[:12]:
                if callee.get("resolved") and callee.get("target"):
                    target = callee["target"]
                    sections.append(
                        f"- {target.get('file')}:{target.get('start_line')} `{target.get('qualified_name')}`: "
                        f"{str(target.get('signature', ''))[:MAX_FIELD_CHARS]}"
                    )
                else:
                    sections.append(
                        f"- external `{callee.get('callee_expr')}` (called at line {callee.get('call_line')})"
                    )
        if unit.existing_findings:
            sections.append("Deterministic findings already reported (do NOT repeat these):")
            for finding in unit.existing_findings[:15]:
                sections.append(
                    f"- line {finding.get('line')} [{finding.get('rule_id')} {finding.get('severity')}] "
                    f"{finding.get('category')}: {str(finding.get('explanation', ''))[:200]}"
                )
        else:
            sections.append("Deterministic findings already reported: none")
        sections.append("Code (absolute source line numbers):")
        code_lines = self._select_code_lines(unit)
        for number, text in code_lines:
            if number == 0:
                sections.append(f"    {text}")
            else:
                sections.append(f"{number:5d} | {text}")
        sections.append("")
        sections.append(
            f"Report only additional issues located between lines {unit.start_line} and {unit.end_line} "
            f"of {unit.file}. The \"file\" field must be \"{unit.file}\" and \"line\" must be an absolute "
            "line number from the listing above. Respond with strict JSON only."
        )
        return "\n".join(sections)

    # -- transport ----------------------------------------------------------
    def _do_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        request = urllib.request.Request(self.config.chat_url, data=data, headers=headers, method="POST")
        try:
            with self._opener(request, timeout=self.config.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                detail = str(exc)
            raise _HTTPFailure(int(exc.code), detail) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise LLMUnavailable(f"LLM server unreachable at {self.config.chat_url}: {reason}") from exc
        try:
            decoded = json.loads(raw.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, AttributeError) as exc:
            raise LLMError(f"LLM server returned a non-JSON envelope: {exc}") from exc
        if not isinstance(decoded, dict):
            raise LLMError("LLM server returned an unexpected envelope (expected a JSON object)")
        return decoded

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.requests_sent += 1
        try:
            return self._do_request(payload)
        except _HTTPFailure as exc:
            # Some servers reject response_format; retry once without it.
            if exc.status in (400, 422) and "response_format" in payload:
                retry_payload = dict(payload)
                retry_payload.pop("response_format", None)
                self.requests_sent += 1
                try:
                    return self._do_request(retry_payload)
                except _HTTPFailure as retry_exc:
                    raise LLMError(
                        f"LLM server returned HTTP {retry_exc.status}: {retry_exc.detail}"
                    ) from retry_exc
            raise LLMError(f"LLM server returned HTTP {exc.status}: {exc.detail}") from exc

    def audit_unit(self, unit: LLMUnit) -> list[Finding]:
        """Send one review unit to the model and return validated findings."""
        if not self.configured:
            raise LLMUnavailable("LLM stage is not configured (set AST_AUDITOR_LLM_URL)")
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": self.build_user_prompt(unit)},
            ],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "stream": False,
        }
        if self.config.json_mode:
            payload["response_format"] = {"type": "json_object"}
        envelope = self._post(payload)
        try:
            content = envelope["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            # Tolerate servers/mocks that return the findings object directly.
            if "findings" in envelope:
                content = json.dumps(envelope)
            else:
                raise LLMError("LLM response is missing choices[0].message.content") from exc
        if isinstance(content, list):
            # Some OpenAI-compatible servers return content parts.
            content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        if not isinstance(content, str):
            raise LLMError("LLM response content is not a string")
        if not content.strip():
            return []
        return parse_llm_response(
            content,
            default_file=unit.file,
            default_line=unit.default_line,
            min_line=unit.start_line,
            max_line=unit.end_line,
            enclosing_symbol=None if unit.is_top_level else unit.qualified_name,
            code_lines=unit.code_lines,
            max_findings=self.max_findings_per_unit,
        )
