"""Turn detector spans into redacted text and a type/count summary."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

from logsafe.detectors import find_builtin_spans
from logsafe.detectors.assignment import DEFAULT_MIN_ENTROPY
from logsafe.ignore import is_exact_ignore
from logsafe.model import PRIORITY_EXTRA, Finding, RedactionResult, Span

_NAME = re.compile(r"[a-z][a-z0-9_]{0,40}")
_MIN_ALLOWLIST = 8
# CSI, OSC, and single-character Fe escapes. Command output wraps tokens in these.
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
)


def redact(
    text: str,
    *,
    min_entropy: float = DEFAULT_MIN_ENTROPY,
    allowlist: Sequence[str] = (),
    extra_patterns: Sequence[tuple[str, str]] = (),
) -> RedactionResult:
    """Redact secrets in ``text``.

    The result contains the rewritten text and one :class:`Finding` per secret
    type. Findings do not include the matched secret, offsets, or surrounding
    line. Nothing is logged or sent over the network.

    ``min_entropy`` applies only to the high-entropy assignment detector.
    ``allowlist`` entries are literal substrings; a match that contains one is
    kept. Each entry must be at least 8 characters so a short fragment cannot
    silence unrelated secrets. ``extra_patterns`` is a sequence of
    ``(name, regex)`` pairs. ``name`` is used in the ``[REDACTED:name]`` marker
    and must be a lowercase identifier. The whole match is redacted.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a str")
    entropy = _check_entropy(min_entropy)
    terms = _check_allowlist(allowlist)
    compiled = _compile_extra(extra_patterns)
    text = _ANSI.sub("", text)

    spans = find_builtin_spans(text, min_entropy=entropy)
    spans.extend(_extra_spans(text, compiled))
    chosen = _select([span for span in spans if _keep(text, span, terms)])
    redacted = _apply(text, chosen)
    counts = Counter(span.kind for span in chosen)
    findings = tuple(Finding(kind, counts[kind]) for kind in sorted(counts))
    return RedactionResult(redacted, findings)


def _check_entropy(min_entropy: float) -> float:
    if isinstance(min_entropy, bool) or not isinstance(min_entropy, (int, float)):
        raise ValueError("min_entropy must be a number between 0 and 8")
    value = float(min_entropy)
    if not math.isfinite(value) or value < 0.0 or value > 8.0:
        raise ValueError("min_entropy must be a number between 0 and 8")
    return value


def _check_allowlist(allowlist: Sequence[str]) -> tuple[str, ...]:
    terms: list[str] = []
    for item in allowlist:
        if not isinstance(item, str):
            raise ValueError("allowlist entries must be strings")
        if len(item) < _MIN_ALLOWLIST:
            raise ValueError("allowlist entries must be at least 8 characters")
        terms.append(item)
    return tuple(terms)


def _compile_extra(
    extra_patterns: Sequence[tuple[str, str]],
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for item in extra_patterns:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError("extra patterns must be (name, regex) pairs")
        name, pattern = item
        if not isinstance(name, str) or not isinstance(pattern, str):
            raise ValueError("extra patterns must be (name, regex) pairs")
        if _NAME.fullmatch(name) is None:
            raise ValueError("pattern name must be a lowercase identifier")
        try:
            compiled.append((name, re.compile(pattern)))
        except re.error as exc:
            raise ValueError(f"invalid pattern {name}") from exc
    return tuple(compiled)


def _extra_spans(text: str, compiled: tuple[tuple[str, re.Pattern[str]], ...]) -> list[Span]:
    found: list[Span] = []
    for name, pattern in compiled:
        for match in pattern.finditer(text):
            if match.end() > match.start():
                found.append(Span(match.start(), match.end(), name, PRIORITY_EXTRA))
    return found


def _keep(text: str, span: Span, allowlist: tuple[str, ...]) -> bool:
    if span.end <= span.start or span.end > len(text):
        return False
    secret = text[span.start : span.end]
    if is_exact_ignore(secret):
        return False
    return all(term not in secret for term in allowlist)


def _select(spans: list[Span]) -> list[Span]:
    """Keep the more specific span when two matches overlap."""

    ordered = sorted(spans, key=lambda span: (span.priority, span.start, -(span.end - span.start)))
    chosen: list[Span] = []
    occupied: list[tuple[int, int]] = []
    for span in ordered:
        if any(span.start < end and span.end > start for start, end in occupied):
            continue
        chosen.append(span)
        occupied.append((span.start, span.end))
    chosen.sort(key=lambda span: span.start)
    return chosen


def _apply(text: str, spans: list[Span]) -> str:
    redacted = text
    for span in sorted(spans, key=lambda item: item.start, reverse=True):
        marker = span.marker if span.marker is not None else f"[REDACTED:{span.kind}]"
        redacted = redacted[: span.start] + marker + redacted[span.end :]
    return redacted
