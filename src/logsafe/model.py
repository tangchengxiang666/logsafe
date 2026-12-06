"""Public result types. Findings carry a type and a count, never a secret."""

from __future__ import annotations

from dataclasses import dataclass

# Lower numbers win when two matches cover the same characters.
PRIORITY_PEM = 0
PRIORITY_PREFIX = 1
PRIORITY_JWT = 2
PRIORITY_URI = 3
PRIORITY_BEARER = 4
PRIORITY_ASSIGN = 5
PRIORITY_EXTRA = 6


@dataclass(frozen=True)
class Span:
    """A half-open range to replace. Internal to the engine.

    ``marker`` overrides the default ``[REDACTED:kind]`` text. Basic
    authentication uses it so the username stays visible.
    """

    start: int
    end: int
    kind: str
    priority: int
    marker: str | None = None


@dataclass(frozen=True)
class Finding:
    """How many times one secret type was redacted.

    ``type`` is a stable identifier such as ``github_token``. ``count`` is the
    number of non-overlapping matches. The matched text is not stored.
    """

    type: str
    count: int


@dataclass(frozen=True)
class RedactionResult:
    """Redacted text plus a type/count summary."""

    redacted: str
    findings: tuple[Finding, ...]

    @property
    def total(self) -> int:
        return sum(item.count for item in self.findings)
