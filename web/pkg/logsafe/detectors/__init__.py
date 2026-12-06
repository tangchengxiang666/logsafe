"""Built-in detectors. Each one returns spans and never logs the text it saw."""

from __future__ import annotations

from logsafe.detectors.assignment import find_assignment_spans
from logsafe.detectors.structured import find_structured_spans
from logsafe.detectors.tokens import find_token_spans
from logsafe.model import Span


def find_builtin_spans(text: str, *, min_entropy: float) -> list[Span]:
    found: list[Span] = []
    found.extend(find_token_spans(text))
    found.extend(find_structured_spans(text))
    found.extend(find_assignment_spans(text, min_entropy=min_entropy))
    return found
