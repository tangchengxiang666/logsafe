"""Shannon entropy used by the assignment detector."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character.

    An empty string is 0. The maximum for typical passwords is well below 8.
    """

    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    total = 0.0
    for count in counts.values():
        probability = count / length
        total -= probability * math.log2(probability)
    return total


def character_classes(value: str) -> int:
    """Count how many of lower, upper, digit, and symbol appear at least once."""

    return sum(
        (
            any(char.islower() for char in value),
            any(char.isupper() for char in value),
            any(char.isdigit() for char in value),
            any(not char.isalnum() for char in value),
        )
    )
