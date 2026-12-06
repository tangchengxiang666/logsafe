"""Assertions that do not echo secret values when they fail."""

from __future__ import annotations


def assert_absent(haystack: str, needle: str) -> None:
    leaked = bool(needle) and needle in haystack
    output_len = len(haystack)
    secret_len = len(needle)
    # Drop the values before raising so a traceback does not echo them.
    del haystack, needle
    if leaked:
        raise AssertionError(
            f"sensitive value of length {secret_len} appeared in output of length {output_len}"
        )


def assert_redacted(haystack: str, needle: str, kind: str) -> None:
    assert_absent(haystack, needle)
    marker = f"[REDACTED:{kind}]"
    present = marker in haystack
    del haystack, needle
    if not present:
        raise AssertionError(f"expected redaction marker for {kind}")


def assert_len(value: str, expected: int) -> None:
    if len(value) != expected:
        raise AssertionError(f"sample length {len(value)} != {expected}")
