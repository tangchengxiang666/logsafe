"""Engine behavior: allowlist, entropy, extra patterns, empty input, second pass."""

from __future__ import annotations

import dataclasses

from logsafe import Finding, redact

from tests.helpers import assert_absent, assert_redacted
from tests.samples import GITHUB, LOW_ENTROPY, PASSWORD


def test_finding_has_no_secret_field() -> None:
    names = [field.name for field in dataclasses.fields(Finding)]
    if names != ["type", "count"]:
        raise AssertionError(f"finding fields changed: {names}")


def test_empty_string() -> None:
    result = redact("")
    if result.redacted != "" or result.total != 0:
        raise AssertionError("empty input was not a no-op")


def test_second_pass_is_stable() -> None:
    once = redact(f"use {GITHUB} now")
    twice = redact(once.redacted)
    if twice.total != 0:
        raise AssertionError("redaction marker was detected as a secret")
    if twice.redacted != once.redacted:
        raise AssertionError("second pass changed already redacted text")


def test_allowlist_suppresses_a_match() -> None:
    text = f"prefix {GITHUB} suffix"
    result = redact(text, allowlist=(GITHUB,))
    if result.total != 0 or result.redacted != text:
        raise AssertionError("allowlisted value was still redacted")


def test_allowlist_does_not_suppress_a_different_secret() -> None:
    other = "gho_" + "C" * 36
    text = f"{GITHUB} {other}"
    result = redact(text, allowlist=(GITHUB,))
    assert_redacted(result.redacted, other, "github_token")
    if GITHUB not in result.redacted:
        raise AssertionError("allowlisted value was removed")


def test_short_allowlist_is_rejected() -> None:
    try:
        redact(f"use {GITHUB}", allowlist=("ghp_",))
    except ValueError:
        return
    raise AssertionError("short allowlist was accepted")


def test_min_entropy_threshold() -> None:
    text = f"password={LOW_ENTROPY}"
    strict = redact(text, min_entropy=3.5)
    loose = redact(text, min_entropy=3.0)
    if strict.total != 0:
        raise AssertionError("value under the default threshold was flagged")
    assert_redacted(loose.redacted, LOW_ENTROPY, "high_entropy_assignment")


def test_entropy_out_of_range() -> None:
    for value in (-0.1, 8.1, float("nan")):
        try:
            redact("password=" + PASSWORD, min_entropy=value)
        except ValueError:
            continue
        raise AssertionError("out-of-range entropy was accepted")


def test_extra_pattern() -> None:
    secret = "widget_0123456789012345"
    result = redact(
        f"id {secret} end",
        extra_patterns=(("widget_key", r"widget_[0-9]{16}"),),
    )
    assert_redacted(result.redacted, secret, "widget_key")


def test_extra_pattern_does_not_override_a_known_token() -> None:
    result = redact(
        f"id {GITHUB} end",
        extra_patterns=(("widget_key", r"ghp_[A-Za-z0-9]{36}"),),
    )
    assert_redacted(result.redacted, GITHUB, "github_token")
    if any(item.type == "widget_key" for item in result.findings):
        raise AssertionError("extra pattern replaced a built-in detector")


def test_bad_pattern_name() -> None:
    try:
        redact("hello", extra_patterns=(("Bad-Name", r"hello"),))
    except ValueError:
        return
    raise AssertionError("invalid pattern name was accepted")


def test_non_string_input() -> None:
    try:
        redact(b"bytes")  # type: ignore[arg-type]
    except TypeError:
        return
    raise AssertionError("non-string input was accepted")


def test_summary_order_is_stable() -> None:
    result = redact(f"{GITHUB} password={PASSWORD}")
    types = [item.type for item in result.findings]
    if types != sorted(types):
        raise AssertionError("findings were not sorted by type")
    assert_absent(result.redacted, GITHUB)
    assert_absent(result.redacted, PASSWORD)
