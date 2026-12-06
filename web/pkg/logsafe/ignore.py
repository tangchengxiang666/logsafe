"""Placeholders and published sample credentials that should not be flagged.

The sample values below are the well-known documentation strings published by
AWS and Stripe. They show up constantly in tutorials and are not live keys.
They are matched in full, so a real key that merely contains a similar prefix
is still redacted.
"""

from __future__ import annotations

import re

# Exact full-match ignores. Not prefixes.
EXACT_IGNORES = frozenset(
    {
        # AWS General Reference sample access key ID.
        "AKIAIOSFODNN7EXAMPLE",
        # AWS General Reference sample secret access key (40 characters).
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        # Historical Stripe documentation sample secret key.
        "sk_test_4eC39HqLyjWDarjtT1zdp7dc",
    }
)

PLACEHOLDERS = frozenset(
    {
        "password",
        "pass",
        "passwd",
        "secret",
        "token",
        "changeme",
        "change-me",
        "change_me",
        "example",
        "placeholder",
        "yourpassword",
        "your-password",
        "your_password",
        "your-token",
        "your_token",
        "xxx",
        "xxxx",
        "xxxxx",
        "redacted",
        "none",
        "null",
        "nil",
        "todo",
        "fixme",
        "dummy",
        "fake",
        "sample",
        "test",
        "testing",
        "true",
        "false",
        "undefined",
        "n/a",
        "na",
        "tbd",
        "replace-me",
        "replace_me",
        "insert-token",
        "insert_token",
        "<password>",
        "<token>",
        "<secret>",
        "{password}",
        "{token}",
        "{secret}",
    }
)

_TEMPLATE = re.compile(
    r"""
    \$\{[^}\n]+\}
    | \$[A-Za-z_][A-Za-z0-9_]*
    | \{\{[^}\n]+\}\}
    | <[^>\n]+>
    | %\([^)\n]+\)s
    """,
    re.VERBOSE,
)

_MASK = re.compile(r"[*xX.\-]+")


def is_exact_ignore(value: str) -> bool:
    return value in EXACT_IGNORES


def is_placeholder(value: str) -> bool:
    """True for obvious non-secrets: the word 'password', ${VAR}, masks, and so on."""

    stripped = value.strip()
    if not stripped:
        return True
    if stripped.lower() in PLACEHOLDERS:
        return True
    if _MASK.fullmatch(stripped):
        return True
    if _TEMPLATE.fullmatch(stripped):
        return True
    return False
