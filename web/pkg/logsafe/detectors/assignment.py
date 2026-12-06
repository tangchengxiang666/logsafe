"""Conservative detector for labeled high-entropy values.

This is the noisy detector, so it is strict on purpose. A value is redacted
only when all of the following hold:

- It is assigned to a credential-like key (``password``, ``secret``, ``token``,
  ``api_key``, and a few close variants, including camel-case
  ``accessKeySecret`` and ``secretAccessKey``, and the Chinese labels 密码,
  口令, 密钥, 秘钥, and 令牌). The key must be a whole word or a suffix after
  ``_`` or ``-`` (``db_password`` counts, ``tokenizer`` and ``mytoken`` do not).
- It is at least 8 characters, unless it is all digits. An all-digit value
  on a credential key is a numeric password once it reaches 6 characters
  (``password: 123456``). Fewer than 6 digits stay, so a year or a short PIN
  such as ``2024`` is not flagged. Other values shorter than 8 characters
  are labels such as ``short`` and ``abc``.
- It is not a placeholder (``password``, ``${VAR}``, ``<token>``, ``xxxx``).
- It is not a filesystem path or a URL. Embedded URI passwords are handled
  separately, and a credential-like query parameter is still checked on its own.
- Except for those all-digit passwords, it uses at least two character classes
  (lower, upper, digit, symbol). A long lowercase word is still not a secret.
- A value of 12 characters or more has Shannon entropy at least the configured
  threshold (default 3.5). A value of 8 to 11 characters is judged at
  ``min(threshold, 2.5)``. Twelve unique characters are the shortest string
  that can reach 3.5 bits per character, so a single cutoff of 3.5 would drop
  every shorter secret, including ``secret: openIM123``.

Dictionary passphrases made of a single character class, such as
``correcthorsebatterystaple``, are not flagged. That miss is intentional:
flagging every long lowercase word would light up ordinary prose.
"""

from __future__ import annotations

import re

from logsafe.entropy import character_classes, shannon_entropy
from logsafe.ignore import is_placeholder
from logsafe.model import PRIORITY_ASSIGN, Span

DEFAULT_MIN_ENTROPY = 3.5
_DIGIT_LENGTH = 6
_MIXED_LENGTH = 8
_MIN_LENGTH = _DIGIT_LENGTH
_LONG_LENGTH = 12
# log2(12) is about 3.58, so a 3.5 cutoff is unreachable below 12 unique
# characters. 2.5 is high enough to skip flat strings and low enough for a
# mixed 8–11 character secret.
_SHORT_ENTROPY = 2.5

# Longer and more specific names come first.
_KEY = (
    r"access[_-]?key[_-]?secret|secret[_-]?access[_-]?key|"
    r"client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"private[_-]?key|access[_-]?key|api[_-]?key|apikey|"
    r"password|passwd|pwd|secret|"
    r"token|密码|口令|密钥|秘钥|令牌"
)

_PREFIX = r"(?:[A-Za-z][A-Za-z0-9]*[_-])?"

# Repeated segments so "aws_secret_access_key" and "db_password" still match
# on their credential suffix. "tokenizer" and "mytoken" do not: there is no
# separator in front of "token".
_JSON = re.compile(
    rf"""(?ix)
    ["'](?:[A-Za-z0-9]+[_-])*({_KEY})["']
    \s*:\s*
    (?P<q>["'])(?P<value>[^"'\\\r\n]{{6,}})(?P=q)
    """
)

_QUOTED = re.compile(
    rf"""(?ix)
    (?<![A-Za-z0-9]){_PREFIX}(?:{_KEY})(?![A-Za-z0-9])
    \s*[=:]\s*
    (?P<q>["'])(?P<value>[^"'\\\r\n]{{6,}})(?P=q)
    """
)

_BARE = re.compile(
    rf"""(?ix)
    (?<![A-Za-z0-9]){_PREFIX}(?:{_KEY})(?![A-Za-z0-9])
    \s*[=:]\s*
    (?P<value>[^\s"'<>,;]{{6,}})
    """
)

_PATH = re.compile(r"^(?:/|\./|\.\./|~/|[A-Za-z]:\\)")
_TRAILING = ".,;)]"


def _looks_like_path(value: str) -> bool:
    return bool(_PATH.match(value))


def _trim(value: str) -> str:
    trimmed = value
    while len(trimmed) > _MIN_LENGTH and trimmed[-1] in _TRAILING:
        trimmed = trimmed[:-1]
    return trimmed


def _accept(value: str, min_entropy: float) -> bool:
    if len(value) < _MIN_LENGTH:
        return False
    if is_placeholder(value) or _looks_like_path(value):
        return False
    # URLs are handled by the URI detector, which replaces only a real password.
    # Redacting the whole URL here flags documentation links such as
    # token=https://user:password@host.
    if "://" in value:
        return False
    if value.isdigit():
        return len(value) >= _DIGIT_LENGTH
    if len(value) < _MIXED_LENGTH or character_classes(value) < 2:
        return False
    entropy = shannon_entropy(value)
    if len(value) >= _LONG_LENGTH or min_entropy > DEFAULT_MIN_ENTROPY:
        return entropy >= min_entropy
    return entropy >= min(_SHORT_ENTROPY, min_entropy)


def _collect(pattern: re.Pattern[str], text: str, min_entropy: float) -> list[Span]:
    found: list[Span] = []
    for match in pattern.finditer(text):
        raw = match.group("value")
        value = _trim(raw)
        if not _accept(value, min_entropy):
            continue
        start = match.start("value")
        end = start + len(value)
        found.append(Span(start, end, "high_entropy_assignment", PRIORITY_ASSIGN))
    return found


def find_assignment_spans(text: str, *, min_entropy: float) -> list[Span]:
    found: list[Span] = []
    found.extend(_collect(_JSON, text, min_entropy))
    found.extend(_collect(_QUOTED, text, min_entropy))
    found.extend(_collect(_BARE, text, min_entropy))
    return found
