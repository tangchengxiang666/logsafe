"""Detectors for PEM blocks, JWTs, connection URIs, and bearer tokens.

JWTs follow RFC 7519: three base64url segments. A match is kept only when the
header decodes to a JSON object that contains ``alg`` and the payload decodes
to a JSON object. Signature validity is not checked.

PEM blocks follow the textual encoding in RFC 7468 for private keys, including
the common ``RSA``, ``EC``, ``DSA``, ``OPENSSH``, and ``ENCRYPTED`` labels.
Public keys are not secrets and are left alone.

URI passwords use the ``scheme://user:password@host`` form used by libpq,
MySQL, MongoDB, Redis, and other URL-shaped connection strings. Only the
password is replaced. The username and host stay so the redacted log is still
readable.

HTTP Basic credentials follow RFC 7617. The base64 token is ``user:password``.
The password is replaced and the username is left in clear text.

Azure Storage account keys are the base64 value after ``AccountKey=`` in a
connection string. Microsoft documents that field in "Configure a connection
string". A 512-bit key encodes to 88 characters. Shorter values are left alone.

A shared access signature puts an HMAC-SHA256 value in the ``sig`` query
parameter. Microsoft documents that signature as Base64. This rule matches
43 alphabet characters plus up to two ``=`` padding marks, and leaves the
rest of the URL in place.
"""

from __future__ import annotations

import base64
import binascii
import json
import re

from logsafe.ignore import is_placeholder
from logsafe.model import (
    PRIORITY_BEARER,
    PRIORITY_JWT,
    PRIORITY_PEM,
    PRIORITY_PREFIX,
    PRIORITY_URI,
    Span,
)

_PEM = re.compile(
    r"-----BEGIN ((?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    r"[A-Za-z0-9+/=\r\n ]{4,}?"
    r"-----END \1-----"
)

_JWT = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
    r"(?![A-Za-z0-9])"
)

_BEARER = re.compile(
    r"(?i)(?<![A-Za-z0-9])bearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})"
)
_BASIC = re.compile(
    r"(?i)(?<![A-Za-z0-9])authorization:\s*basic\s+(?P<token>[A-Za-z0-9+/]+=*)"
)
# 86 alphabet characters plus up to two padding marks: an 88-character key.
_ACCOUNT_KEY = re.compile(
    r"(?i)(?<![A-Za-z0-9])accountkey\s*=\s*([A-Za-z0-9+/]{86}={0,2})"
)
# HMAC-SHA256 of a SAS string-to-sign is 32 bytes, 43 or 44 Base64 characters.
_SAS_SIG = re.compile(
    r"(?i)(?<![A-Za-z0-9_])sig=(?P<value>[A-Za-z0-9+/_%-]{43,}?)(?=&|$|[\s\"'])"
)

# Driver suffixes such as postgresql+psycopg2 and mysql+pymysql are included.
_SPECIFIC_URI = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?P<scheme>postgres(?:ql)?(?:\+[a-z0-9]+)?|mysql(?:\+[a-z0-9]+)?"
    r"|mongodb(?:\+srv)?|rediss?)://"
    r"[^\s/@]*:(?P<password>[^\s@/]+)@"
)

_GENERIC_URI = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?P<scheme>[a-z][a-z0-9+.-]*)://"
    r"[^\s/@]*:(?P<password>[^\s@/]+)@"
)

_MIN_URI_PASSWORD = 6


def _b64json(segment: str) -> dict[str, object] | None:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error):
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _jwt_ok(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    header = _b64json(parts[0])
    payload = _b64json(parts[1])
    if header is None or payload is None:
        return False
    algorithm = header.get("alg")
    return isinstance(algorithm, str) and bool(algorithm)


def _uri_kind(scheme: str) -> str:
    base = scheme.lower().split("+", 1)[0]
    if base in {"postgres", "postgresql"}:
        return "postgres_uri"
    if base == "mysql":
        return "mysql_uri"
    if base == "mongodb":
        return "mongodb_uri"
    if base in {"redis", "rediss"}:
        return "redis_uri"
    return "uri_password"


def _specific_scheme(scheme: str) -> bool:
    base = scheme.lower().split("+", 1)[0]
    return base in {"postgres", "postgresql", "mysql", "mongodb", "redis", "rediss"}


def _password_ok(password: str) -> bool:
    if len(password) < _MIN_URI_PASSWORD:
        return False
    if is_placeholder(password):
        return False
    return True


def _uri_spans(pattern: re.Pattern[str], text: str, *, skip_specific: bool) -> list[Span]:
    found: list[Span] = []
    for match in pattern.finditer(text):
        scheme = match.group("scheme")
        if skip_specific and _specific_scheme(scheme):
            continue
        password = match.group("password")
        if not _password_ok(password):
            continue
        found.append(
            Span(
                match.start("password"),
                match.end("password"),
                _uri_kind(scheme),
                PRIORITY_URI,
            )
        )
    return found


def find_structured_spans(text: str) -> list[Span]:
    found: list[Span] = []
    for match in _PEM.finditer(text):
        found.append(Span(match.start(), match.end(), "pem_private_key", PRIORITY_PEM))
    for match in _JWT.finditer(text):
        token = match.group(1)
        if _jwt_ok(token):
            found.append(Span(match.start(1), match.end(1), "jwt", PRIORITY_JWT))
    found.extend(_uri_spans(_SPECIFIC_URI, text, skip_specific=False))
    found.extend(_uri_spans(_GENERIC_URI, text, skip_specific=True))
    for match in _BEARER.finditer(text):
        token = match.group(1)
        if is_placeholder(token):
            continue
        found.append(Span(match.start(1), match.end(1), "bearer_token", PRIORITY_BEARER))
    found.extend(_basic_spans(text))
    found.extend(_account_key_spans(text))
    found.extend(_sas_spans(text))
    return found


def _basic_spans(text: str) -> list[Span]:
    found: list[Span] = []
    for match in _BASIC.finditer(text):
        token = match.group("token")
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            continue
        user, sep, password = decoded.partition(":")
        if not sep or password == "" or any(char in user for char in "\r\n:"):
            continue
        marker = f"{user}:[REDACTED:basic_auth]"
        found.append(
            Span(match.start("token"), match.end("token"), "basic_auth", PRIORITY_BEARER, marker)
        )
    return found


def _sas_spans(text: str) -> list[Span]:
    found: list[Span] = []
    for match in _SAS_SIG.finditer(text):
        found.append(
            Span(
                match.start("value"),
                match.end("value"),
                "azure_sas_signature",
                PRIORITY_PREFIX,
            )
        )
    return found


def _account_key_spans(text: str) -> list[Span]:
    found: list[Span] = []
    for match in _ACCOUNT_KEY.finditer(text):
        found.append(Span(match.start(1), match.end(1), "azure_account_key", PRIORITY_PREFIX))
    return found
