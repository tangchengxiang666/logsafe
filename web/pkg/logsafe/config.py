"""A small TOML subset for the flags logsafe already has.

Accepted keys are ``min_entropy``, ``allowlist``, and ``pattern``. Strings use
double quotes. Lists use square brackets. ``#`` starts a comment only at the
beginning of a line. This is not a general TOML implementation.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RedactConfig:
    """Values read from a config file. Missing keys stay unset."""

    min_entropy: float | None = None
    allowlist: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()


def load_config(path: Path) -> RedactConfig:
    """Read ``path``. Raise ``ValueError`` when the subset is not followed."""

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read config {path}: {exc.strerror}") from None
    table = _parse(raw)
    entropy = table.get("min_entropy")
    allow = table.get("allowlist", [])
    patterns = table.get("pattern", [])
    if entropy is not None and isinstance(entropy, bool) or (
        entropy is not None and not isinstance(entropy, (int, float))
    ):
        raise ValueError("min_entropy must be a number")
    if not isinstance(allow, list) or not all(isinstance(item, str) for item in allow):
        raise ValueError("allowlist must be a list of strings")
    if not isinstance(patterns, list) or not all(isinstance(item, str) for item in patterns):
        raise ValueError("pattern must be a list of strings")
    return RedactConfig(
        None if entropy is None else float(entropy),
        tuple(allow),
        tuple(patterns),
    )


def _parse(raw: str) -> dict[str, object]:
    lines = _logical_lines(raw)
    found: dict[str, object] = {}
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        index += 1
        if not line:
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if key not in {"min_entropy", "allowlist", "pattern"} or not separator:
            raise ValueError(f"unsupported config entry: {key or line}")
        if key in found:
            raise ValueError(f"duplicate config key: {key}")
        value = value.strip()
        if value == "[":
            items, index = _read_list(lines, index)
            found[key] = items
            continue
        if value.startswith("["):
            found[key] = _inline_list(value)
            continue
        found[key] = _scalar(value)
    return found


def _logical_lines(raw: str) -> list[str]:
    kept: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        kept.append(line)
    return kept


def _read_list(lines: list[str], index: int) -> tuple[list[str], int]:
    items: list[str] = []
    while index < len(lines):
        piece = lines[index].strip().rstrip(",")
        index += 1
        if piece == "]":
            return items, index
        items.append(_string(piece))
    raise ValueError("config list is missing a closing bracket")


def _inline_list(value: str) -> list[str]:
    if not value.endswith("]"):
        raise ValueError("config list is missing a closing bracket")
    body = value[1:-1].strip()
    if not body:
        return []
    return [_string(part.strip()) for part in body.split(",")]


def _scalar(value: str) -> object:
    if value.startswith('"'):
        return _string(value)
    try:
        if any(mark in value for mark in ".eE"):
            return float(value)
        return int(value)
    except ValueError:
        raise ValueError("config values must be numbers or strings") from None


def _string(value: str) -> str:
    if len(value) < 2 or not value.startswith('"') or not value.endswith('"'):
        raise ValueError("config strings must use double quotes")
    body = value[1:-1]
    return body.replace('\\"', '"').replace("\\\\", "\\")
