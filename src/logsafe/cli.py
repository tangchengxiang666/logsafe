"""Command-line interface. Summaries never include secret values."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TextIO

from logsafe import __version__, redact
from logsafe.clipboard import read_clipboard, write_clipboard
from logsafe.config import load_config
from logsafe.detectors.assignment import DEFAULT_MIN_ENTROPY
from logsafe.model import Finding, RedactionResult

# Paste-sized logs. A larger file is more likely a dump than a chat snippet,
# and reading it whole would risk swapping a secret-laden buffer.
MAX_BYTES = 32 * 1024 * 1024

_EPILOG = """
exit codes:
  0  no secrets found, or --exit-zero was set and the input was redacted
  1  one or more secrets were found
  2  the command was used incorrectly, or the input could not be read

The redacted text goes to stdout. A type and count summary goes to stderr
unless --json, --list, or --quiet is set. Summaries never include the secret
itself. logsafe does not open a network connection.
""".strip()


class InputError(Exception):
    """The input could not be read. The message must not include file contents."""


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2
    try:
        return int(args.handler(args))
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsafe",
        description=(
            "Redact secrets from logs, config snippets, and command output "
            "before you paste them into a chat, issue, or ticket. "
            "The summary reports types and counts only."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"logsafe {__version__}")
    sub = parser.add_subparsers(dest="command")

    redact_parser = sub.add_parser(
        "redact",
        help="Redact secrets from a file or stdin",
        description=(
            "Read a file, or stdin when no file is given, and write redacted text. "
            "Use --json for a machine-readable result or --list for the summary alone."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    redact_parser.add_argument(
        "path",
        nargs="*",
        help="Files to read. Omit them, or pass a single -, to read stdin.",
    )
    redact_parser.add_argument(
        "--json",
        action="store_true",
        help="Write JSON to stdout: redacted text plus a type/count summary, and no secret values.",
    )
    redact_parser.add_argument(
        "--list",
        action="store_true",
        help="Print only the type and count summary. With --json, omit the redacted text.",
    )
    redact_parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="Exit 0 even when secrets were found. Use this when you only want the redacted text.",
    )
    redact_parser.add_argument(
        "--quiet",
        action="store_true",
        help="Do not print the stderr summary.",
    )
    redact_parser.add_argument(
        "--min-entropy",
        type=float,
        default=None,
        metavar="BITS",
        help=(
            "Shannon threshold for labeled high-entropy values "
            f"(default {DEFAULT_MIN_ENTROPY:g}, range 0 to 8). Prefix detectors ignore this."
        ),
    )
    redact_parser.add_argument(
        "--clipboard",
        action="store_true",
        help=(
            "Read the local clipboard, redact it, and write the redacted text back. "
            "Does not open a network connection. Do not combine with file paths."
        ),
    )
    redact_parser.add_argument(
        "--config",
        metavar="PATH",
        help=(
            "TOML file with min_entropy, allowlist, and pattern. "
            "Command-line flags are added on top; --min-entropy replaces the file."
        ),
    )
    redact_parser.add_argument(
        "--allowlist",
        action="append",
        default=[],
        metavar="TEXT",
        help=(
            "Do not redact a match that contains this literal. "
            "At least 8 characters. Repeatable. The literal is not printed."
        ),
    )
    redact_parser.add_argument(
        "--allowlist-file",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Read allowlist literals from PATH, one per line. "
            "Blank lines and # comments are ignored."
        ),
    )
    redact_parser.add_argument(
        "--pattern",
        action="append",
        default=[],
        metavar="NAME=REGEX",
        help=(
            "Extra detector. NAME is a lowercase identifier used in the redaction marker. "
            "REGEX is a Python regular expression; the whole match is redacted. Repeatable."
        ),
    )
    redact_parser.set_defaults(handler=_cmd_redact)
    return parser


def _cmd_redact(args: argparse.Namespace) -> int:
    try:
        entropy, allowlist, patterns = _settings(args)
        paths = list(args.path)
        if args.clipboard:
            if paths:
                raise InputError("pass the clipboard or files, not both")
            results = [(None, _redact_one(read_clipboard(), entropy, allowlist, patterns))]
        elif not paths or paths == ["-"]:
            results = [(None, _redact_one(_read_input(None), entropy, allowlist, patterns))]
        else:
            if "-" in paths:
                raise InputError("pass files or stdin, not both")
            results = []
            for path in paths:
                text = _read_input(path)
                results.append((path, _redact_one(text, entropy, allowlist, patterns)))
    except (InputError, ValueError, OSError) as exc:
        _error(str(exc))
        return 2

    several = len(results) > 1
    total = sum(item.total for _, item in results)
    if args.json:
        _write_json(results, several, args.list)
    elif args.list:
        for label, result in results:
            header = label if several else None
            _write_summary(sys.stdout, result.findings, result.total, header=header)
        if several:
            sys.stdout.write(f"total: {total}\n")
    else:
        for label, result in results:
            if several and label is not None:
                sys.stdout.write(f"--- {label}\n")
            sys.stdout.write(result.redacted)
            if several and result.redacted and not result.redacted.endswith("\n"):
                sys.stdout.write("\n")
        if not args.quiet:
            if several:
                for label, result in results:
                    _write_summary(sys.stderr, result.findings, result.total, header=label)
                sys.stderr.write(f"total: {total}\n")
            else:
                result = results[0][1]
                header = (
                    f"logsafe: {result.total} secret{'s' if result.total != 1 else ''} redacted"
                    if result.total
                    else "logsafe: no secrets found"
                )
                _write_summary(sys.stderr, result.findings, result.total, header=header)

    if args.clipboard:
        try:
            write_clipboard(results[0][1].redacted)
        except (ValueError, OSError) as exc:
            _error(str(exc))
            return 2
    if total and not args.exit_zero:
        return 1
    return 0


def _settings(args: argparse.Namespace) -> tuple[float, list[str], list[tuple[str, str]]]:
    entropy = DEFAULT_MIN_ENTROPY
    allowlist: list[str] = []
    pattern_text: list[str] = []
    if args.config:
        loaded = load_config(Path(args.config))
        if loaded.min_entropy is not None:
            entropy = loaded.min_entropy
        allowlist.extend(loaded.allowlist)
        pattern_text.extend(loaded.patterns)
    if args.min_entropy is not None:
        entropy = args.min_entropy
    allowlist.extend(args.allowlist)
    for raw_path in args.allowlist_file:
        allowlist.extend(_read_allowlist_file(Path(raw_path)))
    pattern_text.extend(args.pattern)
    return entropy, allowlist, [_parse_pattern(item) for item in pattern_text]


def _redact_one(
    text: str,
    entropy: float,
    allowlist: list[str],
    patterns: list[tuple[str, str]],
) -> RedactionResult:
    return redact(
        text,
        min_entropy=entropy,
        allowlist=allowlist,
        extra_patterns=patterns,
    )


def _write_json(
    results: list[tuple[str | None, RedactionResult]],
    several: bool,
    summary_only: bool,
) -> None:
    def one(label: str | None, result: RedactionResult) -> dict[str, object]:
        payload: dict[str, object] = {}
        if several and label is not None:
            payload["path"] = label
        if not summary_only:
            payload["redacted"] = result.redacted
        payload["findings"] = [{"type": item.type, "count": item.count} for item in result.findings]
        payload["total"] = result.total
        return payload

    if not several:
        body: object = one(None, results[0][1])
    else:
        body = {
            "files": [one(label, result) for label, result in results],
            "total": sum(item.total for _, item in results),
        }
    sys.stdout.write(json.dumps(body, indent=2, ensure_ascii=False) + "\n")


def _write_summary(
    stream: TextIO,
    findings: tuple[Finding, ...],
    total: int,
    header: str | None,
) -> None:
    lines: list[str] = []
    if header:
        lines.append(header)
    indent = "  " if header else ""
    for item in findings:
        lines.append(f"{indent}{item.type}: {item.count}")
    if header is None or total:
        lines.append(f"{indent}total: {total}")
    stream.write("\n".join(lines) + "\n")


def _configure_stdio() -> None:
    """Write UTF-8 and LF so a GBK console can still receive Chinese text."""

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace", newline="\n")
        except (OSError, ValueError):
            continue


def _read_input(path: str | None) -> str:
    if path is None or path == "-":
        if sys.stdin.isatty():
            raise InputError("pass a file or pipe text on stdin")
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        label = "stdin"
    else:
        file_path = Path(path)
        if file_path.is_dir():
            raise InputError(f"{path} is a directory")
        try:
            with file_path.open("rb") as handle:
                data = handle.read(MAX_BYTES + 1)
        except OSError as exc:
            raise InputError(f"cannot read {path}: {exc.strerror}") from None
        label = path
    if len(data) > MAX_BYTES:
        raise InputError(f"{label} exceeds the {MAX_BYTES // (1024 * 1024)} MiB limit")
    return _decode_input(data, label)


def _decode_input(data: bytes, label: str) -> str:
    """Decode UTF-8 (optional BOM) or UTF-16. Any other NUL is binary."""

    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            raise InputError(
                f"{label} looks like binary input (NUL byte); refusing to scan it"
            ) from None
    if b"\x00" not in data:
        return data.decode("utf-8-sig", errors="replace")
    text = _decode_utf16(data)
    if text is None:
        raise InputError(f"{label} looks like binary input (NUL byte); refusing to scan it")
    return text


def _decode_utf16(data: bytes) -> str | None:
    """UTF-16 without a BOM, when NUL bytes pick an endianness.

    PowerShell 5.1 feeds native programs UTF-16 LE. ASCII then shows up as a
    character byte plus a NUL. A lone NUL in a binary blob does not form that
    pattern and stays rejected.
    """

    if len(data) < 8 or len(data) % 2:
        return None
    nul_le = sum(1 for index in range(1, len(data), 2) if data[index] == 0)
    nul_be = sum(1 for index in range(0, len(data), 2) if data[index] == 0)
    if nul_le >= 4 and nul_le >= nul_be * 4:
        encoding = "utf-16-le"
    elif nul_be >= 4 and nul_be >= nul_le * 4:
        encoding = "utf-16-be"
    else:
        return None
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    controls = sum(1 for char in text if ord(char) < 32 and char not in "\t\n\r")
    if text and controls * 20 > len(text):
        return None
    return text


def _read_allowlist_file(path: Path) -> list[str]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read allowlist {path}: {exc.strerror}") from None
    items: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        items.append(stripped)
    return items


def _parse_pattern(item: str) -> tuple[str, str]:
    name, separator, pattern = item.partition("=")
    if not separator or not name or not pattern:
        raise ValueError("pattern must be NAME=REGEX")
    return name, pattern


def _error(message: str) -> None:
    sys.stderr.write(f"logsafe: {message}\n")
