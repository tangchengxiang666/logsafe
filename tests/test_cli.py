"""CLI behavior, exit codes, and output channels."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from logsafe import __version__
from tests.helpers import assert_absent
from tests.samples import GITHUB, PASSWORD, PEM

ROOT = Path(__file__).resolve().parents[1]


def _run(args: list[str], data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "logsafe", *args],
        input=data,
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


def test_help_and_version() -> None:
    help_run = _run(["--help"])
    if help_run.returncode != 0:
        raise AssertionError("logsafe --help failed")
    help_text = help_run.stdout.decode()
    if "redact" not in help_text or "exit codes:" not in help_text:
        raise AssertionError("help text is missing the command or the exit codes")
    redact_help = _run(["redact", "--help"])
    if redact_help.returncode != 0:
        raise AssertionError("logsafe redact --help failed")
    redact_text = redact_help.stdout.decode()
    for flag in ("--json", "--list", "--exit-zero", "--min-entropy", "--allowlist", "--pattern"):
        if flag not in redact_text:
            raise AssertionError(f"redact help is missing {flag}")
    version = _run(["--version"])
    if version.returncode != 0 or __version__.encode() not in version.stdout:
        raise AssertionError("version output did not match the package version")


def test_file_redaction_and_stderr_summary(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    path.write_text(f"UNIQUECONTEXT {GITHUB}\npassword={PASSWORD}\n", encoding="utf-8")
    result = _run(["redact", str(path)])
    if result.returncode != 1:
        raise AssertionError(f"expected exit 1, got {result.returncode}")
    stdout = result.stdout.decode()
    stderr = result.stderr.decode()
    assert_absent(stdout, GITHUB)
    assert_absent(stdout, PASSWORD)
    assert_absent(stderr, GITHUB)
    assert_absent(stderr, PASSWORD)
    if "UNIQUECONTEXT" not in stdout or "UNIQUECONTEXT" in stderr:
        raise AssertionError("summary and text were mixed, or the line was dropped")
    if "github_token: 1" not in stderr or "high_entropy_assignment: 1" not in stderr:
        raise AssertionError("stderr summary did not report both types")
    if "[REDACTED:github_token]" not in stdout:
        raise AssertionError("github token was not redacted")


def test_stdin_json_has_no_secret_values() -> None:
    payload = f"auth {GITHUB}\n".encode()
    result = _run(["redact", "--json"], payload)
    if result.returncode != 1:
        raise AssertionError(f"expected exit 1, got {result.returncode}")
    if result.stderr.strip():
        raise AssertionError("json mode wrote a stderr summary")
    assert_absent(result.stdout.decode(), GITHUB)
    data = json.loads(result.stdout.decode())
    if set(data) != {"redacted", "findings", "total"}:
        raise AssertionError(f"unexpected json keys: {sorted(data)}")
    if data["total"] != 1:
        raise AssertionError("json total was wrong")
    finding = data["findings"][0]
    if set(finding) != {"type", "count"} or finding != {"type": "github_token", "count": 1}:
        raise AssertionError("json finding was not type and count")
    if GITHUB in json.dumps(data):
        raise AssertionError("secret survived json encoding")


def test_list_prints_only_the_summary() -> None:
    result = _run(["redact", "--list"], f"UNIQUEWORD {GITHUB}\n".encode())
    if result.returncode != 1:
        raise AssertionError(f"expected exit 1, got {result.returncode}")
    text = result.stdout.decode()
    assert_absent(text, GITHUB)
    if "UNIQUEWORD" in text or "[REDACTED:" in text:
        raise AssertionError("list mode printed the redacted text")
    if "github_token: 1" not in text or "total: 1" not in text:
        raise AssertionError("list mode summary was incomplete")


def test_list_json_omits_redacted_text() -> None:
    result = _run(["redact", "--list", "--json"], f"keep {GITHUB}\n".encode())
    data = json.loads(result.stdout.decode())
    if "redacted" in data:
        raise AssertionError("list json included the redacted text")
    assert_absent(result.stdout.decode(), GITHUB)
    if data["findings"] != [{"type": "github_token", "count": 1}]:
        raise AssertionError("list json findings changed")


def test_exit_zero_when_only_redaction_is_wanted() -> None:
    result = _run(["redact", "--exit-zero", "--quiet"], f"{GITHUB}\n".encode())
    if result.returncode != 0:
        raise AssertionError("--exit-zero still failed the process")
    assert_absent(result.stdout.decode(), GITHUB)
    if result.stderr.strip():
        raise AssertionError("quiet mode still wrote a summary")


def test_clean_input_exits_zero() -> None:
    result = _run(["redact"], b"nothing sensitive here\n")
    if result.returncode != 0:
        raise AssertionError("clean input was treated as a finding")
    if b"no secrets found" not in result.stderr:
        raise AssertionError("clean input did not report an empty summary")
    if result.stdout != b"nothing sensitive here\n":
        raise AssertionError("clean input was modified")


def test_empty_input() -> None:
    result = _run(["redact"], b"")
    if result.returncode != 0 or result.stdout != b"":
        raise AssertionError("empty input was not a clean success")


def test_utf16_input_is_redacted(tmp_path: Path) -> None:
    text = f"日志 {GITHUB}\n"
    for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
        path = tmp_path / f"{encoding}.log"
        path.write_bytes(text.encode(encoding))
        result = _run(["redact", "--quiet", str(path)])
        if result.returncode != 1:
            raise AssertionError(f"{encoding} input was not redacted")
        stdout = result.stdout.decode("utf-8")
        if "日志" not in stdout:
            raise AssertionError(f"{encoding} output dropped the surrounding text")
        assert_absent(stdout, GITHUB)
        if GITHUB.encode() in result.stderr:
            raise AssertionError(f"{encoding} summary echoed the secret")


def test_binary_input_is_refused_without_echoing_it() -> None:
    blob = b"\x00prefix-" + GITHUB.encode() + b"-suffix"
    result = _run(["redact"], blob)
    if result.returncode != 2:
        raise AssertionError("binary input was not rejected")
    if b"binary" not in result.stderr:
        raise AssertionError("binary rejection was not explained")
    if GITHUB.encode() in result.stdout or GITHUB.encode() in result.stderr:
        raise AssertionError("binary rejection echoed the input")


def test_missing_file_and_directory(tmp_path: Path) -> None:
    missing = _run(["redact", str(tmp_path / "nope.log")])
    if missing.returncode != 2 or b"cannot read" not in missing.stderr:
        raise AssertionError("missing file was not a usage error")
    directory = _run(["redact", str(tmp_path)])
    if directory.returncode != 2 or b"directory" not in directory.stderr:
        raise AssertionError("directory input was not a usage error")


def test_allowlist_flag_and_file(tmp_path: Path) -> None:
    allow = tmp_path / "allow.txt"
    allow.write_text(f"# comment\n\n{GITHUB}\n", encoding="utf-8")
    result = _run(
        ["redact", "--allowlist-file", str(allow), "--quiet"],
        f"use {GITHUB}\n".encode(),
    )
    if result.returncode != 0:
        raise AssertionError("allowlisted input still exited 1")
    if GITHUB.encode() not in result.stdout:
        raise AssertionError("allowlisted secret was removed from stdout")
    assert_absent(result.stderr.decode(), GITHUB)
    short = _run(["redact", "--allowlist", "short"], b"hello\n")
    if short.returncode != 2:
        raise AssertionError("short allowlist was accepted")


def test_pattern_flag() -> None:
    secret = b"widget_0123456789012345"
    result = _run(
        ["redact", "--pattern", "widget_key=widget_[0-9]{16}", "--quiet"],
        b"id " + secret,
    )
    if result.returncode != 1:
        raise AssertionError("custom pattern did not match")
    if secret in result.stdout or secret in result.stderr:
        raise AssertionError("custom pattern left the value in output")
    if b"[REDACTED:widget_key]" not in result.stdout:
        raise AssertionError("custom pattern marker missing")
    bad = _run(["redact", "--pattern", "not a pattern"], b"hello")
    if bad.returncode != 2:
        raise AssertionError("malformed pattern was accepted")


def test_min_entropy_flag() -> None:
    # a1b2c3d4a1b2c3d4 sits under the default threshold and over 3.0.
    text = b"password=a1b2c3d4a1b2c3d4\n"
    high = _run(["redact", "--min-entropy", "3.5", "--quiet"], text)
    low = _run(["redact", "--min-entropy", "3.0", "--quiet"], text)
    if high.returncode != 0 or b"[REDACTED:" in high.stdout:
        raise AssertionError("default-or-higher threshold flagged a low-entropy value")
    if low.returncode != 1 or b"[REDACTED:high_entropy_assignment]" not in low.stdout:
        raise AssertionError("lower threshold did not flag the value")
    bogus = _run(["redact", "--min-entropy", "12"], b"hello")
    if bogus.returncode != 2:
        raise AssertionError("entropy above 8 was accepted")


def test_pem_fixture_via_stdin() -> None:
    result = _run(["redact", "--quiet"], PEM.encode())
    if result.returncode != 1:
        raise AssertionError("pem block was not detected")
    if b"QUFBQUFBQUFBQUFBQUFBQQ==" in result.stdout:
        raise AssertionError("pem body was left in the output")
    if b"[REDACTED:pem_private_key]" not in result.stdout:
        raise AssertionError("pem marker missing")


def test_several_files_are_reported_separately(tmp_path: Path) -> None:
    first = tmp_path / "a.log"
    second = tmp_path / "b.log"
    first.write_text(f"{GITHUB}\n", encoding="utf-8")
    second.write_text("clean line\n", encoding="utf-8")
    result = _run(["redact", str(first), str(second)])
    if result.returncode != 1:
        raise AssertionError("a file with a secret did not exit 1")
    stdout = result.stdout.decode()
    stderr = result.stderr.decode()
    assert_absent(stdout, GITHUB)
    assert_absent(stderr, GITHUB)
    if f"--- {first}" not in stdout or f"--- {second}" not in stdout:
        raise AssertionError("file sections were not separated")
    if "clean line" not in stdout:
        raise AssertionError("the clean file was dropped")
    if str(first) not in stderr or str(second) not in stderr:
        raise AssertionError("stderr did not count the files separately")
    directory = _run(["redact", str(tmp_path), str(first)])
    if directory.returncode != 2 or b"directory" not in directory.stderr:
        raise AssertionError("a directory in a file list was accepted")


def test_config_file_supplies_entropy_and_flags(tmp_path: Path) -> None:
    config = tmp_path / "logsafe.toml"
    config.write_text(
        "\n".join(
            (
                "# local paste settings",
                "min_entropy = 3.0",
                "allowlist = [",
                f'  "{GITHUB}",',
                "]",
                'pattern = ["widget_key=widget_[0-9]{16}"]',
                "",
            )
        ),
        encoding="utf-8",
    )
    low = _run(["redact", "--config", str(config), "--quiet"], b"password=a1b2c3d4a1b2c3d4\n")
    if low.returncode != 1 or b"[REDACTED:high_entropy_assignment]" not in low.stdout:
        raise AssertionError("config entropy was not applied")
    allowed = _run(
        ["redact", "--config", str(config), "--quiet"],
        f"use {GITHUB}\n".encode(),
    )
    if allowed.returncode != 0 or GITHUB.encode() not in allowed.stdout:
        raise AssertionError("config allowlist was not applied")
    custom = _run(
        ["redact", "--config", str(config), "--quiet"],
        b"id widget_0123456789012345",
    )
    if b"[REDACTED:widget_key]" not in custom.stdout:
        raise AssertionError("config pattern was not applied")
    override = _run(
        ["redact", "--config", str(config), "--min-entropy", "3.5", "--quiet"],
        b"password=a1b2c3d4a1b2c3d4\n",
    )
    if override.returncode != 0 or b"[REDACTED:" in override.stdout:
        raise AssertionError("command-line entropy did not replace the config")


def test_clipboard_is_rewritten_without_echoing_the_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    from logsafe.cli import main

    store = {"text": f"see {GITHUB}\n"}

    def read() -> str:
        return store["text"]

    def write(text: str) -> None:
        store["text"] = text

    monkeypatch.setattr("logsafe.cli.read_clipboard", read)
    monkeypatch.setattr("logsafe.cli.write_clipboard", write)
    code = main(["redact", "--clipboard", "--quiet"])
    if code != 1:
        raise AssertionError("clipboard text with a secret did not exit 1")
    assert_absent(store["text"], GITHUB)
    if "[REDACTED:github_token]" not in store["text"]:
        raise AssertionError("clipboard was not rewritten")
    conflict = main(["redact", "--clipboard", "app.log"])
    if conflict != 2:
        raise AssertionError("clipboard combined with a file was accepted")


def test_tty_without_a_file(monkeypatch: pytest.MonkeyPatch) -> None:
    from logsafe.cli import main

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    code = main(["redact"])
    if code != 2:
        raise AssertionError("tty with no file should exit 2")


def test_size_limit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import logsafe.cli as cli_mod
    from logsafe.cli import main

    monkeypatch.setattr(cli_mod, "MAX_BYTES", 8)
    path = tmp_path / "big.txt"
    path.write_text("0123456789", encoding="utf-8")
    code = main(["redact", str(path)])
    captured = capsys.readouterr()
    if code != 2 or "limit" not in captured.err:
        raise AssertionError("oversized input was not rejected")
    if captured.out:
        raise AssertionError("oversized input was echoed")
