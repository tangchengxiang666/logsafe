"""Guards that the tool and the docs do not leak sample secrets."""

from __future__ import annotations

from pathlib import Path

from logsafe import redact
from tests.helpers import assert_absent
from tests.samples import ALL_SAMPLES, GITHUB, JWT, PASSWORD

ROOT = Path(__file__).resolve().parents[1]
DOC_FILES = ("README.md", "README.zh-CN.md", "CHANGELOG.md", "CONTRIBUTING.md")


def test_core_does_not_import_network_libraries() -> None:
    banned = ("requests", "urllib", "http.client", "httpx", "aiohttp", "socket")
    for path in (ROOT / "src" / "logsafe").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for name in banned:
            if f"import {name}" in text or f"from {name}" in text:
                raise AssertionError(f"{path.name} imports {name}")


def test_docs_do_not_contain_sample_secrets() -> None:
    for name in DOC_FILES:
        text = (ROOT / name).read_text(encoding="utf-8")
        for secret in ALL_SAMPLES:
            if secret in text:
                raise AssertionError(f"{name} contains a sample secret of length {len(secret)}")


def test_json_summary_schema_has_no_secret_fields() -> None:
    result = redact(f"one {GITHUB}\npassword={PASSWORD}\n{JWT}\n")
    payload_text = result.redacted
    for secret in (GITHUB, PASSWORD, JWT):
        assert_absent(payload_text, secret)
    for item in result.findings:
        if set(item.__dict__) - {"type", "count"}:
            raise AssertionError("finding stored more than type and count")


def test_fixture_round_trip() -> None:
    mixed = (ROOT / "tests" / "fixtures" / "mixed.txt").read_text(encoding="utf-8")
    result = redact(mixed)
    for secret in ALL_SAMPLES:
        if secret in mixed:
            assert_absent(result.redacted, secret)
    kinds = {item.type: item.count for item in result.findings}
    expected = {
        "aws_access_key_id": 2,
        "aws_secret_access_key": 1,
        "github_token": 1,
        "gitlab_token": 1,
        "slack_token": 1,
        "stripe_secret_key": 1,
        "google_api_key": 1,
        "aliyun_access_key_id": 1,
        "npm_token": 1,
        "model_api_key": 3,
        "jwt": 1,
        "bearer_token": 1,
        "pem_private_key": 1,
        "postgres_uri": 1,
        "mysql_uri": 1,
        "mongodb_uri": 1,
        "redis_uri": 1,
        "uri_password": 1,
        "high_entropy_assignment": 1,
    }
    if kinds != expected:
        raise AssertionError(f"mixed fixture findings changed: {kinds}")

    near = (ROOT / "tests" / "fixtures" / "near_misses.txt").read_text(encoding="utf-8")
    near_result = redact(near)
    if near_result.total != 0:
        summary = ", ".join(f"{item.type}={item.count}" for item in near_result.findings)
        raise AssertionError(f"near-miss fixture was flagged: {summary}")

    empty = (ROOT / "tests" / "fixtures" / "empty.txt").read_bytes()
    if empty != b"":
        raise AssertionError("empty fixture is not empty")
    binary = (ROOT / "tests" / "fixtures" / "binary_with_nul.bin").read_bytes()
    if b"\x00" not in binary:
        raise AssertionError("binary fixture has no NUL")
