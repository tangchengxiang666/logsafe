"""The browser bundle must stay identical to the library source."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from logsafe import redact
from tests.samples import GITHUB, PASSWORD, PEM

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "logsafe"
DEST = ROOT / "web" / "pkg" / "logsafe"
MANIFEST = ROOT / "web" / "pkg" / "manifest.json"


def test_web_package_matches_library_source() -> None:
    sources = sorted(path.relative_to(SRC).as_posix() for path in SRC.rglob("*.py"))
    if not sources:
        raise AssertionError("library source is missing")
    for rel in sources:
        copied = DEST / rel
        if not copied.is_file():
            raise AssertionError(f"web bundle is missing {rel}")
        if copied.read_text(encoding="utf-8") != (SRC / rel).read_text(encoding="utf-8"):
            raise AssertionError(f"web bundle drifted from src/logsafe/{rel}")
    extra = sorted(path.relative_to(DEST).as_posix() for path in DEST.rglob("*.py"))
    if extra != sources:
        raise AssertionError("web bundle has python files that are not in src/logsafe")
    listed = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected = [f"pkg/logsafe/{rel}" for rel in sources]
    if listed != expected:
        raise AssertionError("web manifest does not list the library files")


def test_browser_labels_cover_builtin_finding_types() -> None:
    script = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    kinds = set()
    for path in (ROOT / "src" / "logsafe").rglob("*.py"):
        kinds.update(re.findall(r'"([a-z][a-z0-9_]+)"', path.read_text(encoding="utf-8")))
    builtin = {
        "aws_access_key_id",
        "aws_secret_access_key",
        "github_token",
        "github_fine_grained_pat",
        "gitlab_token",
        "slack_token",
        "slack_webhook",
        "stripe_secret_key",
        "stripe_webhook_secret",
        "google_api_key",
        "aliyun_access_key_id",
        "tencent_secret_id",
        "volcengine_access_key_id",
        "azure_account_key",
        "azure_sas_signature",
        "basic_auth",
        "npm_token",
        "model_api_key",
        "jwt",
        "pem_private_key",
        "postgres_uri",
        "mysql_uri",
        "mongodb_uri",
        "redis_uri",
        "uri_password",
        "bearer_token",
        "high_entropy_assignment",
    }
    if not builtin <= kinds:
        raise AssertionError(f"expected kinds missing from source: {sorted(builtin - kinds)}")
    for kind in sorted(builtin):
        if f"{kind}:" not in script:
            raise AssertionError(f"browser page has no Chinese label for {kind}")


def _browser_payload(text: str) -> dict:
    script = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    blocks = re.findall(r"runPython\(`(.*?)`\)", script, re.S)
    code = next(block for block in blocks if "logsafe_payload" in block)
    namespace: dict = {"logsafe_input": text}
    exec(code, namespace)  # noqa: S102 - the snippet under test is this repo's page
    return json.loads(namespace["logsafe_payload"])


def _line(text: str, offset: int) -> int:
    capped = max(0, min(offset, len(text)))
    return text.count("\n", 0, capped) + 1


def _assert_payload(text: str) -> dict:
    payload = _browser_payload(text)
    expected = redact(text)
    if payload["redacted"] != expected.redacted or payload["total"] != expected.total:
        raise AssertionError("browser payload did not match redact()")
    if payload["total"] and not payload["hits"]:
        raise AssertionError("browser payload dropped hit positions")
    built = payload["scanned"]
    for hit in reversed(payload["hits"]):
        marker = payload["redacted"][hit["redStart"] : hit["redEnd"]]
        built = built[: hit["origStart"]] + marker + built[hit["origEnd"] :]
    if built != payload["redacted"]:
        raise AssertionError("hit offsets did not rebuild the redacted text")
    if json.dumps(payload["hits"]).find(PASSWORD) >= 0:
        raise AssertionError("hit metadata included secret text")
    return payload


def test_browser_hit_positions_follow_redaction() -> None:
    _assert_payload("")
    _assert_payload(f"keep\npassword = {PASSWORD}\n{GITHUB}\nend\n")
    token = base64.b64encode(f"app:{PASSWORD}".encode()).decode("ascii")
    _assert_payload(f"Authorization: Basic {token}\n")
    pem = _assert_payload(f"before\n{PEM}after\n")
    block = next(hit for hit in pem["hits"] if hit["type"] == "pem_private_key")
    if _line(pem["scanned"], block["origEnd"] - 1) <= _line(pem["scanned"], block["origStart"]):
        raise AssertionError("pem hit did not cover the whole block")
    if _line(pem["redacted"], block["redEnd"] - 1) != _line(pem["redacted"], block["redStart"]):
        raise AssertionError("pem marker was not kept on one line")
    colored = _assert_payload(f"\x1b[31m{GITHUB}\x1b[0m")
    if "\x1b" in colored["scanned"]:
        raise AssertionError("browser payload kept terminal color codes")
