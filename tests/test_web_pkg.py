"""The browser bundle must stay identical to the library source."""

from __future__ import annotations

import json
import re
from pathlib import Path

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
