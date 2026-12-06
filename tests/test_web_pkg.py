"""The browser bundle must stay identical to the library source."""

from __future__ import annotations

import json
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
