"""Copy the library into the static site so the browser runs the same code."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "logsafe"
DEST = ROOT / "web" / "pkg" / "logsafe"
MANIFEST = ROOT / "web" / "pkg" / "manifest.json"


def main() -> None:
    files: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        target = DEST / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        files.append(f"pkg/logsafe/{rel}")
    MANIFEST.write_text(json.dumps(files, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
