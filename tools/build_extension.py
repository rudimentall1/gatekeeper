"""Package extension/ into dist/gatekeeper-extension-<version>.zip (extension files at the zip root, nothing else)."""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "extension"
SKIP_SUFFIX = {".md"}  # docs live in the repo, not in the store package
SKIP_NAMES = {"INSTALL.md", "STORE-LISTING.md"}


def build(out_dir: Path | None = None) -> Path:
    manifest = json.loads((SRC / "manifest.json").read_text(encoding="utf-8"))
    out_dir = out_dir or ROOT / "dist"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"gatekeeper-extension-{manifest['version']}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(SRC.rglob("*")):
            if p.is_dir() or p.name in SKIP_NAMES or p.suffix in SKIP_SUFFIX:
                continue
            z.write(p, p.relative_to(SRC).as_posix())
    return out


if __name__ == "__main__":
    print(build())
    sys.exit(0)
