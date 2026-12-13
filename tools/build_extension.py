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


def firefox_manifest(manifest: dict) -> dict:
    """Firefox MV3 has no service workers: it wants background.scripts. Chrome rejects that key, so each browser
    gets its own manifest."""
    m = json.loads(json.dumps(manifest))
    m["background"] = {"scripts": [manifest["background"]["service_worker"]], "type": "module"}
    return m


def build(out_dir: Path | None = None, firefox: bool = False) -> Path:
    manifest = json.loads((SRC / "manifest.json").read_text(encoding="utf-8"))
    out_dir = out_dir or ROOT / "dist"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"gatekeeper-{'firefox' if firefox else 'chrome'}-{manifest['version']}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(SRC.rglob("*")):
            if p.is_dir() or p.name in SKIP_NAMES or p.suffix in SKIP_SUFFIX:
                continue
            if p.name == "manifest.json" and p.parent == SRC:
                data = json.dumps(firefox_manifest(manifest) if firefox else manifest, indent=2, ensure_ascii=False)
                z.writestr("manifest.json", data)
            else:
                z.write(p, p.relative_to(SRC).as_posix())
    return out


if __name__ == "__main__":
    print(build())
    print(build(firefox=True))
    sys.exit(0)
