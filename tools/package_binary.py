"""Build a PyInstaller one-file binary of the Gatekeeper Executa and package it for Anna.

Usage: python tools/package_binary.py <target> [version]
  target: linux-x86_64 | darwin-arm64 | darwin-x86_64 | windows-x86_64
Must run on the matching OS (PyInstaller does not cross-compile).
The archive's manifest.json `name` is the platform-minted tool_id (.anna/executas.lock.json).
"""
from __future__ import annotations
import gzip, hashlib, io, json, subprocess, sys, tarfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "executas" / "gatekeeper-inbox"
DIST = EXE / "dist"
NAME = "gatekeeper-inbox"


def tool_id() -> str:
    lock = json.loads((ROOT / ".anna" / "executas.lock.json").read_text(encoding="utf-8"))
    return lock["executas"][NAME]["tool_id"]


def main() -> None:
    target = sys.argv[1]
    version = sys.argv[2] if len(sys.argv) > 2 else json.loads((EXE / "executa.json").read_text(encoding="utf-8"))["version"]
    windows = target.startswith("windows")
    entry = f"{NAME}.exe" if windows else NAME
    work = ROOT / "build"
    subprocess.run([sys.executable, "-m", "PyInstaller", "--onefile", "--clean", "--noconfirm", "--name", NAME,
                    "--distpath", str(work / "bin"), "--workpath", str(work / "tmp"), "--specpath", str(work),
                    "--paths", str(EXE), str(EXE / "gatekeeper_inbox_plugin.py")], check=True)
    binary = (work / "bin" / entry).read_bytes()
    manifest = json.dumps({
        "name": tool_id(), "display_name": "Gatekeeper", "version": version,
        "description": "Rule-based inbox protection for Anna.",
        "runtime": {"binary": {"entrypoint": {"default": entry}, **({} if windows else {"permissions": {entry: "0o755"}})}},
    }, indent=2).encode()
    DIST.mkdir(exist_ok=True)
    out = DIST / (f"{NAME}-{version}-{target}." + ("zip" if windows else "tar.gz"))
    if windows:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(entry, binary); z.writestr("manifest.json", manifest)
    else:
        with tarfile.open(out, "w:gz") as t:
            for n, data, mode in ((entry, binary, 0o755), ("manifest.json", manifest, 0o644)):
                ti = tarfile.TarInfo(n); ti.size = len(data); ti.mode = mode
                t.addfile(ti, io.BytesIO(data))
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    Path(str(out) + ".sha256").write_text(f"{digest}  {out.name}\n")
    print(out, digest, out.stat().st_size)


if __name__ == "__main__":
    main()
