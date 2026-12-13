import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_extension  # noqa: E402


class PackageTests(unittest.TestCase):
    def test_zip_is_complete_and_clean(self):
        with tempfile.TemporaryDirectory() as d:
            out = build_extension.build(Path(d))
            with zipfile.ZipFile(out) as z:
                names = set(z.namelist())
                m = json.loads(z.read("manifest.json"))
                self.assertNotIn("scripts", m["background"])
                self.assertEqual(m["manifest_version"], 3)
                self.assertNotIn("INSTALL.md", names)
                self.assertFalse([n for n in names if n.startswith(("tests", "tools", ".")) or n.endswith(".map")])
                # every file the manifest points to is in the zip
                refs = [m["background"]["service_worker"], m["action"]["default_popup"], m["options_ui"]["page"], *m["icons"].values(),
                        *[j for c in m["content_scripts"] for j in c["js"]]]
                for r in refs:
                    self.assertIn(r, names, r)
                # every relative import resolves inside the zip
                import re
                for n in names:
                    if n.endswith(".js") and not n.startswith("engine/sha"):
                        for rel in re.findall(r'(?:from|import)\s*\(?\s*"(\.{1,2}/[^"]+)"', z.read(n).decode("utf-8")):
                            target = os.path.normpath(os.path.join(os.path.dirname(n), rel)).replace("\\", "/")
                            self.assertIn(target, names, f"{n} imports {rel}")

    def test_browser_specific_background_keys(self):
        with tempfile.TemporaryDirectory() as d:
            c = json.loads(zipfile.ZipFile(build_extension.build(Path(d))).read("manifest.json"))
            f = json.loads(zipfile.ZipFile(build_extension.build(Path(d), firefox=True)).read("manifest.json"))
        self.assertEqual(set(c["background"]), {"service_worker", "type"})  # Chrome rejects background.scripts
        self.assertEqual(set(f["background"]), {"scripts", "type"})  # Firefox has no service workers

    def test_no_secrets_or_network_calls_except_ai(self):
        for p in (ROOT / "extension").rglob("*.js"):
            src = p.read_text(encoding="utf-8")
            if p.name == "ai.js":
                continue
            self.assertNotIn("fetch(", src, p.name)
            self.assertNotIn("XMLHttpRequest", src, p.name)
            self.assertNotIn("eval(", src, p.name)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class JsParity(unittest.TestCase):
    def test_js_engine_matches_python(self):
        r = subprocess.run(["node", "--test", str(HERE / "js" / "parity.test.mjs"), str(HERE / "js" / "site.test.mjs")], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
