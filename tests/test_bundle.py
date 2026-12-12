import shutil
import subprocess
import unittest
from pathlib import Path

BUNDLE = Path(__file__).resolve().parents[1] / "bundle"


@unittest.skipUnless(shutil.which("node"), "node not installed")
class BundleSyntax(unittest.TestCase):
    """`node --check file.js` skips ES modules silently, so feed the source as a module via stdin."""

    def test_modules_parse(self):
        for name in ("app.js", "i18n.js"):
            p = subprocess.run(["node", "--input-type=module", "--check"], input=(BUNDLE / name).read_bytes(),
                               capture_output=True, timeout=30)
            self.assertEqual(p.returncode, 0, f"{name}: {p.stderr.decode(errors='replace')[:400]}")

    def test_bundle_is_flat(self):
        # The platform uploads a flat bundle; a missing sub-file would blank the whole window.
        self.assertEqual([x.name for x in BUNDLE.iterdir() if x.is_dir()], [])


if __name__ == "__main__":
    unittest.main()
