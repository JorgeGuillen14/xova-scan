"""Run the clean Mac download path in CI with an empty fixture, never the runner's personal files."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(sys.platform == "darwin" and os.environ.get("GITHUB_ACTIONS") == "true",
                     "clean macOS runner required")
class LauncherTest(unittest.TestCase):
    def test_fresh_mac(self):
        script = Path(__file__).resolve().parents[1] / "mac.sh"
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["/bin/bash", str(script), "--self-test"],
                                    env={**os.environ, "HOME": tmp}, timeout=240,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr[-1500:])
            self.assertIn("xova-scan 0.7.0", result.stdout)
            self.assertIn("History disabled", result.stdout)
            self.assertIn("App matches: Grok", result.stdout)
