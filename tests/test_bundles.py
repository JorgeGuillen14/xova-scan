import io
import json
import os
import plistlib
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from xova_scan import scan, mac, AI_APPS, _Report
from xova_scan.cli import _print, _save_mac_report


class BundleTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.home = Path(root.name)
        self.apps = self.home / "Applications"
        self.apps.mkdir()

    def bundle(self, name, data, inner="Contents/Info.plist"):
        p = self.home / name
        file = p / inner
        file.parent.mkdir(parents=True)
        file.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))
        return p

    def run_scan(self):
        return scan(self.home, self.apps, system="Darwin", mac_discovery=True)

    def test_renamed_and_nested(self):
        self.bundle("Applications/work/renamed.app", {"CFBundleDisplayName": "Grok • AI"})
        self.bundle("Applications/other.app", {"CFBundleIdentifier": "ai.x.grok"},
                    "Wrapper/mobile.app/Info.plist")
        self.bundle("Tools/alternate.app", {"CFBundleName": "Claude"})
        result = self.run_scan()
        self.assertEqual(sorted(x["name"] for x in result["found"] if x["kind"] == "ai_app"),
                         ["Claude", "Grok", "Grok"])
        self.assertEqual(len(result["mac_discovery"]["applications"]), 3)

    def test_browser_wrappers(self):
        self.bundle("Applications/Browser Apps.localized/Assistant.app",
                    {"CrAppModeShortcutURL": "https://grok.com/chat/hidden?key=private"})
        self.bundle("Applications/Work.app", {"Manifest": {"start_url": "https://x.com/i/grok"}})
        report = self.run_scan()
        self.assertEqual([a["match"] for a in report["mac_discovery"]["applications"]], ["Grok", "Grok"])
        self.assertNotIn("hidden?key", json.dumps(report))

    def test_running_wrapper_and_index(self):
        app = self.bundle("Custom/Test.app", {"CFBundleName": "Grok"})
        second = self.bundle("Custom/Other.app", {"CFBundleName": "ChatGPT"})
        rep = _Report()
        with patch("xova_scan.bundles.indexed", return_value=[second]), \
                patch.object(mac, "executables", return_value=[str(app / "Contents/MacOS/app_mode_loader")]):
            result = mac.discover(self.home, AI_APPS, 30, False, True, self.apps, rep=rep)
        self.assertIn({"source": "Running app bundle", "tool": "Grok"}, result["signals"])
        self.assertEqual({r["match"] for r in result["applications"] if r["match"]}, {"ChatGPT", "Grok"})

    def test_unknowns_and_report(self):
        self.bundle("Applications/Grokking.app", {})
        self.bundle("Applications/Writing AI.app", {})
        report = self.run_scan()
        self.assertFalse(any(a["match"] for a in report["mac_discovery"]["applications"]))
        out = io.StringIO()
        with redirect_stdout(out):
            _print(report)
        self.assertNotIn("ran 0 shell commands", out.getvalue())
        self.assertIn("Writing AI", out.getvalue())
        dest = self.home / "sample.txt"
        _save_mac_report(report, dest)
        self.assertIn("Grokking", dest.read_text())
        if os.name != "nt":
            self.assertEqual(dest.stat().st_mode & 0o077, 0)
        with self.assertRaises(FileExistsError):
            _save_mac_report(report, dest)

    def test_counts(self):
        from subprocess import CompletedProcess
        response = CompletedProcess([], 0, b"missing value\nhttps://example.org\nhttps://grok.com/")
        with patch.object(mac.subprocess, "run", return_value=response):
            counts = {}
            self.assertEqual(mac.open_sites("Safari", counts), {"Grok"})
            self.assertEqual(counts, {"Safari open tabs": 2})

    def test_repeated_bundle_and_invalid_plist(self):
        p = self.bundle("Applications/Grok.app", {})
        (p / "Contents/Info.plist").write_bytes(b"corrupt")
        report = self.run_scan()
        self.assertEqual(len([f for f in report["found"] if f["name"] == "Grok"]), 1)

    def test_shortcut_and_residual_are_not_running_apps(self):
        desktop = self.home / "Desktop"
        desktop.mkdir()
        (desktop / "My link.webloc").write_bytes(plistlib.dumps({"URL": "https://grok.com/chat/private"}))
        (self.home / "Library/Application Support/Claude").mkdir(parents=True)
        mac_result = self.run_scan()["mac_discovery"]
        self.assertEqual({s["tool"] for s in mac_result["signals"]}, {"Grok", "Claude"})
        self.assertNotIn("chat/private", json.dumps(mac_result))
        self.assertFalse(mac_result["applications"])
