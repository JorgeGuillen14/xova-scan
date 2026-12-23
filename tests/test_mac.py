import io
import json
import plistlib
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from xova_scan import mac, scan
from xova_scan.cli import _print


class MacTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.support = self.home / "Library/Application Support"
        self.chrome = self.support / "Google/Chrome/Profile 2"
        self.firefox = self.support / "Firefox/Profiles/hidden"
        self.apps = self.home / "Applications"

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))

    def discover(self, history=True, live=False):
        return mac.discover(self.home, ["Grok"], 30, history, live)

    def test_sites(self):
        for host in ("grok.com", "www.grok.com", "x.com/i/grok", "x.com/grok/123"):
            self.assertEqual(mac.site("https://" + host + "?private"), "Grok")
        for host in ("evilgrok.com", "grok.com.evil.org", "x.com", "x.com/i/grokking",
                     "grok.com@evil.net", "example.com/?grok.com", "["):
            self.assertIsNone(mac.site("https://" + host))

    def test_chrome(self):
        self.chrome.mkdir(parents=True)
        with closing(sqlite3.connect(self.chrome / "History")) as db:
            db.execute("CREATE TABLE urls(url, last_visit_time)")
            now = time.time() + 11644473600
            for url, days in [("grok.com/private", 1), ("x.com/i/grok", 2),
                              ("chatgpt.com", 40), ("example.org", 2)]:
                db.execute("INSERT INTO urls VALUES (?,?)", ("https://" + url, (now-days*86400)*1e6))
            db.commit()
        report = self.discover()
        self.assertEqual(report["signals"], [{"source": "Chrome site visits", "tool": "Grok"}])
        self.assertNotIn("private", json.dumps(report))
        with patch.object(mac, "history", side_effect=AssertionError):
            self.assertFalse(self.discover(False)["signals"])

    def test_safari_firefox(self):
        safari = self.home / "Library/Safari/History.db"
        safari.parent.mkdir(parents=True)
        self.firefox.mkdir(parents=True)
        with closing(sqlite3.connect(safari)) as db:
            db.executescript("CREATE TABLE history_items(id,url); CREATE TABLE history_visits(history_item,visit_time);"
                             "INSERT INTO history_items VALUES(1,'https://claude.ai/session');")
            db.execute("INSERT INTO history_visits VALUES(1,?)", (time.time()-978307201,))
            db.commit()
        with closing(sqlite3.connect(self.firefox / "places.sqlite")) as db:
            db.execute("CREATE TABLE moz_places(url,last_visit_date)")
            db.execute("INSERT INTO moz_places VALUES ('https://gemini.google.com/',?)", ((time.time()-1)*1e6,))
            db.commit()
        self.assertEqual({x["tool"] for x in self.discover()["signals"]}, {"Claude", "Gemini"})

    def test_extensions(self):
        ext = self.chrome / "Extensions/abcd/1"
        self.write(ext / "manifest.json", {"name": "__MSG_name__", "default_locale": "en"})
        self.write(ext / "_locales/en/messages.json", {"name": {"message": "ChatGPT private"}})
        self.write(self.firefox / "extensions.json", {"addons": [
            {"type": "extension", "defaultLocale": {"name": "Grok private"}}]})
        plist = self.apps / "Tool.app/Contents/PlugIns/test.appex/Contents/Info.plist"
        plist.parent.mkdir(parents=True)
        plist.write_bytes(plistlib.dumps({"NSExtension": {"NSExtensionPointIdentifier":
                                     "com.apple.Safari.web-extension"}, "CFBundleName": "Claude private"}))
        result = self.discover(False)
        self.assertEqual({x["tool"] for x in result["signals"]}, {"Grok", "ChatGPT", "Claude"})
        self.assertNotIn("private", json.dumps(result))

    def test_incomplete(self):
        self.write(self.chrome / "History", {})
        self.write(self.chrome / "Extensions/id/version/manifest.json", {"name": 12})
        with patch.object(mac, "executables", side_effect=OSError):
            result = self.discover(live=True)
        self.assertEqual(result["incomplete"], ["Chrome extension records", "Chrome site visits", "Running now"])

    def test_running(self):
        with patch.object(mac, "executables", return_value=["Grok", "private", "grok"]):
            self.assertEqual(self.discover(live=True)["signals"], [{"source": "Running now", "tool": "Grok"}])

    def test_integrated(self):
        (self.apps / "Chrome Apps.localized/grok.app").mkdir(parents=True)
        report = scan(self.home, self.apps, system="Darwin", mac_discovery=True, with_activity=False)
        self.assertIn("Grok", [x["name"] for x in report["found"]])
        out = io.StringIO()
        with redirect_stdout(out):
            _print(report)
        self.assertIn("Coverage is partial", out.getvalue())
        self.assertIn("History disabled", out.getvalue())

    @unittest.skipUnless(__import__("sys").platform == "darwin", "requires Darwin libproc")
    def test_live_mac_process_api(self):
        self.assertTrue(list(mac.executables()))

    def test_tabs_only_no_history_and_output_privacy(self):
        from subprocess import CompletedProcess
        answer = CompletedProcess([], 0, b"https://x.com/i/grok?secret=hidden\nhttps://example.org/private")
        with patch.object(mac, "executables", return_value=["Google Chrome"]), \
                patch.object(mac.subprocess, "run", return_value=answer) as runner:
            result = mac.discover(self.home, [], 30, True, True, tabs=True)
        self.assertEqual(result["signals"], [{"source": "Chrome open tabs", "tool": "Grok"}])
        self.assertNotIn("hidden", json.dumps(result))
        self.assertNotIn("example.org", json.dumps(result))
        self.assertEqual(runner.call_args.args[0][0], "/usr/bin/osascript")
        self.assertIn("No browser history could be checked", result["coverage_notes"])

    def test_tab_permission_denied(self):
        with patch.object(mac, "executables", return_value=["Safari"]), \
                patch.object(mac, "open_sites", side_effect=PermissionError):
            result = mac.discover(self.home, [], 30, True, True, tabs=True)
        self.assertIn("Safari open tabs", result["incomplete"])
        self.assertFalse(result["signals"])

    def test_storage_and_permissions(self):
        folder = self.chrome / "IndexedDB/https_grok.com_0.indexeddb.leveldb"
        folder.mkdir(parents=True)
        self.write(self.chrome / "Extensions/id/ver/manifest.json",
                   {"name": "ChatGPT", "host_permissions": ["<all_urls>"]})
        report = self.discover()
        self.assertIn({"source": "Chrome site storage", "tool": "Grok"}, report["signals"])
        self.assertEqual(report["broad_extension_access"], ["ChatGPT"])
        self.assertIsNone(mac.origin("https_grok.com.evil.org_0.indexeddb.leveldb", "Chromium"))
        self.assertFalse(any("storage" in s["source"] for s in self.discover(False)["signals"]))

    def test_no_tab_query_by_default(self):
        with patch.object(mac, "executables", return_value=["Safari"]), \
                patch.object(mac, "open_sites", side_effect=AssertionError):
            self.discover(live=True)

    @unittest.skipUnless(__import__("sys").platform == "darwin", "requires macOS AppleScript")
    def test_mac_script_compiles(self):
        import subprocess
        real_run = subprocess.run
        def compile_only(args, **kwargs):
            return real_run(["/usr/bin/osacompile", "-o", str(self.home / "test.scpt"),
                             "-e", args[-1]], check=True, capture_output=True)
        with patch.object(mac.subprocess, "run", side_effect=compile_only):
            mac.open_sites("Safari")
