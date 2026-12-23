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
