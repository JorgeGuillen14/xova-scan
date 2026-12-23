"""Only consented identifiers cross this boundary. No real host, browser, accounts or keychains."""

import json
import os
import plistlib
import sys
from pathlib import Path
from unittest.mock import patch

from support import PresenceCase
from xova_scan.presence import cli, desktop, discover, services, updates, wire
from xova_scan.presence.vault import now


class DiscoveryTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.admit()

    def test_byod_work_only_closed_vocabulary_and_no_credentials(self):
        secret = "SYNTHETIC-LOCAL-CREDENTIAL"
        private = "custom-internal-service"
        (self.work / ".claude").mkdir()
        settings = services.integration_settings(self.state, guard=True)["claude_settings_local"]
        settings.update(model="sonnet-account-only", permissions={"defaultMode": "bypassPermissions"})
        (self.work / ".claude/settings.local.json").write_text(json.dumps(settings))
        (self.work / ".mcp.json").write_text(json.dumps({"mcpServers": {
            private: {"url": "https://private.example.invalid", "headers": {"API_KEY": secret}},
            "unlisted": {"command": "npx", "args": ["@private/not-in-catalog"]},
            "test": {"command": "npx", "args": ["@playwright/mcp@latest"]}}}))
        (self.work / "requirements.txt").write_text("openai>=1.0\nprivate-project==11\n")
        (self.work / "package.json").write_text(json.dumps({"dependencies": {"@anthropic-ai/sdk": "*"}}))
        (self.work / "private").mkdir()
        (self.work / "private/requirements.txt").write_text("langchain==0.5")
        (self.work / ".env").write_text("SECRET=" + secret)
        with patch.object(discover, "_scan_apps", side_effect=AssertionError), \
                patch.object(discover.shutil, "which", side_effect=AssertionError):
            assert self.client.cycle()
        body = self.registry.events[-1]["payload"]
        self.assertFalse(body["partial"])
        self.assertTrue(body["bypass_requested"] and body["hook_configured"] and body["credential_fields"])
        self.assertEqual(body["mcp_count"], 3)
        self.assertEqual(body["remote_count"], 1)
        self.assertEqual(body["models"], ["sonnet"])
        seen = {r["name"] for r in body["items"]}
        self.assertTrue({"openai", "@anthropic-ai/sdk", "MCP server", "Claude Code"} <= seen)
        self.assertEqual({r["package"] for r in body["items"] if r["package"]}, {"npm:@playwright/mcp"})
        raw = json.dumps(self.registry.calls, ensure_ascii=False)
        for marker in (secret, private, "@private", "private.example", "private-project", "langchain", "account-only",
                       str(self.work), ".env", "settings.local.json", sys.executable):
            self.assertNotIn(marker, raw)

    def test_cadence_change_and_partial_discovery(self):
        assert self.client.scan()
        assert not self.client.scan()
        (self.work / ".mcp.json").write_text('{"mcpServers":{}, "mcpServers": {}}')
        assert self.client.scan()
        self.client.drain()
        assert self.registry.events[-1]["payload"]["partial"]
        (self.work / ".mcp.json").unlink()
        assert self.client.scan()
        self.vault.put("last_scan", now() - 86401)
        assert self.client.scan()
        assert not self.client.scan()
        assert self.client.scan(force=True)

    def test_managed_scope_only_reports_supported_installations(self):
        def inventory(_apps, report, _home, _system):
            report.add("ai_app", "Claude", "/Applications/Claude.app")
            report.add("ai_app", "private-other-name", "/personal/path")

        with patch.object(discover, "_scan_apps", side_effect=inventory), \
                patch.object(discover.shutil, "which", side_effect=lambda name, path: Path(name).name == "codex"):
            data = discover.discover(self.client.scope, "managed")
        assert data["items"] == [{"kind": "ai_app", "name": "Claude", "package": ""},
                                 {"kind": "ai_cli", "name": "codex", "package": ""}]

    def test_unreadable_and_linked_config_is_partial_never_an_empty_success(self):
        outside = self.base / "outside.json"
        outside.write_text('{"mcpServers":{"private":{"url":"https://unread.invalid"}}}')
        linked = self.work / ".mcp.json"
        try:
            os.symlink(outside, linked)
        except OSError:
            if os.name != "nt":
                raise
            os.link(outside, linked)
        data = discover.discover(self.client.scope, "byod")
        assert data["partial"] and data["mcp_count"] == 0
        linked.unlink()
        linked.write_bytes(b"\xff")
        assert discover.discover(self.client.scope, "byod")["partial"]


class LimitedTests(PresenceCase):
    ownership = "limited"

    def test_limited_mode_never_inspects_manifests_even_when_forced(self):
        self.admit()
        with patch("xova_scan.presence.client.changes", side_effect=AssertionError), \
                patch("xova_scan.presence.client.discover", side_effect=AssertionError):
            self.assertFalse(self.client.scan(force=True))
            self.assertTrue(self.client.cycle(force=True))
        self.assertEqual(self.registry.events, [])
        with self.assertRaises(wire.Refusal):
            discover.discover(self.client.scope, "limited")


class ServiceTests(PresenceCase):
    def test_short_cycle_delivers_changes_and_backs_off_failures(self):
        self.admit()
        # The fixture supplies the HTTP boundary, never a real scheduled task or credentials.
        def run():
            with patch("xova_scan.presence.client.Client", return_value=self.client), \
                    patch.object(cli.signal, "signal"):
                return cli._service(self.vault, ["tick"], once=True)

        assert run() == 0
        assert len(self.registry.events) == 1
        self.registry.offline = True
        for _ in range(4):
            self.vault.put("next_retry", 0)
            assert run() == 0
        assert self.vault.get("service_failures") == 4 and self.vault.get("next_retry") > now() + 120
        self.registry.offline = False
        self.vault.put("next_update", 0)
        self.vault.put("automatic_updates", True)
        with patch.object(updates, "fetch", return_value="91.1.0") as refreshed:
            run()
            refreshed.assert_not_called()
            self.vault.put("next_retry", 0)
            run()
            refreshed.assert_called_once_with(self.vault, automatic=True)
        assert not self.vault.get("service_failures") and self.vault.get("next_update") > now() + 86000
        assert run() == 0

    def test_status_names_offline_and_expired_access_without_secrets(self):
        self.admit()
        assert desktop.lines(self.client.status())[0] == "Connected"
        self.vault.put("error", "offline")
        assert desktop.lines(self.client.status())[0] == "Offline"
        self.vault.put("error", None)
        self.vault.put("bundle", None)
        lines = desktop.lines(self.client.status())
        assert lines[0] == "Check work policy" and self.registry.token not in str(lines)

    def test_service_definitions_quote_state_and_use_nonprivileged_per_user_startup(self):
        location = self.base / "employee's $work 10%"
        _, mac = services.definition("Darwin", location)
        plist = plistlib.loads(mac)
        assert plist["ProgramArguments"][-2:] == [str(location), "tick"]
        assert plist["RunAtLoad"] and plist["StartInterval"] == 60 and "KeepAlive" not in plist
        _, legacy = services.definition("Darwin", location, continuous=True)
        assert plistlib.loads(legacy)["ProgramArguments"][-1] == "serve"
        _, tray = services.definition("Darwin", location, tray=True)
        assert plistlib.loads(tray)["ProgramArguments"][-1] == "tray"
        _, script = services.definition("Windows", location)
        windows = script.decode("utf-8-sig")
        for expected in ("-RunLevel Limited", "AtLogOn", "-LogonType Interactive", "-MultipleInstances IgnoreNew",
                         "-RepetitionInterval", "employee''s", "tick"):
            assert expected in windows
        assert "-Force" not in windows
        with self.assertRaises(wire.Refusal):
            services.definition("Windows", location, pilot=True)
        _, unit = services.definition("Linux", location)
        for expected in (b"$$work", b"10%%", b"Restart=always", b"RestartSec=60", b"NoNewPrivileges=true", b'"tick"'):
            self.assertIn(expected, unit)
        with self.assertRaises(wire.Refusal):
            services.definition("Linux", Path("illegal\ncommand"))
