"""Only a complete, unambiguous observation can supersede what IT previously saw."""

import json
from unittest.mock import patch

from support import PresenceCase
from xova_scan.presence import discover, services
from xova_scan.presence.vault import now


class QualityTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.admit()
        (self.work / ".claude").mkdir()

    def test_ambiguous_dependency_or_tool_lists_are_partial(self):
        for name, text in (
            ("package.json", '{"dependencies":{"openai":"^1"},"dependencies":{}}'),
            ("package.json", '{"dependencies":["openai"]}'),
            ("package.json", '{"devDependencies":{"openai":null}}'),
            ("pyproject.toml", '[project]\ndependencies = "openai"'),
            ("pyproject.toml", '[project.optional-dependencies]\ntest = 0'),
            ("pyproject.toml", '[tool.poetry]\ndependencies = ["openai"]'),
            ("requirements.txt", "-r ../another.txt\n"),
            (".mcp.json", '{"mcpServers":{"a":[]}}'),
            (".mcp.json", '{"mcpServers":{"a":{"url":12345}}}'),
            (".mcp.json", '{"mcpServers":{"a":{"command":"npx","args":"openai"}}}'),
            (".mcp.json", '{"mcpServers":{"a":{"command":"npx","env":"invalid"}}}'),
            (".mcp.json", '{"servers":null}'),
            (".mcp.json", '{"projects":{"demo":{"mcpServers":false}}}'),
            (".mcp.json", '{"private":NaN}'),
            (".claude/settings.json", '{"hooks":[],"permissions":{}}'),
            (".claude/settings.json", '{"disableAllHooks":"false"}'),
            (".claude/settings.json", '{"permissions":{"defaultMode":[]}}'),
        ):
            with self.subTest(name=name, text=text):
                target = self.work / name
                target.write_text(text)
                result = discover.discover(self.client.scope, "byod")
                target.unlink()
                self.assertTrue(result["partial"])
                self.assertNotIn("another.txt", json.dumps(result))

    def test_bypass_signal_survives_an_unrelated_incomplete_field(self):
        target = self.work / ".claude/settings.local.json"
        target.write_text('{"permissions":{"defaultMode":"bypassPermissions"},"hooks":"invalid"}')
        self.client.cycle()
        report = self.registry.events[-1]["payload"]
        self.assertTrue(report["partial"] and report["bypass_requested"])
        self.assertTrue(self.client.status()["scan_partial"])
        target.write_text('{"disableAllHooks":true}')
        self.client.cycle()
        report = self.registry.events[-1]["payload"]
        self.assertTrue(report["bypass_requested"])
        self.assertFalse(self.client.status()["scan_partial"])
        target.write_text('{"disableAllHooks":false,"hooks":{}}')
        self.client.cycle()
        self.assertFalse(self.registry.events[-1]["payload"]["bypass_requested"])

    def test_guard_shape_and_remote_credential_signal_do_not_reveal_configuration(self):
        config = services.integration_settings(self.state, guard=True)["claude_settings_local"]
        group = config["hooks"]["PreToolUse"][0]
        group["matcher"] = "DifferentTool"
        config["mcpServers"] = {"private": {"url": "https://local:fixture@private.invalid/"}}
        (self.work / ".claude/settings.json").write_text(json.dumps(config))
        self.client.cycle()
        report = self.registry.events[-1]["payload"]
        self.assertFalse(report["hook_configured"])
        self.assertTrue(report["credential_fields"])
        for value in ("fixture", "private.invalid", str(self.state)):
            self.assertNotIn(value, json.dumps(self.registry.calls))

    def test_inexact_ranges_and_tags_are_distinct_from_exact_versions(self):
        servers = {}
        specs = (("npx", ["@playwright/mcp@1"]), ("npx", ["@playwright/mcp@1.x"]),
                 ("npx", ["@playwright/mcp@latest"]), ("uvx", ["mcp-server-fetch==1.*"]),
                 ("npx", ["@playwright/mcp@1.2.3"]), ("uvx", ["mcp-server-fetch==1.3"]),
                 ("pipx", ["run", "mcp-server-fetch==1.2.3"]))
        for num, (command, args) in enumerate(specs):
            servers[str(num)] = {"command": command, "args": args}
        (self.work / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))
        report = discover.discover(self.client.scope, "byod")
        self.assertEqual(report["mcp_count"], 7)
        self.assertEqual(report["unpinned_count"], 4)
        self.assertFalse(report["partial"])

    def test_absent_install_location_differs_from_denied_inventory(self):
        for platform in ("Darwin", "Windows", "Linux"):
            with self.subTest(system=platform):
                report = discover.Findings()
                with patch("os.scandir", side_effect=FileNotFoundError):
                    discover._scan_apps(self.work, report, self.base, platform)
                self.assertFalse(report.result()["partial"])
                with patch("os.scandir", side_effect=PermissionError):
                    discover._scan_apps(self.work, report, self.base, platform)
                self.assertTrue(report.result()["partial"])
                self.assertEqual(report.result()["items"], [])

    def test_partial_scan_is_retried_and_concurrent_drift_cannot_clear_history(self):
        target = self.work / "requirements.txt"
        target.write_text("openai==2.0.0")
        original = discover.discover

        def drift(*args):
            report = original(*args)
            target.write_text("anthropic==1.5.0")
            return report
        with patch("xova_scan.presence.client.discover", side_effect=drift):
            self.client.cycle()
        self.assertTrue(self.registry.events[-1]["payload"]["partial"])
        self.client.cycle()
        report = self.registry.events[-1]["payload"]
        self.assertFalse(report["partial"])
        self.assertEqual([i["name"] for i in report["items"]], ["anthropic"])
        target.write_text("-r outside.txt")
        self.assertTrue(self.client.scan())
        self.assertFalse(self.client.scan())
        self.vault.put("last_scan", now() - 901)
        self.assertTrue(self.client.scan())
        self.assertFalse(self.client.scan())
