"""Finding AI by what it says it is. Every file here is synthetic, in a separate home."""

import json
import os
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xova_scan import AI_CLIS, AI_LIBRARIES, _Report, evidence


def found(home, step, *args):
    rep = _Report()
    rep.home = home
    step(home, rep, *args)
    return [(f["kind"], f["name"]) for f in rep.found]


@unittest.skipUnless(sys.platform == "darwin", "Needs macOS")

class EvidenceTests(unittest.TestCase):
    def folder(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        return Path(made.name).resolve()

    def mac(self):
        tmp_path = self.folder()
        (tmp_path / "bin").mkdir()
        path = patch.dict(os.environ, {"PATH": str(tmp_path / "bin")})
        path.start()
        self.addCleanup(path.stop)

        def put(path, data):
            file = tmp_path / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(plistlib.dumps(data)) if path.endswith(".plist") else file.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
            return file
        return tmp_path, put

    def test_agents_plugins_and_the_agents_inside_them(self):
        home, put = self.mac()
        put(".claude/agents/tidy.md", "---\nname: tidy\n---\nTidy up.")
        put(".claude/agents/README.md", "About")
        for version in ("1.0", "1.1"):
            put(f".codex/plugins/cache/shop/letters/{version}/.codex-plugin/plugin.json", {"name": "letters"})
        put(".codex/plugins/cache/shop/letters/1.1/agents/writer.md", "Write.")
        put(".codex/plugins/cache/shop/broken/1.0/.codex-plugin/plugin.json", "{")
        assert found(home, evidence._agents) == [("custom_agent", "tidy")]
        assert found(home, evidence._plugins) == [("plugin", "letters"), ("custom_agent", "writer")], "An older version is the same add-on"

    def test_connected_services_by_name_only(self):
        home, put = self.mac()
        put(".claude.json", {"claudeAiMcpEverConnected": ["claude.ai Calendar", 7], "secret": "do-not-read"})
        assert found(home, evidence._connectors) == [("mcp_server", "Calendar")]

    def test_an_add_on_counts_for_what_it_does(self):
        for about, expected in [
            ({"displayName": "Helper", "description": "An AI agent for your code"}, True),
            ({"displayName": "Chatty", "contributes": {"languageModelChatProviders": []}}, True),
            ({"displayName": "Plain", "dependencies": {"openai": "1"}}, True),
            ({"displayName": "Ruby", "description": "Ruby support", "categories": ["AI"], "contributes": {"chatParticipants": []}}, False),
            ({"displayName": "Email", "description": "Maintain a daily list"}, False)]:
            with self.subTest(about=about, expected=expected):
                home, put = self.mac()
                put(".vscode/extensions/x-1/package.json", {"name": "x", **about})
                names = [name for _, name in found(home, evidence._editor_extensions, {n.lower() for n in AI_LIBRARIES})]
                assert (about["displayName"] in names) is expected

    def test_a_browser_add_on_with_a_translated_name(self):
        home, put = self.mac()
        base = "Library/Application Support/Google/Chrome/Default/Extensions/abc/1.0/"
        put(base + "manifest.json", {"name": "__MSG_title__", "default_locale": "en", "host_permissions": ["https://api.openai.com/*"]})
        put(base + "_locales/en/messages.json", {"Title": {"message": "Side writer"}})
        assert found(home, evidence._browser_extensions) == [("browser_extension", "Side writer")]

    def test_a_scheduled_job_counts_only_when_it_starts_ai(self):
        home, put = self.mac()
        calls, plain = put("jobs/a.sh", "#!/bin/sh\nclaude -p hello\n"), put("jobs/b.sh", "#!/bin/sh\n# not claude\ndate\n")
        for name, script in (("one", calls), ("two", plain)):
            put(f"Library/LaunchAgents/{name}.plist", {"Label": name, "ProgramArguments": ["/bin/sh", str(script)]})
        assert found(home, evidence._jobs, set(AI_CLIS)) == [("scheduled_job", "one")]
        script = put("my jobs/c.sh", "#!/bin/sh\nclaude -p hello\n")
        put("Library/LaunchAgents/three.plist", {"Label": "three", "ProgramArguments": ["/bin/sh", str(script)]})
        assert ("scheduled_job", "three") in found(home, evidence._jobs, set(AI_CLIS)), "A folder name can hold spaces"

    def test_a_short_script_leads_to_the_program_that_describes_itself(self):
        home, put = self.mac()
        put("tool/pyproject.toml", '[project]\nname = "scribe"\ndescription = "An AI agent"\n')
        command = put("bin/scribe", f"#!/bin/sh\nexec '{home}/tool/venv/bin/scribe'\n")
        command.chmod(0o755)
        assert ("ai_cli", "scribe") in found(home, evidence._programs, set())
        put("other tool/pyproject.toml", '[project]\nname = "writer"\ndescription = "An AI agent"\n')
        put("bin/writer", f"#!/bin/sh\nexec '{home}/other tool/venv/bin/writer'\n").chmod(0o755)
        assert ("ai_cli", "writer") in found(home, evidence._programs, set()), "A folder name can hold spaces"

    def test_nothing_secret_enters_the_record(self):
        home, put = self.mac()
        put(".claude.json", {"claudeAiMcpEverConnected": ["Notes"], "key": "sk-" + "a1" * 20})
        put("Library/LaunchAgents/x.plist", {"Label": "x", "ProgramArguments": ["claude", "--api-key", "sk-" + "a1" * 20], "EnvironmentVariables": {"K": "sk-" + "a1" * 20}})
        rep = _Report()
        rep.home = home
        evidence._connectors(home, rep)
        evidence._jobs(home, rep, {"claude"})
        assert len(rep.found) == 2 and "a1a1" not in json.dumps(rep.found)


if __name__ == "__main__":
    unittest.main()
