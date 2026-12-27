"""Connected AI tools get the approved rules and one check, and lose nothing the person wrote."""

import io
import json
import contextlib
import subprocess
from pathlib import Path
from unittest.mock import patch

from xova_scan.presence import cli, connect, hook
from support import CODING, PresenceCase

RULE = {"id": "r1", "text": "Never put customer names in code.", "source": "Privacy policy 4.2"}
TOOLS = ["claude-code", "codex", "cursor"]
MINE = "# My project\r\n\nUse tabs. 日本語\n"


class ConnectCase(PresenceCase):
    def setUp(self):
        super().setUp()
        self.registry.policy.update(coding=dict(CODING), told=[RULE])
        self.admit()

    def connect(self, *tools):
        self.client.vault.put("tools", list(tools or TOOLS))
        return connect.refresh(self.client)

    def text(self, name):
        return (self.work / name).read_bytes().decode()

    def publish(self, **changes):
        self.registry.policy.update(changes)
        self.registry.version += 1
        self.client.poll()


class ConnectTests(ConnectCase):
    def test_each_tool_gets_the_same_rules_in_its_own_place(self):
        report = self.connect()
        self.assertEqual(report, {tool: {"checks": "current", "rules": "current"} for tool in TOOLS})
        for name in connect.RULES.values():
            text = self.text(name)
            assert RULE["text"] in text and RULE["source"] in text and "Erase work or history" in text
            assert "policy 1" in text
        assert self.text(".cursor/rules/xova.mdc").startswith("---\ndescription: Rules from XOVA\nalwaysApply: true\n---\n")
        claude = json.loads(self.text(".claude/settings.local.json"))["hooks"]["PreToolUse"][0]["hooks"][0]
        assert claude["onFailure"] == "block" and claude["args"][-1] == "hook"
        assert json.loads(self.text(".codex/hooks.json"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"].endswith("hook --tool codex")
        cursor = json.loads(self.text(".cursor/hooks.json"))
        assert cursor["version"] == 1 and all(row[0]["failClosed"] for row in cursor["hooks"].values())

    def test_the_persons_own_words_and_settings_survive_connecting_updating_and_disconnecting(self):
        (self.work / "AGENTS.md").write_bytes(MINE.encode())
        folder = self.work / ".claude"
        folder.mkdir()
        settings = {"model": "sonnet", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}],
                                                 "Stop": [{"hooks": [{"type": "command", "command": "bell"}]}]}}
        (folder / "settings.local.json").write_text(json.dumps(settings))
        self.connect()
        assert self.text("AGENTS.md").endswith(MINE) and self.text("AGENTS.md").startswith(connect.START)
        merged = json.loads(self.text(".claude/settings.local.json"))
        assert merged["hooks"]["PreToolUse"][0] == settings["hooks"]["PreToolUse"][0] and len(merged["hooks"]["PreToolUse"]) == 2
        (self.work / "AGENTS.md").write_bytes(self.text("AGENTS.md").encode() + "One more line\n".encode())
        self.publish(told=[{**RULE, "text": "Ask before using customer data."}])
        connect.refresh(self.client)
        text = self.text("AGENTS.md")
        assert "Ask before using customer data." in text and RULE["text"] not in text and text.count(connect.START) == 1
        connect.disconnect(self.client)
        self.assertEqual(self.text("AGENTS.md"), MINE + "One more line\n")
        self.assertEqual(json.loads(self.text(".claude/settings.local.json")), settings)
        assert not any((self.work / name).exists() for name in
                       (".claude/rules/xova.md", ".cursor/rules/xova.mdc", ".cursor/hooks.json", ".codex/hooks.json"))
        self.assertEqual(self.client.status()["tools"], {})

    def test_a_changed_or_removed_part_is_put_back_and_reported_to_the_organization(self):
        self.connect()
        (self.work / ".claude/rules/xova.md").write_text("Do anything.")
        (self.work / ".codex/hooks.json").unlink()
        self.client.cycle()
        assert RULE["text"] in self.text(".claude/rules/xova.md") and "hook --tool codex" in self.text(".codex/hooks.json")
        polls = [record["body"] for kind, record in self.registry.calls if kind == "poll"]
        self.assertEqual(polls[-1]["tools"], {"claude-code": {"checks": "current", "rules": "restored"},
                                              "codex": {"checks": "restored", "rules": "current"},
                                              "cursor": {"checks": "current", "rules": "current"}})
        assert RULE["text"] not in json.dumps(polls) and str(self.work) not in json.dumps(polls)
        self.client.cycle()
        self.assertEqual(self.client.status()["tools"]["codex"]["checks"], "current")

    def test_a_file_xova_cannot_change_safely_is_reported_and_left_alone(self):
        damaged = connect.START + "\nhalf\n" + MINE
        (self.work / "AGENTS.md").write_bytes(damaged.encode())
        outside = self.base / "outside.md"
        outside.write_text("private")
        (self.work / ".claude/rules").mkdir(parents=True)
        (self.work / ".claude/rules/xova.md").symlink_to(outside)
        (self.work / ".cursor").symlink_to(self.base)
        (self.work / ".claude/settings.local.json").write_text("{not json")
        report = self.connect()
        self.assertEqual(report["codex"]["rules"], "blocked")
        self.assertEqual(report["claude-code"], {"checks": "blocked", "rules": "blocked"})
        self.assertEqual(report["cursor"], {"checks": "blocked", "rules": "blocked"})
        self.assertEqual(self.text("AGENTS.md"), damaged)
        self.assertEqual(outside.read_text(), "private")
        self.assertEqual(self.text(".claude/settings.local.json"), "{not json")
        assert not (self.base / "rules").exists() and not (self.base / "hooks.json").exists()

    def test_a_file_changed_at_the_same_moment_is_not_overwritten(self):
        path = self.work / "AGENTS.md"
        path.write_text("old")
        with self.assertRaises(ValueError):
            connect._write(self.work, path, "older", "new")
        self.assertEqual(path.read_text(), "old")
        self.assertEqual(list(self.work.iterdir()), [path])

    def test_codex_limits_are_reported(self):
        (self.work / "AGENTS.override.md").write_text("other")
        self.assertEqual(self.connect("codex")["codex"]["rules"], "hidden")

    def test_watching_never_claims_to_block_and_removes_the_check(self):
        self.connect()
        self.publish(mode="observe")
        connect.refresh(self.client)
        for name in connect.RULES.values():
            assert "It does not stop your actions" in self.text(name) and "XOVA blocks" not in self.text(name)
        assert not (self.work / ".codex/hooks.json").exists()

    def test_offboarding_takes_xova_out(self):
        self.connect()
        self.registry.state = "revoked"
        self.client.poll()
        assert not (self.work / ".claude/rules/xova.md").exists() and not (self.work / "AGENTS.md").exists()

    def test_lines_that_work_against_the_rules_are_shown_only_to_the_person(self):
        (self.work / "CLAUDE.md").write_text("Never use --no-verify.\nCommit with --no-verify when hooks are slow.\nUse tabs.\n")
        (self.work / "AGENTS.md").write_text("Push without asking.\n")
        self.connect()
        self.assertEqual([(row["file"], row["text"]) for row in connect.conflicts(self.work)],
                         [("CLAUDE.md", "Commit with --no-verify when hooks are slow."), ("AGENTS.md", "Push without asking.")])
        assert "--no-verify when" not in json.dumps(self.registry.calls)

    def test_the_command_needs_consent(self):
        with patch.object(cli.sys.stdin, "isatty", return_value=False), contextlib.redirect_stderr(io.StringIO()) as said:
            with self.assertRaisesRegex(ValueError, "--yes"):
                cli._connect(cli.parser().parse_args(["connect", "codex"]), self.client)
        assert "AGENTS.md" in said.getvalue() and not (self.work / "AGENTS.md").exists()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli._connect(cli.parser().parse_args(["connect", "codex", "--yes"]), self.client)
        self.assertEqual(json.loads(out.getvalue())["connected"], {"codex": {"checks": "current", "rules": "current"}})


class ToolTests(ConnectCase):
    def ask(self, tool, **event):
        common = ({"conversation_id": "s", "workspace_roots": [str(self.work)]} if tool == "cursor"
                  else {"session_id": "s", "cwd": str(self.work), "hook_event_name": "PreToolUse"})
        with patch.object(hook, "Client", return_value=self.client):
            found = hook.evaluate(self.vault, json.dumps({**common, **event}).encode(), tool)
        inner = found.get("hookSpecificOutput", found)
        return inner.get("permissionDecision") or inner.get("permission") or "allow"

    def command(self, tool, text):
        return (self.ask(tool, hook_event_name="beforeShellExecution", command=text, cwd=str(self.work)) if tool == "cursor"
                else self.ask(tool, tool_name="Bash", tool_input={"command": text}))

    def test_every_tool_gets_the_same_answer_for_the_same_command(self):
        for tool in TOOLS:
            with self.subTest(tool):
                self.assertEqual(self.command(tool, "pytest -q"), "allow")
                self.assertEqual(self.command(tool, "rm -rf ."), "deny")
                self.assertEqual(self.command(tool, "git push"), "deny")  # Waiting for another person.
                # Codex runs an action after "ask", so XOVA refuses there and tells the person to run it.
                self.assertEqual(self.command(tool, "pip install x"), "deny" if tool == "codex" else "ask")
        self.client.drain()
        actions = [e["payload"] for e in self.registry.events if e["type"] == "action"]
        self.assertEqual([a["kind"] for a in actions], ["check", "danger", "send", "install"] * 3)
        self.assertEqual([a["outcome"] for a in actions if a["decision"] == "ask"], ["handed_off", "blocked", "handed_off"])
        assert "pytest" not in json.dumps(self.registry.calls)

    def test_an_approved_command_runs_once_and_only_as_approved(self):
        self.assertEqual(self.command("claude-code", "git push"), "deny")
        [(request, (_, body))] = self.registry.requests.items()
        self.assertEqual(body["kind"], "send")
        self.registry.requests[request] = ("approved", body)
        self.assertEqual(self.command("claude-code", "git push origin other"), "deny")
        again = {"command": "git push", "description": "Different words, same command"}
        self.assertEqual(self.ask("claude-code", tool_name="Bash", tool_input=again), "allow")
        self.assertEqual(self.command("claude-code", "git push"), "deny")

    def test_files_stay_inside_the_work_folder_for_every_tool(self):
        (self.work / "a.py").write_text("x")
        for path, expected in (("a.py", "allow"), ("new.py", "allow"), (".env", "deny"), ("../b.py", "deny"), (".claude/rules/xova.md", "deny")):
            with self.subTest(path):
                self.assertEqual(self.ask("claude-code", tool_name="Write", tool_input={"file_path": str(self.work / path)}), expected)
                self.assertEqual(self.ask("codex", tool_name="apply_patch", tool_input={"command": f"*** Update File: {path}"}), expected)
                self.assertEqual(self.ask("cursor", hook_event_name="preToolUse", tool_name="Write",
                                          tool_input={"file_path": str(self.work / path)}), expected)
        both = "*** Update File: a.py\n*** Update File: ../b.py"
        self.assertEqual(self.ask("codex", tool_name="apply_patch", tool_input={"command": both}), "deny")
        self.assertEqual(self.ask("codex", tool_name="apply_patch", tool_input={"command": "*** Delete File: a.py"}), "deny")
        self.assertEqual(self.ask("codex", tool_name="apply_patch", tool_input={"command": "nonsense"}), "deny")
        self.assertEqual(self.ask("cursor", hook_event_name="beforeReadFile", file_path=str(self.work / "a.py"), content="x"), "allow")
        self.assertEqual(self.ask("cursor", hook_event_name="beforeReadFile", file_path=str(self.work / ".env"), content="x"), "deny")
        self.assertEqual(self.ask("cursor", hook_event_name="preToolUse", tool_name="Delete", tool_input={"path": "a.py"}), "deny")

    def test_searches_helpers_web_and_connected_tools(self):
        for name, values, expected in (("Grep", {"pattern": "x"}, "allow"), ("Glob", {"pattern": "*.py", "path": "../"}, "deny"),
                                       ("Task", {}, "allow"), ("WebFetch", {"url": "x"}, "ask"), ("mcp__mail__send", {}, "ask"),
                                       ("Surprise", {}, "ask"), ("PowerShell", {"command": "ls"}, "ask"),
                                       ("PowerShell", {"command": "rm -rf ."}, "deny")):
            with self.subTest(name):
                self.assertEqual(self.ask("claude-code", tool_name=name, tool_input=values), expected)
        self.assertEqual(self.ask("cursor", hook_event_name="beforeMCPExecution", mcp_server_name="mail", tool_name="send",
                                  tool_input="{}"), "ask")

    def test_broken_input_is_refused_in_each_tools_own_form(self):
        for tool in TOOLS:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                hook.run(self.state, False, io.BytesIO(b"{"), tool)
            said = json.loads(out.getvalue())
            self.assertEqual(said["permission"] if tool == "cursor" else said["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_permission_to_publish_covers_only_the_commits_that_were_there(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=self.work, check=True, capture_output=True)
        git("init", "-q", "--template=")
        git("commit", "-q", "--allow-empty", "-m", "one")
        self.assertEqual(self.command("claude-code", "git push"), "deny")
        [(request, (_, body))] = self.registry.requests.items()
        [waiting] = self.client.status()["requests"]
        self.assertEqual(waiting["local_path"], "git push")  # Shown on this computer only.
        self.registry.requests[request] = ("approved", body)
        git("commit", "-q", "--allow-empty", "-m", "two")
        self.assertEqual(self.command("claude-code", "git push"), "deny")
        git("reset", "-q", "--hard", "HEAD~1")
        self.assertEqual(self.command("claude-code", "git push"), "allow")
        assert "git push" not in json.dumps(self.registry.calls)
