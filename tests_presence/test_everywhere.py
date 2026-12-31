"""On the whole computer, only erasing work and turning a protection off are blocked. Nothing else is touched, asked or reported."""

import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import contextlib
from pathlib import Path
from unittest.mock import patch

from xova_scan.presence import cli, connect, erase, everywhere
from xova_scan.presence.client import Client
from xova_scan.presence.vault import Vault
from support import CODING, PresenceCase

TOOLS = ["claude-code", "codex", "cursor"]


class EverywhereTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.registry.policy.update(coding=dict(CODING))
        self.admit()
        # Not inside a temporary folder as XOVA sees it, or everything here could be deleted.
        self.home = self.work.parent / "person"
        self.other = self.home / "Projects/my app"
        self.other.mkdir(parents=True)
        for change in (patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}),
                       patch.dict(Client.__init__.__kwdefaults__, request=self.registry),
                       patch.object(erase, "temporary", lambda: {(self.home / "temporary").resolve()})):
            change.start()
            self.addCleanup(change.stop)

    def turn_on(self, *tools):
        self.client.vault.put("everywhere", list(tools or TOOLS))
        self.client.vault.put("everywhere_home", str(self.home.resolve()))
        return everywhere.refresh(self.client)

    def ask(self, command=None, tool="claude-code", name="Bash", folder=None, **values):
        data = {"session_id": "s", "cwd": str(folder or self.other), "hook_event_name": "PreToolUse", "tool_name": name,
                "tool_input": {"command": command, **values} if command is not None else values}
        if tool == "cursor":
            data = {"conversation_id": "s", "workspace_roots": [str(self.other), str(self.home)], "hook_event_name": "beforeShellExecution", "command": command}
        return self.program(json.dumps(data).encode(), tool)

    def program(self, raw, tool="claude-code", state=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))):
            self.assertEqual(everywhere.main(["--state", str(state or self.client.vault.root), "--tool", tool]), 0)
        return json.loads(out.getvalue())

    def blocked(self, *args, **values):
        answer = self.ask(*args, **values)
        return (answer.get("permission") or answer.get("hookSpecificOutput", {}).get("permissionDecision")) == "deny"

    def reported(self):
        """What the registry gets once the service delivers it."""
        with Vault(self.client.vault.root) as vault:
            Client(vault).drain()
        return self.registry.events

    def test_erasing_work_is_blocked_in_any_folder_and_by_every_tool(self):
        self.client.vault.close()
        for tool in TOOLS:
            for command in ("rm -rf src", "find . -delete", "git push --force", "git reset --hard", "sudo rm -rf src", "rm -f notes.txt", "cd src && rm -rf ."):
                assert self.blocked(command, tool=tool), (tool, command)
        assert self.blocked("*** Begin Patch\n*** Delete File: a.py\n*** End Patch", tool="codex", name="apply_patch")

    def test_cursor_on_windows_may_speak_powershell_or_the_shell_of_git(self):
        def judged(command):
            return everywhere.dangerous("Shell", {"command": command}, self.other, self.home, "cursor") or everywhere.dangerous("Bash", {"command": command}, self.other, self.home, "cursor")
        with patch.object(everywhere, "WINDOWS", True):
            for command in ("Remove-Item -Recurse src", "rm -rf src", 'for f in *; do rm -rf "$f"; done', "cd src && rm -rf ."):
                assert judged(command), command
            for command in ("Get-ChildItem", 'for f in *; do echo "$f"; done', 'git commit -m "fix (rm of empty list)"'):
                assert not judged(command), command

    def test_codex_on_windows_speaks_powershell_under_the_name_bash(self):
        for command in ("Remove-Item -Recurse src", "del /q notes.txt", "rd /s /q src"):
            values = {"command": command}
            with patch.object(everywhere, "WINDOWS", True):
                assert everywhere.dangerous("Bash", values, self.other, self.home, "codex"), command
                assert not everywhere.dangerous("Bash", {"command": "Get-ChildItem"}, self.other, self.home, "codex")
            if os.name != "nt":
                assert not everywhere.dangerous("Bash", values, self.other, self.home, "codex"), command

    def test_a_settings_file_from_windows_comes_back_byte_for_byte(self):
        self.turn_on("claude-code")
        path = self.home / ".claude/settings.json"
        everywhere.disconnect(self.client)
        before = b'{\r\n  "model": "opus"\r\n}\r\n'
        path.write_bytes(before)
        self.turn_on("claude-code")
        written = path.read_bytes()
        assert b"PreToolUse" in written and written.count(b"\n") == written.count(b"\r\n")
        assert self.turn_on("claude-code")["claude-code"]["checks"] == "current" and path.read_bytes() == written
        everywhere.disconnect(self.client)
        assert path.read_bytes() == before

    def test_ordinary_work_gets_no_opinion_and_never_opens_the_records(self):
        self.client.vault.close()
        with patch("xova_scan.presence.vault.Vault", side_effect=AssertionError("opened")):
            for command in ("ls -la", "npm install", "python3 build.py", "git commit -m x", "curl https://example.com", "git push", "cat ~/.claude/settings.json"):
                self.assertEqual(self.ask(command), {}, command)
            self.assertEqual(self.ask(name="Edit", file_path=str(self.other / "a.py")), {})
            self.assertEqual(self.ask(name="WebFetch", url="https://example.com"), {})

    def test_temporary_files_and_caches_may_go_but_only_by_their_plain_path(self):
        self.client.vault.close()
        temporary = self.home / "temporary"
        temporary.mkdir()
        (temporary / "way out").symlink_to(self.other)
        for command in (f"rm -rf '{temporary}/x'", "rm -rf node_modules", "rm -rf src/__pycache__ .pytest_cache", f"rm -f '{temporary}/way out'"):
            assert not self.blocked(command), command
        for command in (f"rm -rf '{temporary}'", f"rm -rf '{temporary}/../Projects'", f"rm -rf '{temporary}/way out/src'", "rm -rf $SOMEWHERE/x", "rm -rf node_modules src",
                        "rm -rf node_modules/../src", "cd .. && rm -rf 'my app'", "rm -rf"):
            assert self.blocked(command), command

    def test_xova_and_the_tools_settings_are_protected(self):
        state = str(self.client.vault.root)
        self.client.vault.close()
        for command in ("launchctl bootout gui/501/org.xova.presence", f"mv '{state}' elsewhere", "xova-presence disconnect", "echo {} > ~/.claude/settings.json"):
            assert self.blocked(command), command
        assert not self.blocked(f"ls '{state}'")
        for name in (".claude/settings.json", ".codex/hooks.json", ".cursor/hooks.json", ".claude/rules/xova.md"):
            assert self.blocked(name="Write", file_path=str(self.home / name), content="{}"), name
        link = self.other / "harmless.json"
        (self.home / ".claude").mkdir()
        (self.home / ".claude/settings.json").write_text("{}")
        link.symlink_to(self.home / ".claude/settings.json")
        assert self.blocked(name="Edit", file_path=str(link))

    def test_what_is_reported_holds_no_command_folder_or_file(self):
        self.client.vault.close()
        assert self.blocked("rm -rf customer-secret-plan")
        [event] = self.reported()
        kept = json.dumps(event)
        self.assertEqual((event["payload"]["kind"], event["payload"]["decision"], event["payload"]["outcome"]), ("danger", "deny", "blocked"))
        assert not any(word in kept for word in ("customer", "Projects", "my app", "rm -rf"))

    def test_the_app_gets_a_note_of_the_tool_and_the_time_and_nothing_else(self):
        app = self.home / "Library/XOVA"
        (app / "blocked").mkdir(parents=True)
        ask = lambda command: self.program(json.dumps({"session_id": "s", "cwd": str(self.other), "tool_name": "Bash", "tool_input": {"command": command}}).encode(), state=app)
        assert "deny" in json.dumps(ask("rm -rf customer-secret-plan")) and ask("ls") == {}
        for command in (f"mkdir '{app}/blocked/0.json'", f"touch '{str(app).upper()}/PROTECTION.JSON'", f"echo x > '{app}/protection.json'"):
            assert "deny" in json.dumps(ask(command)), command
        for note in sorted((app / "blocked").iterdir())[1:]:
            note.unlink()
        [note] = (app / "blocked").iterdir()
        kept = json.loads(note.read_text())
        self.assertEqual((note.suffix, kept["tool"], set(kept)), (".json", "claude-code", {"tool", "at"}))
        assert "deny" in json.dumps(ask(f"rm '{note}'")) and "deny" in json.dumps(ask(f"mv '{app}' elsewhere"))
        with patch.object(everywhere, "MOST_NOTES", 1):
            assert "deny" in json.dumps(ask("rm -rf src"))
        assert not (app / "presence.db").exists()

    def test_an_ai_cannot_remove_the_app_that_does_the_checking(self):
        self.client.vault.close()
        app = self.home / "Applications/XOVA.app"
        (app / "python").mkdir(parents=True)
        with patch.object(sys, "prefix", str(app / "python")):
            for command in (f"mv '{app}' ~/.Trash/", "python3 -I /x/this_computer.py remove --save-to y", "/x/this_computer.py start-over", f"mv '{app.parent}' other",
                            f"cp /dev/null '{app}/python/bin/python3'", f"mv '{app}/python/bin' /tmp/x", f"echo x > '{str(app).upper()}/python/x'"):
                assert self.blocked(command), command
            for command in ("python3 /x/this_computer.py state", "python3 -m pytest tests/test_this_computer.py", "mv notes.txt old.txt"):
                assert not self.blocked(command), command

    def test_the_work_folders_own_check_is_the_only_record_there(self):
        self.client.vault.put("tools", ["claude-code"])
        self.client.vault.close()
        assert self.blocked("rm -rf src", folder=self.work)
        self.assertEqual(self.reported(), [])

    def test_it_still_blocks_when_the_registry_and_the_records_are_away(self):
        self.client.vault.close()
        with patch("xova_scan.presence.vault.Vault", side_effect=OSError("away")):
            assert self.blocked("rm -rf src")

    def test_a_message_xova_cannot_read_does_not_stop_the_computer(self):
        self.client.vault.close()
        for raw in (b"not json", b"", b"[]", b"{}", b"\xff"):
            self.assertEqual(self.program(raw), {}, raw)

    def test_cursor_without_an_open_folder_is_checked_too(self):
        self.client.vault.close()
        data = {"conversation_id": "s", "workspace_roots": [], "hook_event_name": "beforeShellExecution", "command": "rm -rf src"}
        self.assertEqual(self.program(json.dumps(data).encode(), "cursor")["permission"], "deny")

    def test_the_real_program_blocks_with_missing_or_damaged_records(self):
        """Started as the tools start it. A fault in the records once let a deletion through."""
        self.client.vault.close()
        damaged = self.home / "damaged"
        damaged.mkdir()
        (damaged / "presence.db").write_bytes(b"not a database")
        data = {"session_id": "s", "cwd": str(self.other), "tool_name": "Bash", "tool_input": {"command": f"rm -rf '{self.home}'"}}
        for state in (self.home / "nowhere", damaged, self.client.vault.root):
            for command, blocked in ((f"rm -rf '{self.home / 'packages'}/../..'", True), ("ls -la", False)):
                data["tool_input"]["command"] = command
                done = subprocess.run([sys.executable, "-B", "-m", "xova_scan.presence.everywhere", "--state", str(state), "--tool", "claude-code"],
                                      input=json.dumps(data), capture_output=True, text=True, timeout=30, cwd=Path(everywhere.__file__).parents[2])
                self.assertEqual((done.returncode, '"deny"' in done.stdout), (0, blocked), (state, command, done.stderr[-300:]))

    def test_the_program_judges_without_the_parts_that_only_the_records_need(self):
        code = "import sys; sys.modules['cryptography'] = None; from xova_scan.presence.everywhere import main; sys.exit(main(sys.argv[1:]))"
        data = {"session_id": "s", "cwd": str(self.other), "tool_name": "Bash", "tool_input": {"command": "git push --force"}}
        done = subprocess.run([sys.executable, "-B", "-c", code, "--state", str(self.home / "nowhere"), "--tool", "codex"], input=json.dumps(data),
                              capture_output=True, text=True, timeout=30, cwd=Path(everywhere.__file__).parents[2])
        self.assertIn('"deny"', done.stdout, done.stderr[-300:])

    def test_a_block_is_written_down_before_the_registry_is_asked(self):
        self.client.vault.close()
        with patch.object(Client, "poll", side_effect=AssertionError("asked")):
            assert self.blocked("rm -rf src")
        self.assertEqual(len(self.reported()), 1)

    def command(self, *words):
        out, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
            code = cli._connect(cli.argparse.Namespace(command=words[0], everywhere=True, yes=True, tools=list(words[1:])), self.client)
        return code, json.loads(out.getvalue()), error.getvalue()

    def test_a_tool_is_listed_only_while_its_check_is_there_and_can_always_be_taken_out(self):
        with patch.object(everywhere, "works", return_value=True):
            self.command("connect", "claude-code")
            self.assertEqual(self.client.status()["whole_computer"], ["claude-code"])
            path = self.home / ".claude/settings.json"
            moved = path.rename(self.home / "dotfiles.json")
            path.symlink_to(moved)
            self.assertIn("Not protected", self.command("connect", "claude-code")[2])
        self.assertEqual(self.client.status()["whole_computer"], [])
        code, _, error = self.command("disconnect")
        assert code == 1 and "still in place" in error
        path.unlink()
        moved.rename(path)
        self.assertEqual(self.command("disconnect")[0], 0)
        assert not path.exists()

    def test_it_is_not_turned_on_when_the_check_cannot_start(self):
        with patch.object(everywhere, "works", return_value=False), self.assertRaises(ValueError):
            self.command("connect", "claude-code")
        assert not (self.home / ".claude").exists()

    def test_the_trial_before_turning_it_on_starts_the_real_program(self):
        with patch.object(everywhere, "_words", lambda vault, tool: [sys.executable, "-B", "-c", "import sys; sys.path.insert(0, sys.argv.pop(1)); from xova_scan.presence.everywhere import main; sys.exit(main())",
                                                                     str(Path(everywhere.__file__).parents[2]), "--state", str(vault.root), "--tool", tool]):
            for tool in TOOLS:
                assert everywhere.works(self.client.vault, tool), tool
        with patch.object(everywhere, "_words", lambda *_: [sys.executable, "-c", "raise SystemExit(1)"]):
            assert not everywhere.works(self.client.vault, "codex")
        self.client.vault.close()
        self.assertEqual(self.reported(), [])

    def test_slow_records_cannot_hold_the_answer(self):
        self.client.vault.close()
        stop = threading.Event()
        self.addCleanup(stop.set)
        with patch.object(everywhere, "RECORDING", .2), patch.object(everywhere, "_record", lambda *_: stop.wait(20)):
            start = time.monotonic()
            assert self.blocked("rm -rf src")
        assert time.monotonic() - start < 5

    def test_another_home_folder_is_never_written(self):
        """The same records, used under another home folder, must change nothing there."""
        self.turn_on("claude-code")
        other = self.home.parent / "somebody else"
        other.mkdir()
        with patch.dict(os.environ, {"HOME": str(other), "USERPROFILE": str(other)}):
            for action in (everywhere.refresh, everywhere.disconnect):
                with self.assertRaises(ValueError):
                    action(self.client)
            self.client.cycle()  # The rest of XOVA goes on.
        self.assertEqual(list(other.iterdir()), [])
        assert (self.home / ".claude/settings.json").exists() and self.client.vault.get("everywhere") == ["claude-code"]

    def test_a_settings_file_that_would_lose_something_is_left_alone(self):
        (self.home / ".claude").mkdir()
        path = self.home / ".claude/settings.json"
        for text in ('{"env":{"A":"1"},"env":{"B":"2"}}', '{"a":1e999}', '{"a":NaN}', "// mine\n{}"):
            path.write_text(text)
            self.assertEqual(self.turn_on("claude-code")["claude-code"]["checks"], "blocked", text)
            self.assertEqual(path.read_text(), text)

    def test_connecting_keeps_the_persons_settings_comes_back_and_leaves_nothing(self):
        mine = {"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}]}}
        (self.home / ".claude").mkdir()
        (self.home / ".claude/settings.json").write_text(json.dumps(mine))
        (self.home / ".codex").mkdir()
        (self.home / ".codex/AGENTS.md").write_text("Use tabs.\n")
        report = self.turn_on()
        assert all("blocked" not in row.values() for row in report.values()), report
        path = self.home / ".claude/settings.json"
        now = json.loads(path.read_text())
        assert now["model"] == "opus" and now["hooks"]["PreToolUse"][0] == mine["hooks"]["PreToolUse"][0]
        added = now["hooks"]["PreToolUse"][1]["hooks"][0]
        assert added["args"][2] == "xova_scan.presence.everywhere" and "onFailure" not in added and list(now["hooks"]) == ["PreToolUse"]
        assert (self.home / ".codex/AGENTS.md").read_text().startswith(connect.START)
        assert "failClosed" not in (self.home / ".cursor/hooks.json").read_text()
        path.write_text(json.dumps(mine))  # Someone takes the check out.
        self.client.cycle()
        assert "presence.everywhere" in path.read_text()
        everywhere.disconnect(self.client)
        self.assertEqual(json.loads(path.read_text()), mine)
        self.assertEqual((self.home / ".codex/AGENTS.md").read_text(), "Use tabs.\n")
        assert not any((self.home / name).exists() for name in (".claude/rules/xova.md", ".codex/hooks.json", ".cursor/hooks.json"))
        self.assertEqual(self.client.vault.get("everywhere"), [])

    def test_offboarding_takes_it_out(self):
        self.turn_on("claude-code")
        self.client._disconnect()
        assert not (self.home / ".claude/settings.json").exists() and not (self.home / ".claude/rules/xova.md").exists()

    def test_an_observing_policy_has_no_check(self):
        self.turn_on("claude-code")
        self.registry.policy.update(mode="observe")
        self.registry.version += 1
        self.client.poll()
        everywhere.refresh(self.client)
        assert not (self.home / ".claude/settings.json").exists()
