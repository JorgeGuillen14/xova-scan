"""Filesystem effects, durable outcomes and review binding at the named gateway and hook."""

import contextlib
import io
import json
import os
from pathlib import Path
from unittest.mock import patch

from xova_scan.presence import hook, services, wire
from xova_scan.presence.gateway import Gateway, verify_change
from xova_scan.presence.scope import MAX_FILE, Scope, classify, root_info
from support import PresenceCase

NAME = "example-file.txt"
BEFORE = "Approved initial revision, synthetic only"
AFTER = "Changed local content, never uploaded"


class GatewayTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.target = self.work / NAME
        self.target.write_text(BEFORE)
        self.admit()

    def decide(self, pending, decision="approved"):
        key = pending["request"]
        row = self.registry.requests[key]
        self.assertEqual(row[0], "pending")
        self.registry.requests[key] = (decision, row[1])

    def test_actual_read_create_block_and_trial_without_disclosing_work_data(self):
        assert self.gateway.dispatch("read", NAME)["text"] == BEFORE
        assert self.gateway.dispatch("create", NAME, AFTER)["status"] == "blocked"
        assert self.gateway.dispatch("delete", NAME)["status"] == "blocked"
        assert self.target.read_text() == BEFORE
        second = self.work / "new.txt"
        assert self.gateway.dispatch("create", "new.txt", AFTER)["status"] == "executed"
        assert second.read_text() == AFTER
        assert self.gateway.trial()["result"] == "passed"
        self.assertEqual(set(self.work.iterdir()), {self.target, second})
        self.assertEqual(self.registry.events[-1]["type"], "test")
        actions = [event["payload"] for event in self.registry.events if event["type"] == "action"]
        assert [a["action"] for a in actions if a.get("trial")] == ["read", "delete"]
        assert all(a["trial"] == "work-boundary-v1" for a in actions[-2:])
        assert not any("trial" in a for a in actions[:-2])
        seen = json.dumps(self.registry.calls, ensure_ascii=False)
        for secret in (NAME, BEFORE, AFTER, "new.txt", str(self.work), "test-session"):
            self.assertNotIn(secret, seen)

    def test_interruption_does_not_turn_a_trial_read_into_work(self):
        dispatch = self.gateway.dispatch

        def interrupt(action, *args, **kwargs):
            if action == "delete":
                raise RuntimeError("trial interrupted")
            return dispatch(action, *args, **kwargs)

        with patch.object(self.gateway, "dispatch", interrupt), self.assertRaisesRegex(RuntimeError, "interrupted"):
            self.gateway.trial()
        self.client.drain()
        record = self.registry.events[-1]
        self.assertEqual(record["type"], "action")
        self.assertEqual(record["payload"]["trial"], "work-boundary-v1")
        self.assertEqual(record["payload"]["action"], "read")
        self.assertEqual(set(self.work.iterdir()), {self.target})
        self.gateway.dispatch("read", NAME)
        self.client.drain()
        self.assertNotIn("trial", self.registry.events[-1]["payload"])

    def test_human_decision_is_bound_to_revision_content_session_and_action(self):
        pending = self.gateway.dispatch("edit", NAME, AFTER)
        self.assertEqual(pending["status"], "pending")
        self.decide(pending)
        assert self.gateway.dispatch("edit", NAME, AFTER + "!")["status"] == "pending"
        other = Gateway(self.client, session="different-session")
        assert other.dispatch("edit", NAME, AFTER)["status"] == "pending"
        assert self.target.read_text() == BEFORE
        self.target.write_text("User edited independently")
        revised = self.gateway.dispatch("edit", NAME, AFTER)
        assert revised["request"] != pending["request"] and revised["status"] == "pending"
        assert self.target.read_text() == "User edited independently"
        self.decide(revised)
        assert self.gateway.dispatch("edit", NAME, AFTER)["status"] == "executed"
        assert self.target.read_text() == AFTER
        assert self.gateway.dispatch("edit", NAME, AFTER)["status"] == "pending"
        self.client.drain()
        self.assertEqual(sum(e["payload"]["decision"] == "permit" for e in self.registry.events), 1)
        self.assertNotIn(NAME, json.dumps(self.registry.calls))

    def test_local_comparison_verifies_the_exact_change_without_redemption_or_upload(self):
        for tool in ("xova-cli", "xova-mcp"):
            gateway = Gateway(self.client, tool=tool)
            item = gateway.dispatch("edit", NAME, AFTER)
            request = item["request"]
            original = len(self.registry.calls)
            from xova_scan.presence.desktop import request_lines
            local = request_lines(self.client.status())
            assert request in local and item["request_hash"] in local and NAME in local and AFTER not in local
            checked = verify_change(self.client, request, NAME, AFTER)
            assert checked["matches"] and checked["request_hash"] == item["request_hash"]
            assert checked["tool"] == tool
            for name, text in ((NAME, BEFORE), (NAME, AFTER + "\n"), ("other.txt", AFTER)):
                with self.assertRaises(wire.Refusal):
                    verify_change(self.client, request, name, text)
            self.target.write_text("another revision")
            with self.assertRaises(wire.Refusal):
                verify_change(self.client, request, NAME, AFTER)
            self.target.write_text(BEFORE)
            assert all(kind == "poll" for kind, _ in self.registry.calls[original:])
            assert self.registry.requests[request][0] == "pending"
            for secret in (NAME, AFTER, BEFORE):
                assert secret not in json.dumps([self.registry.calls, checked])

    def test_stale_or_suspended_request_cannot_be_compared_or_retain_a_local_path(self):
        item = self.gateway.dispatch("edit", NAME, AFTER)
        self.registry.state = "suspended"
        with self.assertRaises(wire.Refusal):
            verify_change(self.client, item["request"], NAME, AFTER)
        assert not self.vault.get("approvals") and self.target.read_text() == BEFORE

    def test_an_authorized_cli_resume_does_not_cross_into_mcp(self):
        request = self.gateway.dispatch("edit", NAME, AFTER)
        self.decide(request)
        token = request["request"]
        other = Gateway(self.client, tool="xova-mcp")
        assert other.dispatch("edit", NAME, AFTER, resume=token)["status"] == "blocked"
        assert Gateway(self.client).dispatch("edit", NAME, AFTER, resume=token)["status"] == "executed"
        assert self.target.read_text() == AFTER
        assert Gateway(self.client).dispatch("edit", NAME, AFTER, resume=token)["status"] == "blocked"

    def test_an_interrupted_redemption_does_not_execute_or_replay_a_permit(self):
        request = self.gateway.dispatch("edit", NAME, AFTER)
        self.decide(request)
        self.registry.drop_after = "redeem"
        blocked = self.gateway.dispatch("edit", NAME, AFTER)
        assert blocked["status"] == "blocked"
        assert self.gateway.dispatch("edit", NAME, AFTER)["status"] == "blocked"
        assert self.target.read_text() == BEFORE
        assert sum(k == "redeem" for k, _ in self.registry.calls) == 1

    def test_suspension_or_rejection_wins_over_a_pending_approval(self):
        pending = self.gateway.dispatch("edit", NAME, AFTER)
        self.decide(pending, "rejected")
        assert self.gateway.dispatch("edit", NAME, AFTER)["reason"] == "rejected"
        pending = self.gateway.dispatch("edit", NAME, AFTER)
        self.decide(pending)
        self.registry.state = "suspended"
        assert self.gateway.dispatch("edit", NAME, AFTER)["reason"] == "suspended"
        assert self.target.read_text() == BEFORE
        self.registry.offline = True
        assert self.gateway.dispatch("read", NAME)["status"] == "blocked"

    def test_clock_or_signature_failure_cannot_fall_back_to_offline_access(self):
        self.registry.version += 1
        self.registry.policy.update(offline_read=True)
        self.client.poll()
        self.registry.offline = True
        assert self.gateway.dispatch("read", NAME)["text"] == BEFORE
        assert self.gateway.dispatch("edit", NAME, AFTER)["status"] == "blocked"
        assert self.gateway.dispatch("create", "another.txt", AFTER)["status"] == "blocked"
        assert not (self.work / "another.txt").exists()
        with patch("xova_scan.presence.client.now", return_value=self.vault.get("last_contact") - 500):
            assert self.gateway.dispatch("read", NAME)["reason"] == "expired"
        self.registry.offline = False
        self.registry.key = wire.Ed25519PrivateKey.generate()
        assert self.gateway.dispatch("read", NAME)["status"] == "blocked"
        self.registry.offline = True
        assert self.gateway.dispatch("read", NAME)["status"] == "blocked"

    def test_observation_mode_makes_no_file_effect(self):
        self.registry.version += 1
        self.registry.policy["mode"] = "observe"
        assert self.gateway.dispatch("read", NAME)["status"] == "blocked"
        assert self.gateway.dispatch("create", "new.txt", AFTER)["reason"] == "pilot_boundary"
        assert not (self.work / "new.txt").exists()

    def test_interruption_leaves_an_explicit_started_outcome(self):
        with patch.object(self.gateway, "_effect", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.gateway.dispatch("create", "new.txt", AFTER)
        assert self.vault.head()["payload"]["outcome"] == "started"
        assert not (self.work / "new.txt").exists()
        self.client.drain()
        assert self.registry.events[0]["payload"]["outcome"] == "started"

    def test_report_delivery_is_durable_without_redundant_cursor_requests(self):
        self.registry.calls.clear()
        assert self.gateway.dispatch("create", "new.txt", AFTER)["status"] == "executed"
        self.client.flush_current()
        assert [kind for kind, _ in self.registry.calls] == ["poll", "event"]
        assert self.vault.head() is None

    def test_full_queue_refuses_effects_and_reports_loss_after_restart(self):
        with patch("xova_scan.presence.vault.MAX_EVENTS", 1):
            assert self.gateway.dispatch("create", "new.txt", AFTER)["reason"] == "queue_full"
        assert not (self.work / "new.txt").exists()
        self.client.drain()
        self.client.drain()
        self.assertEqual(self.registry.events[-1]["payload"], {"count": 1, "reason": "queue_full"})

    def test_edit_rechecks_revision_after_review_and_cleans_temporary_writes(self):
        outcome = self.gateway.dispatch("edit", NAME, AFTER)
        self.decide(outcome)
        effect = self.gateway._effect

        def race(*args):
            self.target.write_text("New concurrent revision")
            return effect(*args)

        with patch.object(self.gateway, "_effect", side_effect=race):
            result = self.gateway.dispatch("edit", NAME, AFTER)
        assert result["status"] == "failed" and self.target.read_text() == "New concurrent revision"
        assert list(self.work.iterdir()) == [self.target]

    def test_restricted_unknown_and_unstable_work_files(self):
        for path in ("../other.txt", "d/../../other.md", "//share/f.py", "/etc/passwd", "file.exe", "file:alt.txt",
                     "CON.txt", r"dir\file.py", ".claude/settings.json", "a//b.txt", "a/./b.txt", "secret.txt",
                     "my-credential.txt", "Private/thing.txt", "x/KEYS.json", "sub/d./x.txt", "a." * 300 + ".txt"):
            with self.subTest(path=path):
                self.assertIn(classify(path), ("restricted", "outside"))
                self.assertEqual(self.gateway.dispatch("create", path, AFTER)["status"], "blocked")
        with self.assertRaises(ValueError):
            self.gateway.dispatch("create", "bad.txt", "\x00")
        self.target.write_bytes(b"\x00\xff")
        assert self.gateway.dispatch("read", NAME)["status"] == "failed"
        self.target.write_bytes(b"a" * (MAX_FILE + 1))
        assert self.gateway.dispatch("read", NAME)["status"] == "failed"

    def test_linked_files_and_folders_and_replaced_work_root_are_refused(self):
        other = self.base / "outside"
        other.mkdir()
        victim = other / "personal.txt"
        victim.write_text("Outside data")
        try:
            os.symlink(other, self.work / "linked", target_is_directory=True)
            os.symlink(victim, self.work / "direct.txt")
        except OSError:
            if os.name != "nt":
                raise
        os.link(victim, self.work / "hard.txt")
        for path in ("linked/personal.txt", "direct.txt", "hard.txt"):
            assert self.gateway.dispatch("read", path)["status"] == "blocked"
        assert self.gateway.dispatch("create", "linked/new.txt", AFTER)["status"] == "blocked"
        assert not (other / "new.txt").exists()
        self.work.rename(self.base / "previous")
        self.work.mkdir()
        self.target.write_text("Unapproved location")
        with self.assertRaises(ValueError):
            Scope(self.vault.get("scope"))
        assert self.gateway.dispatch("read", NAME)["status"] == "blocked"
        for root in (self.state, self.base, Path.home()):
            with self.assertRaises(ValueError):
                root_info(root, self.state)


class HookTests(PresenceCase):
    def setUp(self):
        super().setUp()
        (self.work / NAME).write_text(BEFORE)
        self.admit()

    def ask(self, name, args, **kw):
        event = {"session_id": "private-session-id", "cwd": str(self.work), "hook_event_name": "PreToolUse",
                 "tool_name": name, "tool_input": args, **kw}
        with patch.object(hook, "Client", return_value=self.client):
            return hook.evaluate(self.vault, json.dumps(event).encode())

    def test_command_and_handoff_are_different_from_an_executed_file_operation(self):
        assert not self.ask("Read", {"file_path": NAME})
        blocked = self.ask("Bash", {"command": "private-command-do-not-report"})
        assert blocked["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert self.ask("Write", {"file_path": NAME, "content": AFTER})["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert self.ask("UnexpectedTool", {})["hookSpecificOutput"]["permissionDecision"] == "deny"
        self.client.drain()
        seen = [e["payload"] for e in self.registry.events]
        assert seen[0]["outcome"] == "handed_off" and seen[1]["outcome"] == "blocked"
        assert seen[2]["decision"] == "approval" and seen[2]["action"] == "edit"
        assert (self.work / NAME).read_text() == BEFORE
        assert not any(e["outcome"] == "executed" for e in seen)
        for word in ("private-session-id", "private-command", NAME, AFTER):
            self.assertNotIn(word, json.dumps(self.registry.calls))

    def test_invalid_hook_input_fails_closed_including_duplicate_properties(self):
        for payload in (b"{", b"{}", b'{"session_id":1,"session_id":2}', b"x" * 262145):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                assert hook.run(self.state, False, io.BytesIO(payload)) == 0
            assert json.loads(output.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"
        with self.assertRaises(wire.Refusal):
            self.ask("Read", {"file_path": NAME}, cwd=str(self.base))

    def test_generated_guard_uses_independent_gateway_and_explicit_block_on_failure(self):
        result = services.integration_settings(self.state, guard=True)
        group = result["claude_settings_local"]["hooks"]["PreToolUse"][0]
        adapter = group["hooks"][0]
        self.assertEqual(adapter["args"][:3], ["-I", "-m", "xova_scan.presence.cli"])
        self.assertEqual(adapter["onFailure"], "block")
        self.assertEqual(adapter["args"][-1], "hook")
        self.assertEqual(result["mcp_local"]["args"][:3], ["-I", "-m", "xova_scan.presence.mcp"])
        self.assertFalse(self.ask("mcp__xova__xova_read_file", {"path": NAME}))
        self.assertTrue(self.ask("mcp__other__xova_read_file", {"path": NAME}))
