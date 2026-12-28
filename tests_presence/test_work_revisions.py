"""Competing local writes should never become reviewed revisions or cleanup targets."""

import os
import stat
import unittest
from unittest.mock import patch

from support import PresenceCase
from xova_scan.presence import wire
from xova_scan.presence.gateway import Gateway, HOOK


class RevisionTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.admit()
        self.file = self.work / "example.txt"
        self.file.write_bytes(b"first")
        self.scope = self.client.scope

    def during_redemption(self, change):
        original = self.client.request

        def deliver(origin, route, envelope):
            result = original(origin, route, envelope)
            if envelope["message"]["kind"] == "redeem":
                change()
            return result
        self.client.request = deliver

    def approve(self, result):
        self.assertEqual(result["status"], "pending")
        identifier = result["request"]
        self.registry.requests[identifier] = ("approved", self.registry.requests[identifier][1])

    def test_approved_read_cannot_return_a_different_revision(self):
        self.registry.version += 1
        self.registry.policy["rules"]["read"] = "approval"
        self.approve(self.gateway.dispatch("read", self.file.name))
        self.during_redemption(lambda: self.file.write_bytes(b"changed-before-read"))
        changed = self.gateway.dispatch("read", self.file.name)
        self.assertEqual(changed["status"], "failed")
        self.assertNotIn("text", changed)
        next_request = self.gateway.dispatch("read", self.file.name)
        self.approve(next_request)
        self.client.request = self.registry
        self.assertEqual(self.gateway.dispatch("read", self.file.name)["text"], "changed-before-read")
        self.assertNotIn("changed-before-read", str(self.registry.calls))

    def test_hook_rechecks_approved_edit_and_create_before_handoff(self):
        guard = Gateway(self.client, tool="claude-code", point=HOOK, session="test")
        self.registry.version += 1
        self.registry.policy["rules"]["create"] = "approval"
        for action, target in (("edit", self.file), ("create", self.work / "new.txt")):
            with self.subTest(action=action):
                self.client.request = self.registry
                self.approve(guard.dispatch(action, target.name, extra=["reviewed"]))
                self.during_redemption(lambda: target.write_bytes(b"changed by another user"))
                response = guard.dispatch(action, target.name, extra=["reviewed"])
                self.assertEqual(response["status"], "blocked")
                self.assertEqual(response["reason"], "unsafe_path")
                self.assertEqual(target.read_bytes(), b"changed by another user")

    def test_changed_in_place_during_final_revision_check_is_preserved(self):
        original = self.scope._read

        def competing_edit(directory, leaf, limit, **kwargs):
            result = original(directory, leaf, limit, **kwargs)
            if os.path.basename(leaf) == self.file.name:
                self.file.write_bytes(b"competing revision")
            return result

        with patch.object(self.scope, "_read", side_effect=competing_edit), self.assertRaises(wire.Refusal):
            self.scope.write(self.file.name, "reviewed", wire.digest(b"first"))
        self.assertEqual(self.file.read_bytes(), b"competing revision")
        self.assertEqual(list(self.work.iterdir()), [self.file])

    def test_read_rechecks_directory_entry_before_returning(self):
        original = self.scope._read

        def switched(*args, **kwargs):
            body = original(*args, **kwargs)
            self.file.rename(self.work / "earlier.txt")
            self.file.write_bytes(b"replaced")
            return body

        with patch.object(self.scope, "_read", side_effect=switched), self.assertRaises(wire.Refusal):
            self.scope.read(self.file.name)

    @unittest.skipIf(os.name == "nt", "Unix permissions")
    def test_preserve_normal_permissions_and_refuse_readonly_edits(self):
        self.file.chmod(0o740)
        self.scope.write(self.file.name, "updated", wire.digest(b"first"))
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o740)
        self.file.chmod(0o440)
        with self.assertRaises(wire.Refusal):
            self.scope.write(self.file.name, "different", wire.digest(b"updated"))
        self.assertEqual(self.file.read_bytes(), b"updated")

    @unittest.skipIf(os.name == "nt", "Unix directory descriptor")
    def test_moved_parent_prevents_publish(self):
        child = self.work / "src"
        child.mkdir()
        relocated = self.base / "relocated"
        sync = os.fsync

        def move(fd):
            sync(fd)
            if not relocated.exists():
                child.rename(relocated)
                child.mkdir()

        with patch.object(os, "fsync", side_effect=move), self.assertRaises(wire.Refusal):
            self.scope.write("src/new.txt", "test data", None)
        self.assertEqual(list(child.iterdir()), [])
        self.assertEqual(list(relocated.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "Unix rename and symlink")
    def test_unrelated_file_cannot_be_chmodded_published_or_unlinked(self):
        unrelated = self.base / "independent"
        unrelated.write_bytes(b"other")
        unrelated.chmod(0o600)
        self.file.chmod(0o750)
        displaced = self.base / "displaced"
        sync = os.fsync
        links = []

        def swap(fd):
            sync(fd)
            if not displaced.exists():
                temporary, = self.work.glob(".xova-write-*")
                temporary.rename(displaced)
                temporary.symlink_to(unrelated)
                links.append(temporary)

        with patch.object(os, "fsync", side_effect=swap), self.assertRaises((wire.Refusal, OSError)):
            self.scope.write(self.file.name, "test data", wire.digest(b"first"))
        self.assertTrue(links[0].is_symlink())
        self.assertEqual(self.file.read_bytes(), b"first")
        self.assertEqual(stat.S_IMODE(unrelated.stat().st_mode), 0o600)
        self.assertEqual(unrelated.read_bytes(), b"other")
