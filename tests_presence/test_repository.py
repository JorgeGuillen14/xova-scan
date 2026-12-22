"""Explicit local configuration check without invoking Git or exposing repository contents."""

import json
import os
from unittest.mock import patch

from xova_scan.presence import wire
from xova_scan.presence.scope import matches_github_origin, root_info
from support import PresenceCase


URL = "https://github.com/training/project.git"
TEXT = '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = ' + URL
TEXT += '\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n'


class RepositoryTests(PresenceCase):
    def setUp(self):
        super().setUp()
        (self.work / ".git").mkdir()
        self.config = self.work / ".git/config"
        self.config.write_text(TEXT)
        self.registry.identity["repository_check"] = "github_origin"

    def checked(self):
        r = self.registry
        self.client.prepare(r.origin, r.token, self.work, r.repo, self.ownership, check_github_origin=True)

    def active(self):
        self.checked()
        self.client.enroll()
        self.registry.state = "active"
        self.client.poll()

    def test_recognize_only_explicit_single_matching_origins(self):
        for value in (URL, "git@github.com:training/project", "ssh://git@github.com/Training/Project.git",
                      "https://github.com/training/project/"):
            with self.subTest(value=value):
                assert matches_github_origin(TEXT.replace(URL, value).replace("\n", "\r\n").encode(), self.registry.repo)
        for value in ("https://github.com/training/another", "https://user@github.com/training/project.git",
                      "https://github.com.example/training/project.git", "http://github.com/training/project.git",
                      "../directory", "https://github.com/training/project#note", URL + "?q=secret",
                      URL + "\n\turl = " + URL, URL + "\n\tpushurl = " + URL, URL + "\\\nxyz"):
            with self.subTest(value=value):
                assert not matches_github_origin(TEXT.replace(URL, value).encode(), self.registry.repo)
        for extra in ('[remote "other"]\n url = other', '[include]\n path = hidden',
                      '[includeIf "gitdir:foo"]\n path = other', '[url "alternate"]\n insteadOf = https:',
                      '[core]\n worktree = /elsewhere', '[extensions]\n worktreeConfig = true', TEXT):
            assert not matches_github_origin((TEXT + extra).encode(), self.registry.repo)

    def test_ambiguous_or_linked_inputs_do_not_create_enrollment(self):
        self.config.write_text("x" * 65537)
        with self.assertRaises(ValueError):
            self.checked()
        self.config.write_text(TEXT)
        original = self.work / "outside"
        self.config.rename(original)
        if os.name != "nt":
            self.config.symlink_to(original)
            with self.assertRaises(ValueError):
                self.checked()
            self.config.unlink()
            os.link(original, self.config)
            with self.assertRaises(ValueError):
                self.checked()
        assert not self.vault.get("claim") and not self.registry.calls
        with self.assertRaises(ValueError):
            self.client.prepare(self.registry.origin, self.registry.token, self.work, self.registry.repo, "limited",
                                check_github_origin=True)
        with patch("xova_scan.presence.scope.matches_github_origin", side_effect=AssertionError):
            assert "github_repo" not in root_info(self.work, self.state)
            self.prepare()

    def test_offline_read_and_online_creation_stop_on_local_configuration_drift(self):
        (self.work / "notes.txt").write_text("approved")
        self.registry.policy["offline_read"] = True
        self.active()
        assert self.client.status()["repository_check"] == "github_origin"
        assert self.registry.calls[0][1]["repository_check"] == "github_origin"
        assert self.registry.calls[-1][1]["body"]["github_origin"] == "match"
        self.registry.offline = True
        assert self.gateway.dispatch("read", "notes.txt")["text"] == "approved"
        self.config.write_text(TEXT.replace(URL, "https://example.invalid/confidential"))
        assert self.gateway.dispatch("read", "notes.txt")["status"] == "blocked"
        assert self.vault.get("bundle") is None
        assert self.client.status()["repository_alert_pending"]
        self.config.write_text(TEXT)
        self.registry.offline = False
        assert self.gateway.dispatch("create", "blocked.txt", "text")["status"] == "blocked"
        assert not (self.work / "blocked.txt").exists()
        assert self.registry.calls[-1][1]["body"]["github_origin"] == "unavailable"
        assert "confidential" not in json.dumps(self.registry.calls) and URL not in json.dumps(self.registry.calls)
        self.registry.state = "suspended"
        assert self.client.poll()["state"] == "suspended"
        assert not self.client.status()["repository_alert_pending"]
        assert self.registry.calls[-1][1]["body"]["github_origin"] == "unavailable"
        assert self.client.poll()["state"] == "suspended"
        assert self.registry.calls[-1][1]["body"]["github_origin"] == "match"

    def test_configuration_changed_during_approval_and_on_policy_downgrade(self):
        target = self.work / "review.txt"
        target.write_text("previous")
        self.active()
        attempt = self.gateway.dispatch("edit", target.name, "updated")
        record = self.registry.requests[attempt["request"]]
        self.registry.requests[attempt["request"]] = ("approved", record[1])
        previous = self.client.request

        def replace(origin, route, envelope):
            reply = previous(origin, route, envelope)
            if envelope["message"]["kind"] == "redeem":
                self.config.write_text(TEXT.replace(URL, "https://example.invalid/changed"))
            return reply
        self.client.request = replace
        assert self.gateway.dispatch("edit", target.name, "updated")["status"] == "failed"
        assert target.read_text() == "previous"
        assert self.client.status()["repository_alert_pending"]
        self.config.write_text(TEXT)
        self.registry.state = "suspended"
        self.client.poll()
        self.registry.state = "active"
        self.registry.bundle_override = lambda record: record.pop("repository_check")
        with self.assertRaises(wire.Refusal):
            self.client.poll()
        assert self.vault.get("bundle") is None

    def test_cannot_strip_requirement_from_claim_or_return_to_a_changed_folder(self):
        self.checked()
        self.config.unlink()
        with self.assertRaises(ValueError):
            self.client.enroll()
        assert not self.registry.calls
        self.config.write_text(TEXT)
        self.registry.reply_override = lambda reply: reply.pop("repository_check")
        with self.assertRaises(wire.Refusal):
            self.client.enroll()
        assert not self.vault.get("identity")
