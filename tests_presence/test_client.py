"""An accepted event survives a lost acknowledgement. A refused event never impersonates a success."""

import json
import os
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

from xova_scan.presence import client, transport, wire
from xova_scan.presence.vault import Vault, now
from support import PresenceCase, Registry


class ConnectionTests(unittest.TestCase):
    def test_tls_validates_hosts_and_respects_private_ca_settings(self):
        import ssl
        from types import SimpleNamespace
        from xova_scan.presence import tls
        context = tls.client_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        with patch.object(tls, "sys", SimpleNamespace(platform="darwin")), patch.dict(
                os.environ, {"SSL_CERT_FILE": "/missing-private-root"}):
            self.assertIsNone(tls.macos_ca_bundle())

    def test_file_trust_reload_has_a_hard_expiry_and_rechecks_replaced_roots(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from xova_scan.presence import tls
        with TemporaryDirectory() as folder, patch.dict(os.environ), patch.object(tls, "_cached", None):
            for name in ("SSL_CERT_DIR", "SSLKEYLOGFILE"):
                os.environ.pop(name, None)
            path = Path(folder) / "roots.pem"
            path.write_text("first")
            os.environ["SSL_CERT_FILE"] = str(path)
            with patch.object(tls.ssl, "create_default_context", side_effect=lambda **options: object()) as create:
                original = tls.transport_context()
                self.assertIs(tls.transport_context(), original)
                create.assert_called_once_with(cafile=str(path))
                before = path.stat()
                other = path.with_name("replaced")
                other.write_text("other")
                os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns))
                other.replace(path)
                replaced = tls.transport_context()
                self.assertIsNot(original, replaced)
                with patch.object(tls.time, "monotonic", return_value=tls.time.monotonic() + 31):
                    self.assertIsNot(tls.transport_context(), replaced)
                os.environ["SSL_CERT_DIR"] = folder
                self.assertIsNot(tls.transport_context(), tls.transport_context())
                del os.environ["SSL_CERT_DIR"]
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    tls.transport_context()

    def test_https_or_numeric_loopback_only(self):
        for address in ("https://registry.example.invalid", "http://127.0.0.1:8000", "http://[::1]/"):
            transport.origin(address)
        for address in ("http://registry.example.invalid", "http://localhost", "http://127.0.0.1.attacker.invalid",
                        "https://example.invalid\\other", "https://user:pass@example.invalid",
                        "https://a.invalid/query", "https://x.invalid:0", "https://x.invalid:65536", "file:///tmp",
                        "https://x.invalid?x=1", "https://x.invalid#fragment", "https://x.invalid\n"):
            with self.subTest(origin=address), self.assertRaises(ValueError):
                transport.origin(address)

    def test_invitation_format_and_scope_are_strict(self):
        registry = Registry()
        for token, repo, kind in [(registry.token, "example/../work", "byod"),
                                  (registry.token, registry.repo, "employee"),
                                  (registry.token[:-3], registry.repo, "limited"),
                                  ("xova1.org.value.nonce", registry.repo, "managed")]:
            with self.subTest(repo=repo, kind=kind), self.assertRaises(ValueError):
                client.invitation(registry.origin, token, repo, kind)


class ClientTests(PresenceCase):
    def test_idle_handle_cannot_reuse_a_key_or_obscure_revocation(self):
        self.admit()
        self.vault.idle()
        self.assertIsNone(self.vault.secret)
        self.assertFalse(self.vault.db.in_transaction)
        with self.assertRaises(TypeError):
            self.vault.get("private")
        with Vault(self.state) as other:
            fresh = client.Client(other, request=self.registry)
            self.assertEqual(fresh.poll()["state"], "active")
            self.registry.state = "revoked"
            self.assertEqual(fresh.poll()["state"], "revoked")
            self.assertIsNone(other.get("bundle"))
            self.assertIsNone(other.get("private"))

    def test_identical_poll_can_skip_writes_but_must_verify_every_reply(self):
        with patch("xova_scan.presence.client.now", return_value=now()), patch("support.now", return_value=now()):
            self.admit()
            before = self.vault.db.total_changes
            self.client.poll()
            self.assertEqual(self.vault.db.total_changes, before)
            self.registry.state = "suspended"
            self.client.poll()
            self.assertGreater(self.vault.db.total_changes, before)
            self.assertIsNone(self.vault.get("bundle"))

    def test_enrollment_is_pending_private_and_restartable(self):
        self.prepare()
        self.registry.drop_after = "enroll"
        with self.assertRaises(transport.Disconnected):
            self.client.enroll()
        status = self.client.status()
        assert status["state"] == "enrolling"
        assert self.registry.token not in json.dumps(status)
        raw = self.vault.path.read_bytes()
        for item in (self.registry.token, str(self.work), self.registry.repo, self.vault.get("private")):
            assert item.encode() not in raw
        with Vault(self.state) as vault:
            peer = client.Client(vault, request=self.registry)
            assert peer.enroll()["state"] == "pending"
            assert not vault.get("claim")
            with self.assertRaises(wire.Refusal):
                peer.cached()
            with self.assertRaises(wire.Refusal):
                vault.replace_enrollment()
        with self.assertRaises(wire.Refusal):
            self.prepare()

    def test_no_silent_activation(self):
        self.prepare()
        self.registry.state = "active"
        with self.assertRaises(wire.Refusal):
            self.client.enroll()
        assert self.vault.get("identity") is None

    def test_server_replies_are_bound_to_identity_challenge_time_and_cursor(self):
        self.admit()
        for key, value in (("now", now() - 500), ("now", now() + 500), ("device", "other"),
                           ("agent", "other"), ("class", "managed"), ("challenge", "f" * 64),
                           ("seq", 500), ("last_hash", "e" * 64), ("state", "registered")):
            with self.subTest(key=key, value=value):
                self.registry.reply_override = lambda obj: obj.update({key: value})
                with self.assertRaises(wire.Refusal):
                    self.client.poll()
                self.assertIsNone(self.vault.get("bundle"))
                self.registry.reply_override = None
                self.client.poll()
        original = self.registry.key
        self.registry.key = wire.Ed25519PrivateKey.generate()
        with self.assertRaises(wire.Refusal):
            self.client.poll()
        assert self.vault.get("error") == "verification_failed"
        self.registry.key = original
        assert self.client.poll()["state"] == "active"

    def test_verified_cache_rejects_tampering_and_clock_rollback(self):
        self.admit()
        saved = self.vault.get("bundle")
        issued = saved["message"]["issued"]
        with patch.object(client, "now", return_value=issued + 3600), self.assertRaises(wire.Refusal):
            self.client.cached()
        with patch.object(client, "now", return_value=issued - 5), self.assertRaises(wire.Refusal):
            self.client.cached()
        saved["message"]["expires"] += 1
        self.vault.put("bundle", saved)
        with self.assertRaises(wire.Refusal):
            self.client.cached()
        self.client.poll()
        self.vault.db.execute("UPDATE state SET value=zeroblob(64) WHERE name='bundle'")
        with self.assertRaises(InvalidTag):
            self.client.cached()

    def test_signed_inconsistent_decision_tables_are_refused(self):
        self.admit()
        for transform in (
            lambda b: b.update(owner="other"),
            lambda b: b["policy"]["rules"].update(create="deny"),
            lambda b: b["policy"].update(offline_read=True),
            lambda b: b["policy"].update(suspend_on_bypass=True),
            lambda b: b["policy"]["rules"].update(edit="allow"),
            lambda b: b["policy"].update(arbitrary=True),
            lambda b: b["matrix"]["online"]["work"]["create"].update(decision="deny"),
            lambda b: b["matrix"]["online"]["work"]["read"].update(reason="inconsistent"),
            lambda b: b["matrix"]["offline"]["work"]["create"].update(decision="allow"),
            lambda b: b["matrix"]["online"]["restricted"]["read"].update(decision="allow"),
            lambda b: b["matrix"]["online"].pop("outside"),
            lambda b: b.update(review_due=b["issued"] + 60),
            lambda b: b.update(expires=b["issued"]),
            lambda b: b.update(version=True),
        ):
            with self.subTest(line=transform.__code__.co_firstlineno):
                self.registry.bundle_override = transform
                with self.assertRaises(wire.Refusal):
                    client._validate_bundle(self.registry.pin, self.registry.bundle(now()), self.client.identity, 0, at=now())
        self.registry.bundle_override = None
        self.registry.policy["name"] = "Changed in place"
        with self.assertRaises(wire.Refusal):
            self.client.poll()
        self.registry.version = 2
        self.client.poll()
        self.registry.version = 1
        with self.assertRaises(wire.Refusal):
            self.client.poll()

    def test_offline_retry_reconciles_durable_head_and_never_resends_after_acceptance(self):
        self.admit()
        with self.vault.transaction():
            for n in range(3):
                self.client.event("loss", {"count": n + 1, "reason": "unavailable"})
        self.registry.offline = True
        with self.assertRaises(transport.Disconnected):
            self.client.drain()
        self.registry.offline = False
        self.registry.drop_after = "event"
        with self.assertRaises(transport.Disconnected):
            self.client.drain()
        self.assertEqual(len(self.registry.events), 1)
        self.assertEqual(self.vault.head()["seq"], 1)
        with Vault(self.state) as vault:
            peer = client.Client(vault, request=self.registry)
            peer.drain()
            self.assertEqual([e["seq"] for e in self.registry.events], [1, 2, 3])
            self.assertIsNone(vault.head())
            self.assertEqual(vault.get("confirmed"), 3)
            self.assertEqual(vault.get("confirmed_hash"), wire.digest(self.registry.events[-1]))

    def test_expiry_schema_refusal_and_quota_leave_explicit_gap_records(self):
        self.admit()
        with self.vault.transaction():
            self.client.event("action", {"name": "expired private metadata"}, at=now() - client.MAX_AGE - 1)
        self.client.drain()
        with self.vault.transaction():
            self.client.event("action", {"name": "rejected private metadata"})
            self.vault.put("loss_count", 12)
        self.registry.decline = 400
        self.client.drain()
        self.client.drain()
        self.assertEqual([e["payload"]["reason"] for e in self.registry.events], ["expired", "refused", "queue_full"])
        self.assertEqual(self.registry.events[-1]["payload"]["count"], 12)
        self.assertEqual(self.vault.get("archived"), 1)
        self.assertNotIn(b"private metadata", self.vault.path.read_bytes())
        self.assertEqual(self.vault.pending()[0], 0)

    def test_an_expiring_loss_notice_keeps_the_original_count_and_cause(self):
        self.admit()
        original = {"count": 17, "reason": "queue_full"}
        with self.vault.transaction():
            self.client.event("loss", original, at=now() - 2 * client.MAX_AGE)
        self.client.drain()
        self.assertEqual(len(self.registry.events), 1)
        notice = self.registry.events[0]
        self.assertEqual(notice["payload"], original)
        self.assertEqual(notice["seq"], 1)
        self.assertGreater(notice["observed"], now() - 300)
        self.assertEqual(self.vault.check_queue(), 0)

    def test_no_cursor_jump_on_ambiguous_evidence(self):
        self.admit()
        with self.vault.transaction():
            self.client.event("loss", {"count": 1, "reason": "unavailable"})
        self.registry.drop_after = "event"
        with self.assertRaises(transport.Disconnected):
            self.client.drain()
        self.registry.events[0]["payload"]["count"] = 2
        with self.assertRaises(wire.Refusal):
            self.client.poll()
        self.assertEqual(self.vault.head()["seq"], 1)
        self.assertIsNone(self.vault.get("confirmed"))

    def test_interrupted_rotation_can_resume_using_only_the_confirmed_key(self):
        self.admit()
        original = self.vault.get("private")
        self.registry.drop_after = "rotate"
        with self.assertRaises(transport.Disconnected):
            self.client.rotate()
        self.assertEqual(self.vault.get("private"), original)
        with Vault(self.state) as vault:
            new = vault.get("next_private")
            peer = client.Client(vault, request=self.registry)
            peer.poll()
            self.assertEqual(vault.get("private"), new)
            self.assertIsNone(vault.get("next_private"))
            self.assertNotEqual(original, new)
            peer.rotate()
            self.assertNotEqual(vault.get("private"), new)

    def test_suspend_revoke_and_reenroll_keep_only_local_encrypted_archives(self):
        self.admit()
        self.registry.state = "suspended"
        self.client.poll()
        self.assertIsNone(self.vault.get("bundle"))
        with self.assertRaises(wire.Refusal):
            self.vault.replace_enrollment()
        with self.vault.transaction():
            self.client.event("action", {"target": "redacted-on-the-wire"})
        self.registry.state = "revoked"
        self.client.poll()
        self.assertFalse(self.client.cycle())
        for key in ("private", "next_private", "scope", "bundle"):
            self.assertIsNone(self.vault.get(key))
        self.vault.replace_enrollment()
        self.assertEqual(self.vault.get("archived"), 1)
        self.assertIsNone(self.vault.head())
        self.assertNotIn(b"redacted-on-the-wire", self.vault.path.read_bytes())
        self.prepare()
        self.assertIsNone(self.vault.get("identity"))

    def test_unlinked_journal_is_rechecked_without_accepting_a_replacement_link(self):
        import stat
        from types import SimpleNamespace
        from unittest.mock import Mock
        from xova_scan.presence.vault import safe_location
        dead = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=0, st_uid=0)
        fake = Mock()
        fake.lstat.side_effect = [dead, self.vault.path.lstat()]
        self.assertEqual(safe_location(fake, sidecar=True).st_nlink, 1)
        fake.lstat.side_effect = [dead, SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=2)]
        with self.assertRaises(wire.Refusal):
            safe_location(fake, sidecar=True)
        fake.lstat.side_effect = [dead]
        with self.assertRaises(wire.Refusal):
            safe_location(fake)

    def test_durable_journal_selection_and_visibility_across_restarts(self):
        from xova_scan.presence import vault
        self.assertEqual(self.vault.db.execute("PRAGMA synchronous").fetchone()[0], 2)
        expected = "wal" if vault.supports_wal() else "delete"
        self.assertEqual(self.vault.db.execute("PRAGMA journal_mode").fetchone()[0], expected)
        self.admit()
        with self.vault.transaction():
            event = self.client.event("loss", {"count": 2, "reason": "queue_full"})
        with Vault(self.state) as other:
            self.assertEqual(other.head(), event)
            self.assertEqual(other.db.execute("PRAGMA synchronous").fetchone()[0], 2)
        if expected == "wal":
            with patch.object(vault.sqlite3, "sqlite_version_info", (3, 45, 1)):
                with self.assertRaisesRegex(wire.Refusal, "patched SQLite"):
                    Vault(self.state)
        self.vault.close()
        with Vault(self.state) as restarted:
            self.assertEqual(restarted.head(), event)
            self.assertEqual(restarted.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_exclusive_lease_and_database_rollback(self):
        self.admit()
        with self.vault.exclusive(), Vault(self.state) as another:
            with self.assertRaises(wire.Refusal), another.exclusive(timeout=0):
                self.fail("Concurrent mutation must not proceed")
        with self.assertRaises(RuntimeError), self.vault.transaction():
            self.client.event("loss", {"count": 3})
            raise RuntimeError("Interrupted")
        self.assertEqual(self.vault.pending()[0], 0)

    @unittest.skipIf(os.name == "nt", "Windows requires Credential Manager")
    def test_permissive_state_directory_is_refused(self):
        self.state.chmod(0o755)
        with self.assertRaises(wire.Refusal):
            Vault(self.state)
