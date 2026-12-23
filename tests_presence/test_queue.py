"""A broken local outbox cannot silently acknowledge coverage, allow work, or defeat revocation."""

from unittest.mock import patch

from support import PresenceCase
from xova_scan.presence import desktop, transport, wire
from xova_scan.presence.vault import Vault


class QueueTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.admit()

    def queue(self, count=3):
        with self.vault.transaction():
            for _ in range(count):
                self.client.event("loss", {"count": 1, "reason": "unavailable"})

    def test_damage_disables_work_without_advancing_or_leaking_a_report(self):
        self.queue()
        for change in ("DELETE FROM queue WHERE seq=2",
                       "DELETE FROM queue",
                       "UPDATE queue SET seq=4 WHERE seq=1",
                       "UPDATE queue SET at=at+1 WHERE seq=3",
                       "UPDATE queue SET event=(SELECT event FROM queue WHERE seq=2) WHERE seq=3",
                       "UPDATE queue SET event=zeroblob(65) WHERE seq=2",
                       "DELETE FROM state WHERE name='sequence'",
                       "UPDATE state SET value=zeroblob(50) WHERE name='sequence'"):
            with self.subTest(change=change):
                initial = self.vault.db.execute("SELECT * FROM queue").fetchall()
                control = self.vault.db.execute("SELECT * FROM state WHERE name='sequence'").fetchone()
                self.vault.db.execute(change)
                try:
                    result = self.gateway.dispatch("create", "new.txt", "work")
                    self.assertEqual(result["status"], "blocked")
                    self.assertEqual(result["reason"], "queue_inconsistent")
                    self.assertFalse((self.work / "new.txt").exists())
                    self.assertEqual(self.registry.calls[-1][1]["body"]["policy"], 0)
                    with self.assertRaises(wire.Refusal):
                        self.client.drain()
                    self.assertEqual(self.registry.events, [])
                    status = self.client.status()
                    self.assertIsNone(status["queued"])
                    self.assertTrue(status["queue_needs_attention"])
                    self.assertIn("Contact IT", " ".join(desktop.lines(status)))
                finally:
                    self.vault.db.execute("DELETE FROM queue")
                    self.vault.db.executemany("INSERT INTO queue VALUES(?,?,?)", initial)
                    self.vault.db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", control)
        self.client.drain()
        self.assertFalse(self.client.status()["queue_needs_attention"])
        self.assertEqual(self.registry.calls[-1][1]["kind"], "event")
        self.assertEqual([e["seq"] for e in self.registry.events[:3]], [1, 2, 3])
        self.client.poll()
        self.assertEqual(self.registry.calls[-1][1]["body"]["policy"], self.registry.version)

    def test_delivery_requires_the_original_action_not_a_replacement_or_unrelated_receipt(self):
        first = self.gateway.dispatch("create", "one.md", "test")
        self.registry.decline = 400
        self.assertEqual(self.client.deliver_result(first)["delivery"], "unconfirmed")
        self.assertEqual(self.registry.events[-1]["payload"]["reason"], "refused")
        self.assertIsNone(self.vault.head())
        second = self.gateway.dispatch("create", "two.md", "test")
        self.vault.put("loss_count", 1)
        self.assertEqual(self.client.deliver_result(second)["delivery"], "accepted")
        self.assertNotEqual(self.vault.get("confirmed_hash"), second["event"])
        third = self.gateway.dispatch("create", "three.md", "test")
        self.registry.drop_after = "event"
        self.assertEqual(self.client.deliver_result(third)["delivery"], "pending")
        self.client.drain()
        self.assertEqual(self.vault.get("confirmed_hash"), third["event"])
        self.queue(10)
        last = self.gateway.dispatch("create", "four.md", "test")
        self.assertEqual(self.client.deliver_result(last)["delivery"], "pending")
        self.client.drain()
        self.assertEqual(self.vault.get("confirmed_hash"), last["event"])

    def test_offline_policy_never_wins_over_a_missing_report(self):
        self.registry.version += 1
        self.registry.policy["offline_read"] = True
        self.client.poll()
        (self.work / "example.md").write_text("test work")
        self.queue(1)
        self.vault.db.execute("DELETE FROM queue")
        self.registry.offline = True
        result = self.gateway.dispatch("read", "example.md")
        self.assertEqual(result["reason"], "queue_inconsistent")
        self.assertNotIn("text", result)
        self.assertRaises(wire.Refusal, self.client.retire)

    def test_terminal_authority_takes_effect_despite_missing_old_acknowledgment(self):
        self.queue(1)
        self.registry.drop_after = "event"
        with self.assertRaises(transport.Disconnected):
            self.client.drain()
        self.vault.db.execute("DELETE FROM queue")
        self.registry.state = "revoked"
        self.client.poll()
        with Vault(self.state) as saved:
            self.assertIsNone(saved.get("private"))
            self.assertIsNone(saved.get("bundle"))
            self.assertEqual(saved.get("state"), "revoked")
            self.assertTrue(saved.get("delivery_conflict"))
            self.assertRaises(wire.Refusal, saved.replace_enrollment)
        self.assertIsNone(self.vault.get("confirmed"))
        self.assertTrue(self.client.status()["queue_needs_attention"])

    def test_terminal_revocation_wins_over_a_broken_local_counter(self):
        self.queue()
        self.client.drain()
        self.vault.db.execute("UPDATE state SET value=zeroblob(80) WHERE name='confirmed'")
        self.registry.state = "revoked"
        self.client.poll()
        self.assertTrue(self.vault.get("delivery_conflict"))
        self.assertIsNone(self.vault.get("private"))
        self.assertIsNone(self.vault.get("bundle"))
        self.assertRaises(wire.Refusal, self.vault.replace_enrollment)

    def test_unreported_losses_survive_terminal_change_or_deliver_before_retirement(self):
        with patch("xova_scan.presence.vault.MAX_EVENTS", 1):
            self.assertEqual(self.gateway.dispatch("create", "new.md", "test")["reason"], "queue_full")
        self.assertEqual(self.client.status()["unreported_losses"], 1)
        self.assertRaises(wire.Refusal, self.client.retire)
        self.assertRaises(wire.Refusal, self.client.rotate)
        self.client.drain()
        self.assertEqual(self.registry.events[0]["payload"], {"count": 1, "reason": "queue_full"})
        self.assertEqual(self.client.status()["unreported_losses"], 0)
        self.queue(2)
        self.vault.put("loss_count", 7)
        self.registry.state = "revoked"
        self.client.poll()
        self.vault.replace_enrollment()
        self.assertEqual(self.vault.archive_usage()[0], 3)
        row = self.vault.db.execute("SELECT * FROM archive ORDER BY rowid DESC LIMIT 1").fetchone()
        loss = self.vault.unseal("archive:" + row["id"], row["sealed"])
        self.assertEqual(loss["device"], self.registry.identity["device"])
        self.assertEqual(loss["event"]["payload"], {"reason": "queue_full", "count": 7})
        self.assertNotIn("seq", loss["event"])
        self.assertEqual(tuple(self.vault.pending()), (0, 0))
