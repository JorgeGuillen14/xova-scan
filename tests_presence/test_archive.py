"""Only an exact verified copy frees space. No copy or verification reads the active queue."""

import io
import json
import os
from contextlib import redirect_stdout
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

from support import PresenceCase
from xova_scan.presence import archive, cli, desktop, vault, wire


class ArchiveTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.admit()
        self.folder = self.base / "retained"
        self.folder.mkdir(mode=0o700)
        self.file = self.folder / "archived.sealed"
        with self.vault.transaction():
            self.vault.archive({"seq": 1, "text": "test data never visible"}, "refused")
            self.client.event("action", {"target": "pending event"})

    def command(self, command, *args):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(["--state", str(self.state), command, "--file", str(self.file), *args]), 0)
            return json.loads(output.getvalue())

    def test_copy_verify_release_and_later_check_are_distinct(self):
        head = self.vault.head()
        receipt = self.command("copy-archive")
        self.assertNotIn(b"test data never visible", self.file.read_bytes())
        self.assertNotIn(b"pending event", self.file.read_bytes())
        self.assertEqual(receipt["sha256"], wire.digest(self.file.read_bytes()))
        self.assertEqual(receipt["verified"], 1)
        self.assertEqual(receipt["released"], 0)
        args = ("--sha256", receipt["sha256"])
        self.assertEqual(self.command("verify-archive", *args), receipt)
        self.assertEqual(self.command("release-archive", *args, "--confirm")["released"], 1)
        self.assertEqual(self.vault.archive_usage(), (0, 0))
        self.assertEqual(self.command("verify-archive", *args)["verified"], 1)
        self.assertEqual(self.vault.head(), head)
        self.assertIsNone(self.vault.get("confirmed"))
        self.assertEqual(self.vault.get("last_archive_copy")["sha256"], receipt["sha256"])
        with self.assertRaises(wire.Refusal):
            archive.verify(self.vault, self.file, receipt["sha256"], release=True)

    def test_failure_to_write_or_read_back_never_releases_originals(self):
        with patch.object(os, "fsync", side_effect=OSError("disk full")), self.assertRaises(OSError):
            archive.copy(self.vault, self.file)
        self.assertEqual(self.vault.get("archived"), 1)
        with self.assertRaises(FileExistsError):
            archive.copy(self.vault, self.file)
        with patch.object(archive, "_check", side_effect=OSError()), self.assertRaises(OSError):
            archive.copy(self.vault, self.folder / "second")
        self.assertEqual(self.vault.get("archived"), 1)

    def test_counts_and_bytes_are_bounded_even_on_replacement_or_delivery(self):
        original = self.vault.head()
        with patch.object(vault, "MAX_ARCHIVED", 1):
            self.registry.decline = 400
            with self.assertRaises(wire.Refusal) as caught:
                self.client.drain()
            self.assertEqual(caught.exception.status, 507)
            self.assertEqual(self.vault.head(), original)
            self.assertEqual(self.vault.get("archived"), 1)
        with patch("xova_scan.presence.client.MAX_ARCHIVED", 1):
            self.assertIn("Contact IT", " ".join(desktop.lines(self.client.status())))
        self.registry.state = "revoked"
        self.client.poll()
        with patch.object(vault, "MAX_ARCHIVE_BYTES", self.vault.archive_usage()[1] + 1):
            with self.assertRaises(wire.Refusal):
                self.vault.replace_enrollment()
        self.assertEqual(self.vault.head(), original)
        self.assertEqual(self.vault.get("archived"), 1)
        receipt = archive.copy(self.vault, self.file)
        archive.verify(self.vault, self.file, receipt["sha256"], release=True)
        self.vault.replace_enrollment()
        self.assertEqual(self.vault.get("archived"), 1)
        self.assertIsNone(self.vault.head())
        self.assertEqual(archive.verify(self.vault, self.file, receipt["sha256"])["verified"], 1)

    def test_unchanged_archive_digest_key_and_authenticated_contents_all_required(self):
        expected = archive.copy(self.vault, self.file)["sha256"]
        raw = self.file.read_bytes()
        with self.assertRaises(wire.Refusal):
            archive.verify(self.vault, self.file, "0" * 64, release=True)
        with patch.object(self.vault, "secret", os.urandom(32)), self.assertRaises(InvalidTag):
            archive.verify(self.vault, self.file, expected, release=True)
        for changed in [raw[:-1], raw + b"trailer", raw[:-1] + bytes([raw[-1] ^ 1]), b"invalid"]:
            self.file.write_bytes(changed)
            with self.assertRaises((InvalidTag, wire.Refusal)):
                archive.verify(self.vault, self.file, wire.digest(changed), release=True)
            self.assertEqual(self.vault.get("archived"), 1)
        self.file.write_bytes(raw)
        with self.vault.transaction():
            self.vault.archive({"seq": 2}, "offboarded")
        with self.assertRaises(wire.Refusal):
            archive.verify(self.vault, self.file, expected, release=True)
        self.assertEqual(self.vault.get("archived"), 2)

    def test_rejects_work_state_and_insecure_directories(self):
        self.work.chmod(0o700)
        for parent in (self.work, self.state):
            with self.assertRaises(wire.Refusal):
                archive.copy(self.vault, parent / "file")
        if os.name != "nt":
            self.folder.chmod(0o755)
            with self.assertRaises(wire.Refusal):
                archive.copy(self.vault, self.file)
            self.folder.chmod(0o700)
            receipt = archive.copy(self.vault, self.file)
            link = self.folder / "link"
            link.symlink_to(self.file)
            with self.assertRaises(wire.Refusal):
                archive.verify(self.vault, link, receipt["sha256"], release=True)
