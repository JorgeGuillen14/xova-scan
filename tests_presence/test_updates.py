"""No code from these synthetic wheels is loaded. Installed-wheel exercises run separately."""

import io
import json
import os
import sys
import unittest
import zipfile
from unittest.mock import patch

from xova_scan.presence import __version__, release, updates, wire
from support import PresenceCase


def wheel(version, *, extra=(), inner=None):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        members = {"xova_scan/__init__.py": f'__version__ = "{inner or version}"\n',
                   "xova_scan/presence/__init__.py": "",
                   "xova_scan/presence/cli.py": 'raise RuntimeError("Should never be imported")\n',
                   "xova_scan/presence/mcp.py": "",
                   "xova_scan/presence/identifiers.json": "{}",
                   f"xova_scan-{version}.dist-info/METADATA": f"Name: xova-scan\nVersion: {version}\n"}
        for name, value in [*members.items(), *extra]:
            archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), value)
    return raw.getvalue()


class UpdateTests(PresenceCase):
    def setUp(self):
        super().setUp()
        self.admit()
        self.signer = wire.Ed25519PrivateKey.generate()
        self.pin = wire.public(self.signer)
        updates.configure(self.vault, self.pin)
        self.vault.put("baseline_serial", 12)
        self.vault.put("baseline_hash", wire.digest(wheel(__version__)))

    def signed(self, serial=13, version="91.3.0", **kwargs):
        path = self.base / f"xova_scan-{version}-py3-none-any.whl"
        path.write_bytes(wheel(version))
        return release.sign(self.signer, path, serial, **kwargs), path.read_bytes()

    def test_dash_prefixed_publisher_pin_for_installer_and_channel(self):
        from xova_scan.presence import cli
        # Generate an actual signed wheel whose public key would otherwise parse as a flag.
        for seed in range(1000):
            self.signer = wire.Ed25519PrivateKey.from_private_bytes(seed.to_bytes(32, "big"))
            pin = wire.public(self.signer)
            if pin.startswith("-"):
                break
        self.assertTrue(pin.startswith("-"))
        message, _ = self.signed()
        manifest = self.base / "release.json"
        manifest.write_bytes(wire.canonical(message))
        with patch("builtins.print"):
            self.assertEqual(release.main(["verify", "--manifest", str(manifest), "--min-serial", "13",
                                           "--trusted-key", pin, "--wheel",
                                           str(self.base / message["message"]["filename"])]), 0)
        with patch.object(cli, "_execute", return_value=0) as execute:
            for prefix in ["-", "--"]:
                pin = prefix.ljust(43, "A")
                self.assertEqual(cli.main(["channel", "--trusted-key", pin]), 0)
                self.assertEqual(execute.call_args[0][0].trusted_key, pin)
        self.assertEqual(release.pin_arguments(["--trusted-key", "--help"]), ["--trusted-key", "--help"])

    def test_authenticated_update_replay_downgrade_and_signed_rollback(self):
        first = self.signed()
        assert updates.stage(self.vault, *first) == "91.3.0"
        for reject in (first, self.signed(14, "90.0.0"), self.signed(12, "92.0.0"),
                       self.signed(14, "90.0.0", rollback_from="91.2.0")):
            with self.assertRaises(wire.Refusal):
                updates.stage(self.vault, *reject)
        assert self.vault.get("release_serial") == 13
        another = self.signed(14, "91.3.0")
        assert updates.stage(self.vault, *another) == "91.3.0"
        rollback = self.signed(15, __version__, rollback_from="91.3.0")
        assert updates.stage(self.vault, *rollback) == __version__
        self.assertEqual(self.vault.get("release_serial"), 15)
        with self.assertRaises(wire.Refusal):
            updates.stage(self.vault, *first)

    def test_unrelated_keys_expired_release_and_changed_bytes_never_publish(self):
        manifest, raw = self.signed()
        with self.assertRaises(wire.Refusal):
            updates.stage(self.vault, manifest, raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaises(wire.Refusal):
            updates.stage(self.vault, wire.signed(self.registry.key, "release", manifest["message"]), raw)
        for when in (manifest["message"]["expires"], manifest["message"]["issued"] - 1):
            with patch.object(release, "now", return_value=when), self.assertRaises(wire.Refusal):
                updates.stage(self.vault, manifest, raw)
        assert self.vault.get("release") is None
        assert updates.launcher(self.vault, ["status"]) is None
        with self.assertRaises(wire.Refusal):
            updates.configure(self.vault, self.registry.pin)
        with self.assertRaises(wire.Refusal):
            updates.configure(self.vault, wire.public(wire.Ed25519PrivateKey.generate()))
        with self.assertRaises(wire.Refusal):
            updates.configure(self.vault, self.pin, "http://127.0.0.1", automatic=True)

    def test_metadata_and_archive_boundaries_checked_even_for_signed_bytes(self):
        manifest, _ = self.signed()
        version = manifest["message"]["version"]
        for raw in (wheel(version, inner="1.1.2"),
                    wheel(version, extra=[("unrelated.pth", "other")]),
                    wheel(version, extra=[("xova_scan/../escape", "escaped")]),
                    wheel(version, extra=[("xova_scan/absolute\\path", "backslash")])):
            msg = {**manifest["message"], "sha256": wire.digest(raw), "size": len(raw)}
            with self.assertRaises(wire.Refusal):
                updates.stage(self.vault, wire.signed(self.signer, "release", msg), raw)

    def test_changed_release_file_blocks_both_entry_points(self):
        manifest, raw = self.signed()
        updates.stage(self.vault, manifest, raw)
        for use_mcp in (False, True):
            argv = updates.launcher(self.vault, ["status"], mcp=use_mcp)
            assert argv[:3] == [sys.executable, "-I", "-c"]
            assert argv[3] == (updates.MCP_BOOT if use_mcp else updates.BOOT)
        path = self.state / "releases" / (manifest["message"]["sha256"] + ".whl")
        path.write_bytes(bytes(len(raw)))
        for use_mcp in (False, True):
            with self.assertRaises(wire.Refusal):
                updates.launcher(self.vault, [], mcp=use_mcp)

    def test_channel_rechecks_consent_after_download(self):
        manifest, raw = self.signed()
        origin = "https://updates.example.invalid"
        updates.configure(self.vault, self.pin, origin, automatic=True)

        def raced(server, name, limit):
            self.assertEqual(server, origin)
            if name == "release.json":
                return json.dumps(manifest).encode()
            self.assertEqual(name, manifest["message"]["filename"])
            updates.configure(self.vault, self.pin)
            return raw

        with patch.object(updates, "_download", side_effect=raced), self.assertRaises(wire.Refusal):
            updates.fetch(self.vault)
        self.assertIsNone(self.vault.get("release"))
        updates.configure(self.vault, self.pin, origin, automatic=True)

        def disable(server, name, limit):
            if name == "release.json":
                return json.dumps(manifest).encode()
            updates.configure(self.vault, self.pin, origin, automatic=False)
            return raw

        with patch.object(updates, "_download", side_effect=disable), self.assertRaises(wire.Refusal):
            updates.fetch(self.vault, automatic=True)
        self.assertIsNone(self.vault.get("release"))
        updates.configure(self.vault, self.pin, origin)
        with patch.object(updates, "_download", side_effect=[json.dumps(manifest).encode(), raw]):
            self.assertEqual(updates.fetch(self.vault), manifest["message"]["version"])
        with patch.object(updates, "_download", return_value=json.dumps(manifest).encode()) as download:
            self.assertEqual(updates.fetch(self.vault), manifest["message"]["version"])
            self.assertEqual(download.call_count, 1)

    def test_same_version_rebuild_cannot_replace_pinned_baseline(self):
        approved, _ = self.signed(version=__version__)
        raw = wheel(__version__, extra=[("xova_scan/other.py", "print('different')")])
        msg = {**approved["message"], "sha256": wire.digest(raw), "size": len(raw)}
        with self.assertRaises(wire.Refusal):
            updates.stage(self.vault, wire.signed(self.signer, "release", msg), raw)

    @unittest.skipUnless(os.name == "posix", "Publisher uses a POSIX offline host")
    def test_publisher_does_not_replace_keys_or_accept_broad_permissions(self):
        folder = self.base / "publisher"
        folder.mkdir(mode=0o700)
        path = folder / "private.key"
        pin = wire.public(release.signing_key(path, create=True))
        self.assertEqual(wire.public(release.signing_key(path)), pin)
        with self.assertRaises(FileExistsError):
            release.signing_key(path, create=True)
        self.assertEqual(wire.public(release.signing_key(path)), pin)
        path.chmod(0o644)
        with self.assertRaises(wire.Refusal):
            release.signing_key(path)
