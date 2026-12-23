"""Stage an authenticated pure Python wheel. No shell, dependency resolution, pip or live code replacement."""

import json
import os
import re
from pathlib import Path
import sys

from . import __version__, transport
from .vault import safe_location
from .wire import HASH, decode, fields, integer, matching, require

BOOT = ("import sys; sys.path.insert(0,sys.argv.pop(1)); "
        "from xova_scan.presence.cli import main; raise SystemExit(main(updated=True))")
MCP_BOOT = ("import sys; sys.path.insert(0,sys.argv.pop(1)); "
            "from xova_scan.presence.mcp import main; raise SystemExit(main(updated=True))")


def provision(vault, registry_key):
    pin = Path(sys.prefix) / "xova-release.json"
    if not os.path.lexists(pin):
        return  # Development source checkouts have no managed bootstrap.
    require(safe_location(pin, private=False).st_size <= 8192)
    data = fields(json.loads(pin.read_bytes()), "release_key", "baseline_serial", "version", "sha256")
    decode(data["release_key"], 32)
    require(data["release_key"] != registry_key and data["version"] == __version__, "Check installed release")
    with vault.transaction():
        vault.put("release_key", data["release_key"])
        vault.put("baseline_serial", integer(data["baseline_serial"], 1))
        vault.put("baseline_hash", matching(data["sha256"], HASH))


def configure(vault, trusted, origin=None, *, automatic=False):
    decode(trusted, 32)
    require(trusted != vault.get("signer"), "Use a release key separate from the registry signing key")
    require(vault.get("release_key", trusted) == trusted, "Changing the release pin requires reprovisioning")
    require(not automatic or origin, "Automatic updates require an HTTPS origin")
    if origin:
        require(transport.origin(origin).scheme == "https", "Update channel requires HTTPS")
    with vault.transaction():
        vault.put("release_key", trusted)
        vault.put("channel", origin.rstrip("/") if origin else None)
        vault.put("automatic_updates", bool(automatic))
        vault.put("next_update", 0)
        vault.put("update_error", None)


def stage(vault, manifest, raw):
    import tempfile
    from .release import inspect_release, verify_wheel, version
    msg = inspect_release(manifest, vault.get("release_key"))
    prior = vault.get("release")
    previous = inspect_release(prior, vault.get("release_key"), current=False)["version"] if prior else __version__
    require(msg["serial"] > max(vault.get("release_serial", 0), vault.get("baseline_serial", 0)), "Replayed release")
    if msg["rollback_from"]:
        require(msg["rollback_from"] == previous and version(msg["version"]) < version(previous),
                "Rollback does not name this installed release")
    elif msg["version"] == previous:
        installed = prior["message"]["sha256"] if prior else vault.get("baseline_hash")
        require(msg["sha256"] == installed, "Same-version rebuild refused")
    else:
        require(version(msg["version"]) > version(previous), "Downgrade or same-version rebuild refused")
    verify_wheel(msg, raw)
    directory = vault.root / "releases"
    directory.mkdir(mode=0o700, exist_ok=True)
    safe_location(directory, directory=True)
    path = directory / (msg["sha256"] + ".whl")
    if not path.exists():
        fd, pending = tempfile.mkstemp(prefix=".pending-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(pending, path)
        finally:
            os.unlink(pending)
    require(safe_location(path).st_size == len(raw))
    verify_wheel(msg, path.read_bytes())
    with vault.transaction():
        vault.put("release", manifest)
        vault.put("release_serial", msg["serial"])
        vault.put("last_event", "Verified agent " + msg["version"] + " for next start")
    return msg["version"]


def _download(origin, name, limit):
    import http.client
    parts = transport.origin(origin)
    require(parts.scheme == "https" and re.fullmatch(r"[A-Za-z0-9_.-]+", name))
    conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=15, context=transport.client_context())
    try:
        conn.request("GET", "/xova/releases/" + name, headers={"Accept-Encoding": "identity"})
        result = conn.getresponse()
        require(result.status == 200, "Update channel unavailable")
        raw = result.read(limit + 1)
        require(len(raw) <= limit, "Oversized update")
        return raw
    finally:
        conn.close()


def fetch(vault, *, automatic=False):
    from .release import inspect_release
    origin = vault.get("channel")
    require(not automatic or vault.get("automatic_updates"), "Automatic updates disabled")
    require(origin, "Configure the organization's update origin first")
    manifest = json.loads(_download(origin, "release.json", 8192))
    msg = inspect_release(manifest, vault.get("release_key"))
    if vault.get("release") == manifest:
        launcher(vault, [])
        return msg["version"]
    if (not vault.get("release") and msg["version"] == __version__ and not msg["rollback_from"]
            and msg["sha256"] == vault.get("baseline_hash") and msg["serial"] == vault.get("baseline_serial")):
        return __version__
    require(msg["serial"] > max(vault.get("release_serial", 0), vault.get("baseline_serial", 0)), "Update channel replay")
    raw = _download(origin, msg["filename"], msg["size"])
    with vault.exclusive():
        require(origin == vault.get("channel") and (not automatic or vault.get("automatic_updates")),
                "Update consent changed")
        return stage(vault, manifest, raw)


def launcher(vault, args, *, mcp=False):
    """Verify bytes on every launch before any code from the new package is imported."""
    manifest = vault.get("release")
    if not manifest:
        require(not vault.get("release_serial"), "Missing installed release")
        return None
    from .release import inspect_release, verify_wheel
    msg = inspect_release(manifest, vault.get("release_key"), current=False)
    require(msg["serial"] == vault.get("release_serial"), "Installed release changed")
    path = vault.root / "releases" / (msg["sha256"] + ".whl")
    safe_location(path.parent, directory=True)
    require(safe_location(path).st_size == msg["size"])
    verify_wheel(msg, path.read_bytes())
    return [sys.executable, "-I", "-c", MCP_BOOT if mcp else BOOT, str(path), *args]


def launch(args):
    if os.name == "nt":
        import subprocess
        return subprocess.call(args, shell=False)
    os.execv(args[0], args)
