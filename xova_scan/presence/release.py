"""Offline release signing, verification and installation in a dedicated virtual environment."""

import argparse
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .wire import HASH, canonical, digest, fields, integer, matching, public, require, signed, verify

MAX_WHEEL = 16 * 1024 * 1024


def now():
    return int(time.time())


def version(value):
    matching(value, r"\d{1,4}\.\d{1,4}\.\d{1,4}")
    return tuple(int(item) for item in value.split("."))


def inspect_release(manifest, trusted, *, current=True):
    msg = verify(trusted, "release", manifest)
    fields(msg, "v", "serial", "version", "filename", "sha256", "size", "issued", "expires", "rollback_from")
    version(msg["version"])
    integer(msg["serial"], 1)
    integer(msg["size"], 1, MAX_WHEEL)
    matching(msg["sha256"], HASH)
    if msg["rollback_from"] is not None:
        version(msg["rollback_from"])
    require(msg["filename"] == f"xova_scan-{msg['version']}-py3-none-any.whl" and integer(msg["v"]) == 1)
    if current:
        require(integer(msg["issued"]) <= now() < integer(msg["expires"]) <= msg["issued"] + 90 * 86400,
                "Release authorization expired or not yet effective")
    return msg


def verify_wheel(msg, raw):
    require(len(raw) == msg["size"] and digest(raw) == msg["sha256"], "Update digest mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as data:
        names = set()
        size = 0
        meta = f"xova_scan-{msg['version']}.dist-info/"
        for item in data.infolist():
            path = PurePosixPath(item.filename)
            size += item.file_size
            require(not item.is_dir() and not stat.S_ISLNK(item.external_attr >> 16)
                    and not path.is_absolute() and ".." not in path.parts and ":" not in item.filename and "\\" not in item.filename
                    and item.filename not in names and path.as_posix() == item.filename
                    and (item.filename.startswith("xova_scan/") or item.filename.startswith(meta))
                    and size <= MAX_WHEEL * 4 and len(names) < 2048,
                    "Unsupported wheel structure")
            names.add(item.filename)
        require({"xova_scan/__init__.py", "xova_scan/presence/cli.py", "xova_scan/presence/mcp.py",
                 "xova_scan/presence/identifiers.json", meta + "METADATA"} <= names, "Incomplete agent release")
        metadata = data.read(meta + "METADATA").decode("utf-8").split("\n\n", 1)[0].splitlines()
        require("Name: xova-scan" in metadata and "Version: " + msg["version"] in metadata,
                "Release metadata changed")
        require(re.search(rb'^__version__ = "' + re.escape(msg["version"].encode()) + rb'"$',
                          data.read("xova_scan/__init__.py"), re.MULTILINE), "Inconsistent agent version")
        require(data.testzip() is None, "Invalid wheel")


def signing_key(path, *, create=False):
    """The offline publisher uses its own private file and never enrolls devices."""
    require(os.name == "posix" and path.is_absolute() and path.parent.resolve() == path.parent
            and stat.S_ISDIR(path.parent.lstat().st_mode) and not path.parent.stat().st_mode & 0o077
            and path.parent.stat().st_uid == os.getuid(), "Use a separate private publisher directory")
    if create:
        key = Ed25519PrivateKey.generate()
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(key.private_bytes_raw())
            stream.flush()
            os.fsync(stream.fileno())
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
            and not info.st_mode & 0o077 and info.st_size == 32, "Check release key permissions")
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def sign(key, path, serial, *, days=30, rollback_from=None):
    match = re.fullmatch(r"xova_scan-(\d+\.\d+\.\d+)-py3-none-any\.whl", path.name)
    require(match and path.stat().st_size <= MAX_WHEEL, "Build a supported agent wheel")
    raw = path.read_bytes()
    issued = now()
    message = {"v": 1, "filename": path.name, "version": match[1], "issued": issued, "serial": serial,
               "expires": issued + integer(days, 1, 90) * 86400, "sha256": digest(raw), "size": len(raw),
               "rollback_from": rollback_from}
    manifest = signed(key, "release", message)
    inspect_release(manifest, public(key))
    verify_wheel(message, raw)
    return manifest


def install(message, raw, *, gateway=False, desktop=False):
    """Never import from an untrusted wheel or invoke dependency resolution at installation."""
    import importlib.metadata
    import importlib.util
    require(sys.prefix != sys.base_prefix and sys.flags.isolated, "Use python -I in a dedicated virtual environment")
    require(importlib.util.find_spec("xova_scan") is None, "Use the authenticated update command for upgrades")
    for module in ("keyring", *(["mcp"] if gateway else []), *(["pystray", "PIL", "tkinter"] if desktop else [])):
        require(importlib.util.find_spec(module), "Provision managed dependencies first")
    require(importlib.metadata.version("cryptography") == "50.0.2", "Use the pinned cryptography library")
    if gateway:
        require(importlib.metadata.version("mcp") == "1.30.0", "Use the pinned MCP transport")
    if desktop:
        require(importlib.metadata.version("pystray") == "0.19.5", "Use the reviewed desktop package")
    require(message["rollback_from"] is None, "A rollback is only valid on its named previous release")
    verify_wheel(message, raw)
    with tempfile.TemporaryDirectory(prefix="xova-install-") as folder:
        wheel = Path(folder) / message["filename"]
        with wheel.open("xb") as stream:
            stream.write(raw)
        subprocess.run([sys.executable, "-I", "-m", "pip", "install", "--isolated", "--disable-pip-version-check",
                        "--no-index", "--no-deps", "--no-input", "--no-cache-dir", str(wheel)], check=True)
    modules = ["xova_scan.presence.cli", "xova_scan.presence.client"]
    if gateway:
        modules.append("xova_scan.presence.mcp")
    if desktop:
        modules.append("xova_scan.presence.desktop")
    subprocess.run([sys.executable, "-I", "-c", "import " + ", ".join(modules)], check=True)


def pin_arguments(argv):
    """Base64url keys may start with '-' or '--'. Bind that literal to its option."""
    args = list(sys.argv[1:] if argv is None else argv)
    for index in range(len(args) - 2, -1, -1):
        if args[index] == "--trusted-key" and re.fullmatch(r"-[a-zA-Z0-9_-]{42}", args[index + 1]):
            args[index:index + 2] = ["--trusted-key=" + args[index + 1]]
    return args


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("init-key", "sign", "verify", "install"):
        sub = commands.add_parser(command)
        if command in ("init-key", "sign"):
            sub.add_argument("--key-file", type=Path, required=True)
        if command != "init-key":
            sub.add_argument("--wheel", type=Path, required=True)
            sub.add_argument("--manifest", type=Path, required=True)
        if command == "sign":
            sub.add_argument("--serial", type=int, required=True)
            sub.add_argument("--days", type=int, default=30)
            sub.add_argument("--rollback-from")
        if command in ("verify", "install"):
            sub.add_argument("--trusted-key", required=True, help="Independently supplied release public key")
            sub.add_argument("--min-serial", required=True, type=int, help="Current minimum authorized build")
        if command == "install":
            sub.add_argument("--gateway", action="store_true")
            sub.add_argument("--desktop", action="store_true")
    args = parser.parse_args(pin_arguments(argv))
    try:
        if args.command == "init-key":
            print(public(signing_key(args.key_file, create=True)))
            return 0
        if args.command == "sign":
            manifest = sign(signing_key(args.key_file), args.wheel, args.serial, days=args.days,
                            rollback_from=args.rollback_from)
            with args.manifest.open("xb") as output:
                output.write(canonical(manifest))
                output.flush()
                os.fsync(output.fileno())
            message = manifest["message"]
        else:
            require(args.manifest.stat().st_size <= 8192 and args.wheel.stat().st_size <= MAX_WHEEL)
            message = inspect_release(json.loads(args.manifest.read_bytes()), args.trusted_key)
            require(args.wheel.name == message["filename"] and message["serial"] >= integer(args.min_serial, 1))
            raw = args.wheel.read_bytes()
            verify_wheel(message, raw)
            if args.command == "install":
                pin = Path(sys.prefix) / "xova-release.json"
                require(not os.path.lexists(pin), "Use a new managed environment")
                install(message, raw, gateway=args.gateway, desktop=args.desktop)
                with pin.open("xb") as out:
                    out.write(canonical({"release_key": args.trusted_key, "baseline_serial": message["serial"],
                                         "version": message["version"], "sha256": message["sha256"]}))
        print(canonical(message).decode())
        return 0
    except Exception as exc:
        print(f"Release operation refused ({type(exc).__name__}). Check permissions, signing key, serial, "
              "wheel, dependencies and manifest.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
