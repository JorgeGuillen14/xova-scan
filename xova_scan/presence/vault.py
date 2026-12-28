"""Private client state. One OS-held wrapping key per installation. No secret is passed on argv."""

import json
import os
import platform
import secrets
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .wire import HASH, Refusal, b64, canonical, decode, digest, integer, matching, require

MAX_EVENTS = 512
MAX_QUEUE_BYTES = 8 * 1024 * 1024
MAX_ARCHIVED = 1024
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
PILOT_KEY = "pilot.key"


class QueueFault(Refusal):
    def __init__(self):
        super().__init__(409, "Cannot verify local delivery. Preserve this installation and contact IT.")


def supports_wal():
    # Upstream WAL-reset fix, including the two maintained backport branches.
    # Use rollback journals for new files on older or withdrawn releases.
    version = sqlite3.sqlite_version_info
    return (version >= (3, 51, 3) and version != (3, 52, 0)
            or (3, 50, 7) <= version < (3, 51, 0) or (3, 44, 6) <= version < (3, 45, 0))


def state_directory():
    home = Path.home()
    if platform.system() == "Darwin":
        return home / "Library/Application Support/XOVA/Presence"
    if os.name == "nt":
        return Path(os.environ["LOCALAPPDATA"]) / "XOVA/Presence"
    return home / ".local/state/xova/presence"


def now():
    return int(time.time())


def safe_location(path, *, directory=False, private=True, sidecar=False):
    info = path.lstat()
    if sidecar and info.st_nlink == 0 and stat.S_ISREG(info.st_mode):
        # The scheduler and gateway may close the last connection concurrently on APFS.
        info = path.lstat()
    require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
            "Unexpected location or link")
    if private and os.name != "nt":
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "Private user permissions required")
    return info


def _key(root, pilot, create):
    if pilot:
        require(os.name != "nt", "Use Windows Credential Manager on Windows")
        path = root / PILOT_KEY
        if create:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as output:
                output.write(secrets.token_bytes(32))
                output.flush()
                os.fsync(output.fileno())
        require(safe_location(path).st_size == 32, "Private pilot key required")
        return path.read_bytes()
    # Do not select a plaintext plugin, user-customized backend or a fallback chain.
    if os.name == "nt":
        from keyring.backends.Windows import WinVaultKeyring as Backend
    elif platform.system() == "Darwin":
        from keyring.backends.macOS import Keyring as Backend
    else:
        from keyring.backends.SecretService import Keyring as Backend
    vault = Backend()
    account = digest(str(root).encode("utf-8"))
    service = "org.xova.presence"
    value = vault.get_password(service, account)
    if create:
        require(value is None, "An earlier key exists. Use its original state directory or a fresh installation.")
        generated = b64(secrets.token_bytes(32))
        vault.set_password(service, account, generated)
        value = vault.get_password(service, account)
        require(value == generated, "Credential store did not confirm the new key")
    require(value, "Device key unavailable. Unlock the credential store")
    return decode(value, 32)


class Vault:
    """The caller explicitly chooses the low-assurance file key on each pilot invocation."""

    def __init__(self, directory=None, *, pilot=False, create=False):
        path = Path(directory or state_directory()).expanduser().absolute()
        require(path != Path.home() and path.parent != path and ".." not in path.parts, "Use a dedicated state directory")
        if create:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        safe_location(path, directory=True)
        self.root = path.resolve()
        self.path = self.root / "presence.db"
        self.pilot = pilot
        if create:
            require(not any(self.root.iterdir()), "This state directory is in use")
        else:
            safe_location(self.path)
        self.secret = _key(self.root, pilot, create)
        if create:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
        for suffix in ("-journal", "-wal", "-shm"):
            try:
                safe_location(self.path.with_name("presence.db" + suffix), sidecar=True)
            except FileNotFoundError:
                pass
        self.db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=8, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.execute("PRAGMA temp_store=MEMORY")
        # New installations on patched engines can commit each outcome to
        # the local log without creating a new journal for every transition.
        try:
            if not supports_wal():
                require(self.db.execute("PRAGMA journal_mode").fetchone()[0] != "wal",
                        "Use a patched SQLite runtime for this device", 503)
            elif create:
                require(self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal",
                        "Use a local, writable installation directory", 503)
        except BaseException:
            self.db.close()
            raise
        if create:
            self.db.executescript("""
                CREATE TABLE state (name TEXT PRIMARY KEY, value BLOB NOT NULL);
                CREATE TABLE queue (seq INTEGER PRIMARY KEY, at INTEGER, event BLOB NOT NULL);
            """)
            self.put("format", 1)
        require(self.get("format") == 1, "Unrecognized local state")

    def close(self):
        self.secret = None
        self.db.close()

    def idle(self):
        """Drop the wrapping key and retain only an idle journal handle until close."""
        require(not self.db.in_transaction)
        self.secret = None
        self.db.execute("PRAGMA query_only=ON")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def seal(self, name, value):
        iv = secrets.token_bytes(12)
        return iv + AESGCM(self.secret).encrypt(iv, canonical(value), ("xova.presence.v1:" + name).encode())

    def unseal(self, name, data):
        return json.loads(AESGCM(self.secret).decrypt(data[:12], data[12:], ("xova.presence.v1:" + name).encode()))

    def put(self, name, value):
        self.db.execute("""INSERT INTO state VALUES(?,?)
                           ON CONFLICT(name) DO UPDATE SET value=excluded.value""", (name, self.seal(name, value)))

    def put_current(self, name, value):
        """Avoid a new durable write when the authenticated state is identical."""
        if canonical(self.get(name)) != canonical(value):
            self.put(name, value)

    def get(self, name, default=None):
        row = self.db.execute("SELECT value FROM state WHERE name=?", (name,)).fetchone()
        return self.unseal(name, row["value"]) if row else default

    def archive_usage(self):
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='archive'").fetchone():
            require(not self.get("archived", 0), "Missing local archive")
            return 0, 0
        count, size = self.db.execute("SELECT count(*),coalesce(sum(length(sealed)),0) FROM archive").fetchone()
        require(count == self.get("archived", 0), "Local archive count changed")
        return count, size

    def archive(self, event, reason):
        """Keep undeliverable metadata encrypted across a confirmed change of enrollment."""
        self.db.execute("CREATE TABLE IF NOT EXISTS archive (id TEXT PRIMARY KEY, sealed BLOB NOT NULL)")
        key = secrets.token_hex(16)
        value = {"device": self.get("identity", {}).get("device"), "reason": reason, "at": now(), "event": event}
        require(self.db.in_transaction, "Archive changes require an exclusive transaction")
        blob = self.seal("archive:" + key, value)
        count, size = self.archive_usage()
        require(count < MAX_ARCHIVED and size + len(blob) <= MAX_ARCHIVE_BYTES,
                "Local archive full. Verify a private archive copy with IT before releasing space.", 507)
        self.db.execute("INSERT INTO archive VALUES (?,?)", (key, blob))
        self.put("archived", count + 1)

    def replace_enrollment(self):
        """Explicit retry after a rejected invitation or terminated enrollment. Never bypass a suspension."""
        require(self.get("state") in ("enrolling", "revoked", "rejected") or not self.get("state"),
                "Offboard the previous enrollment with your administrator first", 409)
        with self.transaction():
            self.check_queue()
            while event := self.head():
                self.archive(event, "offboarded")
                self.db.execute("DELETE FROM queue WHERE seq=?", (event["seq"],))
            if losses := self.get("loss_count", 0):
                self.archive({"type": "loss", "observed": now(), "policy": self.get("version", 0),
                              "payload": {"count": integer(losses, 1), "reason": "queue_full"}}, "offboarded")
            # Retain software trust and encrypted archives. A new signing key is generated by prepare().
            self.db.execute("""DELETE FROM state WHERE name NOT IN
                            ('format','release_key','release','release_serial','baseline_serial','baseline_hash',
                             'channel','automatic_updates','next_update','update_error','archived','last_archive_copy')""")

    def pending(self):
        return self.db.execute("SELECT count(*),coalesce(sum(length(event)),0) FROM queue").fetchone()

    def check_queue(self):
        """Check one consistent snapshot of the bounded queue, including its encrypted cursors.

        A missing last row must be distinguishable from a fully delivered queue.
        A present but unreadable row must block new effects even when it is not first.
        """
        snapshot = not self.db.in_transaction
        if snapshot:
            self.db.execute("BEGIN")
        try:
            if self.get("delivery_conflict"):
                raise QueueFault()
            count, size = self.pending()
            confirmed = integer(self.get("confirmed", 0))
            if confirmed:
                matching(self.get("confirmed_hash"), HASH)
            else:
                require(self.get("confirmed_hash") is None)
            issued = integer(self.get("sequence", 0))
            require(count == issued - confirmed and count <= MAX_EVENTS and size <= MAX_QUEUE_BYTES)
            integer(self.get("loss_count", 0))
            if count:
                rows = self.db.execute("SELECT * FROM queue ORDER BY seq")
                for expected, row in enumerate(rows, confirmed + 1):
                    require(row["seq"] == expected)
                    self._unpack(row)
            return count
        except (InvalidTag, KeyError, TypeError, ValueError, OverflowError):
            raise QueueFault() from None
        finally:
            if snapshot:
                self.db.rollback()

    def room(self, reserve=1):
        count, length = self.pending()
        return count + reserve <= MAX_EVENTS and length + reserve * 65536 <= MAX_QUEUE_BYTES

    def enqueue(self, event):
        """Call inside a write transaction. Full queues refuse new effects, never evict unsent evidence."""
        require(self.db.in_transaction, "Queue changes require a transaction")
        require(self.room(), "The evidence queue is full. Reconnect before continuing.", 507)
        sequence = self.get("sequence", 0) + 1
        body = {**event, "seq": sequence}
        blob = self.seal("queue:" + str(sequence), body)
        require(len(blob) <= 65536, "Event too large")
        self.db.execute("INSERT INTO queue VALUES(?,?,?)", (sequence, event["observed"], blob))
        self.put("sequence", sequence)
        return body

    def head(self):
        row = self.db.execute("SELECT * FROM queue ORDER BY seq LIMIT 1").fetchone()
        return self._unpack(row) if row else None

    def queued(self, expected):
        rows = self.db.execute("SELECT * FROM queue ORDER BY seq LIMIT ?", (MAX_EVENTS,))
        return any(digest(self._unpack(row)) == expected for row in rows)

    def _unpack(self, row):
        try:
            require(28 <= len(row["event"]) <= 65536)
            item = self.unseal("queue:" + str(row["seq"]), row["event"])
            require(item["seq"] == row["seq"] and item["observed"] == row["at"])
            return item
        except (InvalidTag, KeyError, TypeError, ValueError, OverflowError):
            raise QueueFault() from None

    def replace(self, event):
        sequence = event["seq"]
        blob = self.seal("queue:" + str(sequence), event)
        require(len(blob) <= 65536, "Event too large")
        cursor = self.db.execute("UPDATE queue SET event=?,at=? WHERE seq=?", (blob, event["observed"], sequence))
        require(cursor.rowcount == 1, "Evidence queue changed. Reconcile before continuing.", 409)

    def accepted(self, event):
        require(self.db.in_transaction and event["seq"] == self.get("confirmed", 0) + 1 and self.head() == event, "Out-of-order acknowledgement", 409)
        self.db.execute("DELETE FROM queue WHERE seq=?", (event["seq"],))
        self.put("confirmed", event["seq"])
        self.put("confirmed_hash", digest(event))

    @contextmanager
    def exclusive(self, timeout=8):
        """Serialize service, tray, hooks and tool dispatch without blocking local status reads."""
        path = self.root / "busy.lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            safe_location(path)
            if not os.fstat(fd).st_size:
                os.write(fd, b"\0")
            os.lseek(fd, 0, 0)
            deadline = time.monotonic() + timeout
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    require(time.monotonic() < deadline, "The work integration is busy. Try again.", 429)
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)
