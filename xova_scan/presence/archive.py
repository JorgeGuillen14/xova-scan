"""Local custody for refused or offboarded metadata. Never upload it or export the wrapping key."""

import hashlib
import os
from pathlib import Path

from .vault import MAX_ARCHIVE_BYTES, MAX_ARCHIVED, safe_location
from .wire import HASH, matching, require

HEADER = b"XOVA-SEALED-METADATA-V1\n"
MAX_ROW = 65536 + 1024
MAX_FILE = MAX_ARCHIVE_BYTES + MAX_ARCHIVED * 20 + 1024


def _path(vault, location):
    path = Path(location).expanduser().absolute()
    safe_location(path.parent, directory=True)
    directory = path.parent.resolve(strict=True)
    scope = vault.get("scope")
    require(".." not in path.parts and not directory.is_relative_to(vault.root)
            and not (scope and directory.is_relative_to(scope["path"])),
            "Use a private directory outside the work folder and installation")
    return directory / path.name


def _rows(vault):
    """Read at most one bounded batch, including when upgrading an older, larger archive."""
    total = vault.get("archived", 0)
    require(total > 0, "No local archive to copy")
    actual = vault.db.execute("SELECT count(*) FROM archive").fetchone()[0]
    require(total == actual, "Check local archive integrity")
    length = 0
    for row in vault.db.execute("SELECT id,sealed FROM archive ORDER BY rowid LIMIT ?", (MAX_ARCHIVED,)):
        name, blob = row["id"], row["sealed"]
        matching(name, r"[a-f0-9]{32}")
        require(28 <= len(blob) <= MAX_ROW)
        length += len(blob)
        if length > MAX_ARCHIVE_BYTES:
            break
        vault.unseal("archive:" + name, blob)
        yield bytes.fromhex(name) + len(blob).to_bytes(4, "big") + blob


def _summary(vault):
    records, size, count = hashlib.sha256(), 0, 0
    for row in _rows(vault):
        records.update(row)
        size += len(row)
        count += 1
    require(count > 0)
    return {"records": records.hexdigest(), "bytes": size, "count": count, "total": vault.get("archived")}


def _check(vault, path, expected):
    matching(expected, HASH)
    info = safe_location(path)
    require(0 < info.st_size <= MAX_FILE)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        require(os.path.samestat(info, os.fstat(fd)), "Archive changed while opening")
        header = stream.read(len(HEADER) + 4)
        require(len(header) == len(HEADER) + 4 and header.startswith(HEADER))
        length = int.from_bytes(header[-4:], "big")
        require(28 <= length <= 512)
        index = stream.read(length)
        summary = vault.unseal("local-archive-index", index)
        count = summary["count"]
        require(type(count) is int and 0 < count <= MAX_ARCHIVED)
        complete, records, names, size = hashlib.sha256(header + index), hashlib.sha256(), set(), 0
        for _ in range(count):
            prefix = stream.read(20)
            length = int.from_bytes(prefix[16:], "big")
            name = prefix[:16].hex()
            require(len(prefix) == 20 and 28 <= length <= MAX_ROW and name not in names)
            blob = stream.read(length)
            require(len(blob) == length)
            vault.unseal("archive:" + name, blob)
            names.add(name)
            records.update(prefix + blob)
            complete.update(prefix + blob)
            size += 20 + length
        require(not stream.read(1) and complete.hexdigest() == expected
                and size == summary["bytes"] and records.hexdigest() == summary["records"]
                and os.path.samestat(info, safe_location(path)), "Local archive verification failed")
    return summary, names


def copy(vault, location):
    """Write a new copy, then reopen and verify. Copying never removes local information."""
    path = _path(vault, location)
    summary = _summary(vault)
    index = vault.seal("local-archive-index", summary)
    header = HEADER + len(index).to_bytes(4, "big") + index
    complete = hashlib.sha256(header)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(header)
        for row in _rows(vault):
            stream.write(row)
            complete.update(row)
        stream.flush()
        os.fsync(stream.fileno())
    return verify(vault, path, complete.hexdigest())


def verify(vault, location, expected, *, release=False):
    """A separate confirmation may release only rows present in this exact verified copy."""
    path = _path(vault, location)
    if release:
        with vault.transaction():
            summary, names = _check(vault, path, expected)
            require(summary == _summary(vault), "Local archive changed. Verify a new copy first.", 409)
            count = vault.db.executemany("DELETE FROM archive WHERE id=?", [(key,) for key in names]).rowcount
            require(count == summary["count"])
            vault.put("archived", summary["total"] - count)
            vault.put("last_archive_copy", {"sha256": expected, "count": count})
    else:
        summary, _ = _check(vault, path, expected)
    return {"sha256": expected, "verified": summary["count"], "released": summary["count"] if release else 0,
            "local_records": vault.get("archived", 0), "requires_original_wrapping_key": True}
