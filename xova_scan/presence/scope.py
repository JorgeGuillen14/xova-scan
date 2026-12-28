"""One dedicated work tree, regular files, no links and no scanning of arbitrary directories."""

import os
import re
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from .vault import safe_location
from .wire import digest, require

MAX_FILE = 128 * 1024
ALLOWED_SUFFIX = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".md", ".rst", ".txt", ".css", ".html",
    ".json", ".yaml", ".yml", ".go", ".rs", ".java", ".kt", ".c", ".cpp", ".h", ".rb", ".sql", ".swift", ".toml",
})
RESERVED = {"con", "prn", "aux", "nul", *(f"{kind}{i}" for kind in ("lpt", "com") for i in range(1, 10))}
RESTRICTED = re.compile(r"(?:^|[._ -])(?:secrets?|keys?|token|credential[s]?|passwords?|private|id_rsa|auth)(?:$|[._ -])", re.I)


def matches_github_origin(raw, repo):
    """Recognize only the local origin of an ordinary checkout. No Git execution or config expansion."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}/[A-Za-z0-9][A-Za-z0-9._-]{0,79}", repo):
        return False
    if repo.lower().endswith((".git", ".")):
        return False
    accepted = {scheme + repo.lower() + suffix
                for scheme in ("https://github.com/", "git@github.com:", "ssh://git@github.com/")
                for suffix in ("", ".git", "/", ".git/")}
    section, origin, found = None, False, False
    for line in raw.decode("utf-8").replace("\r\n", "\n").split("\n"):
        line = line.strip(" \t")
        if not line or line.startswith(("#", ";")):
            continue
        if "\\" in line or "\r" in line or "\x00" in line:
            return False
        if line.startswith("["):
            header = re.fullmatch(r'\[([A-Za-z0-9-]+)(?:[ \t]+"([^"]+)")?\]', line)
            if not header:
                return False
            section = header[1].lower()
            if section in ("include", "includeif", "url", "extensions"):
                return False
            if section == "remote":
                if origin or header[2] != "origin":
                    return False
                origin = True
            continue
        field = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*)(?:[ \t]*=[ \t]*(.*))?", line)
        if not section or not field:
            return False
        key, value = field[1].lower(), field[2]
        if section == "core" and (key == "worktree" or (key == "bare" and value != "false")):
            return False
        if section == "remote":
            if key == "url":
                if found or not value or not value.isascii() or value.lower() not in accepted:
                    return False
                found = True
            elif key not in ("fetch", "tagopt"):
                return False
    return found


def root_info(directory, state, *, github_repo=None):
    location = Path(directory).expanduser().absolute()
    info = safe_location(location, directory=True, private=False)
    actual = location.resolve(strict=True)
    home = Path.home().resolve()
    require(actual != home and actual.parent != actual and actual not in home.parents
            and not actual.is_relative_to(state) and not state.is_relative_to(actual),
            "Choose a dedicated work directory separate from personal files and Presence state")
    result = {"path": str(actual), "identity": [info.st_dev, info.st_ino]}
    if github_repo is not None:
        result["github_repo"] = github_repo
        Scope(result)
    return result


def _valid(parts):
    return 0 < len(parts) <= 16 and all(
        re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,99}", part)
        and not part.endswith((" ", ".")) and part.split(".")[0].casefold() not in RESERVED
        for part in parts)


def classify(name):
    if type(name) is not str or not 0 < len(name) <= 500 or "\\" in name or ":" in name:
        return "outside"
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
        return "outside"
    if (not _valid(path.parts) or path.suffix.lower() not in ALLOWED_SUFFIX
            or any(RESTRICTED.search(part) for part in path.parts)):
        return "restricted"
    return "work"


def _windows_location(fd, target):
    """Confirm the final opened handle stays in the selected local work tree."""
    if os.name != "nt":
        return
    import ctypes
    import msvcrt
    from ctypes import wintypes
    resolve = ctypes.windll.kernel32.GetFinalPathNameByHandleW
    resolve.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    resolve.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    length = resolve(msvcrt.get_osfhandle(fd), buf, len(buf), 0)
    require(0 < length < len(buf) and Path(buf.value.removeprefix("\\\\?\\")) == target, "Untrusted file handle")


class Scope:
    def __init__(self, info, *, on_unavailable=None):
        self._on_unavailable = on_unavailable
        self.directory = Path(info["path"])
        self.identity = info["identity"]
        self.github_repo = info.get("github_repo")
        self.check()

    def check(self):
        if self.github_repo is None:
            self._root()
        else:
            matched = False
            try:
                with self._parent(".git/config") as (directory, name):
                    matched = matches_github_origin(self._read(directory, name, 65536), self.github_repo)
            except (ValueError, OSError, TypeError):
                pass
            if not matched and self._on_unavailable is not None:
                self._on_unavailable()
            require(matched, "Cannot confirm this work folder's approved GitHub origin. Contact your reviewer.", 403)

    def _root(self):
        info = safe_location(self.directory, directory=True, private=False)
        require(self.directory.resolve(strict=True) == self.directory
                and self.identity == [info.st_dev, info.st_ino], "The work directory changed. Ask to re-enroll.")
        if os.name == "nt":
            require(not self.directory.drive.startswith("\\"), "Choose a local work drive")

    def relative(self, path):
        if type(path) is not str or "\x00" in path:
            return ""
        raw = Path(path)
        if not raw.is_absolute():
            return raw.as_posix()
        try:
            return raw.relative_to(self.directory).as_posix()
        except ValueError:
            return ""

    def parent(self, name):
        if self.github_repo is not None:
            self.check()
        return self._parent(name)

    @contextmanager
    def _parent(self, name):
        parts = PurePosixPath(name).parts
        require(parts and ".." not in parts and all(p not in (".", "/") and ":" not in p and "\\" not in p
                                                   for p in parts), "Invalid work path")
        self._root()
        if os.name == "nt":
            path = self.directory
            for part in parts[:-1]:
                path /= part
                safe_location(path, directory=True, private=False)
            yield None, path / parts[-1]
            return
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(self.directory, flags)
        try:
            info = os.fstat(directory)
            require([info.st_dev, info.st_ino] == self.identity, "Work directory changed")
            for part in parts[:-1]:
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            yield directory, parts[-1]
        finally:
            os.close(directory)

    @staticmethod
    def _inspect(directory, name):
        entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1
                and not (getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
                "Use a single regular work file")
        return entry

    @staticmethod
    def _revision(info):
        return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode]

    def _confirm_parent(self, name, directory):
        # A pinned descriptor may now point to a directory moved out of scope.
        # Resolve the original name again rather than publishing to a detached tree.
        with self.parent(name) as (current, _):
            if directory is not None:
                require(os.path.samestat(os.fstat(directory), os.fstat(current)), "Work folder changed", 409)

    def read(self, name, limit=MAX_FILE, *, expected=None):
        with self.parent(name) as (directory, leaf):
            revision = self._revision(self._inspect(directory, leaf))
            require(expected is None or expected == revision, "Work file changed. Request a new review.", 409)
            data = self._read(directory, leaf, limit)
            self._confirm_parent(name, directory)
            require(self._revision(self._inspect(directory, leaf)) == revision, "Work file changed", 409)
            return data

    def _read(self, directory, leaf, limit):
        before = self._inspect(directory, leaf)
        require(before.st_size <= limit, "File exceeds the work limit")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(leaf, flags, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            _windows_location(fd, leaf)
            after = os.fstat(fd)
            require(stat.S_ISREG(after.st_mode) and after.st_nlink == 1 and os.path.samestat(before, after),
                    "Work file changed")
            data = stream.read(limit + 1)
            require(len(data) == after.st_size <= limit and b"\x00" not in data
                    and self._revision(os.fstat(fd)) == self._revision(after)
                    and self._revision(self._inspect(directory, leaf)) == self._revision(before),
                    "A stable UTF-8 work file is required")
            return data

    def metadata(self, name):
        with self.parent(name) as (directory, leaf):
            info = self._inspect(directory, leaf)
            return self._revision(info)

    def write(self, name, text, prior):
        """Create without clobbering, or replace only the reviewed file revision."""
        require(classify(name) == "work" and type(text) is str, "Unsupported work file")
        data = text.encode("utf-8")
        require(len(data) <= MAX_FILE and b"\x00" not in data, "Use a small UTF-8 work file")
        with self.parent(name) as (directory, leaf):
            temporary = ".xova-write-" + secrets.token_hex(16)
            if os.name == "nt":
                temporary = leaf.with_name(temporary)
            flags = os.O_WRONLY | os.O_EXCL | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(temporary, flags, 0o600, dir_fd=directory)
            owned = None
            try:
                with os.fdopen(fd, "wb") as stream:
                    owned = os.fstat(fd)
                    _windows_location(fd, temporary)
                    stream.write(data)
                    stream.flush()
                    os.fsync(fd)
                    if prior is not None:
                        existing = self._inspect(directory, leaf)
                        require(digest(self._read(directory, leaf, MAX_FILE)) == prior,
                                "Work file changed. Request a new review.", 409)
                        if directory is not None:
                            require(existing.st_uid == os.getuid() and existing.st_mode & stat.S_IWUSR
                                    and not (existing.st_mode & 0o7000), "Choose a writable file you own")
                            require(os.path.samestat(owned, self._inspect(directory, temporary)),
                                    "The pending write changed", 409)
                            os.fchmod(fd, existing.st_mode & 0o777)
                            os.fsync(fd)
                self._confirm_parent(name, directory)
                pending = self._inspect(directory, temporary)
                require(os.path.samestat(owned, pending) and self._read(directory, temporary, MAX_FILE) == data
                        and self._revision(self._inspect(directory, temporary)) == self._revision(pending),
                        "The pending write changed", 409)
                if prior is None:
                    if os.name == "nt":
                        os.rename(temporary, leaf)  # Windows rename refuses a destination that already exists.
                        temporary = None
                    else:
                        os.link(temporary, leaf, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
                else:
                    require(self._revision(existing) == self._revision(self._inspect(directory, leaf)),
                            "Work file replaced", 409)
                    os.replace(temporary, leaf, src_dir_fd=directory, dst_dir_fd=directory)
                    temporary = None
            finally:
                if temporary is not None and owned is not None:
                    try:
                        entry = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
                        if os.path.samestat(owned, entry):
                            os.unlink(temporary, dir_fd=directory)
                    except FileNotFoundError:
                        pass
                if directory is not None:
                    os.fsync(directory)
            self._confirm_parent(name, directory)
            require(os.path.samestat(owned, self._inspect(directory, leaf))
                    and self._read(directory, leaf, MAX_FILE) == data,
                    "The written revision could not be confirmed", 409)
        return digest(data)
