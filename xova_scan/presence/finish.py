"""Before an AI says its work is finished, look for proof that tests passed on the files as they are now.

XOVA sees that a test command ran and succeeded. It cannot judge whether the tests are good or cover the change.
"""

import hashlib
import json
import os
import stat
import subprocess
import time
from pathlib import Path

from .commands import DONE, tested
from .connect import RULES, SETTINGS
from .gateway import Gateway, _hash

SENT_BACK, SESSIONS, LARGE = 2, 20, 4 * 1024 * 1024


def git_environment():
    """Git with the person's own settings, so XOVA sees what their commands will see."""
    keep = ("PATH", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "SYSTEMROOT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM")
    return {**{name: os.environ[name] for name in keep if name in os.environ}, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}


STILL = {"look", "check", "save", "web"}  # Kinds of work that leave the project's own files alone.


def _content(path, info):
    """What a file holds. For a large one, its size and the times the system itself keeps."""
    if stat.S_ISLNK(info.st_mode):
        return os.fsdecode(os.readlink(path))
    if stat.S_ISREG(info.st_mode) and info.st_size <= LARGE:
        with open(path, "rb") as source:
            return hashlib.sha256(source.read()).hexdigest()
    return f"{info.st_size} {info.st_mtime_ns} {info.st_ctime_ns}"


def _dates(folder):
    """The names, sizes and dates in a folder that Git cannot list."""
    found, count = hashlib.sha256(), 0
    for here, folders, names in os.walk(folder):
        folders[:] = sorted(name for name in folders if name not in (b".git", b"node_modules", b"__pycache__", b".pytest_cache", b".venv", b"venv"))
        for name in sorted(names):
            info, count = os.lstat(os.path.join(here, name)), count + 1
            if count > 20_000:
                raise ValueError("Too many files to compare")  # Then the whole state is not known, and never counts as tested.
            found.update(os.path.join(here, name) + f"\0{info.st_size} {info.st_mtime_ns}\n".encode())
    return "dates " + found.hexdigest()


def _files(root, depth=0):
    """One value that changes whenever a project file does. Notes do not need tests. None when there is no Git project."""
    if not (root / ".git").exists():
        return None
    listed = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), "ls-files", "-z", "-c", "-o", "--exclude-standard"], env=git_environment(), check=True,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=10).stdout
    own, found = {*RULES.values(), *SETTINGS.values()}, hashlib.sha256()
    for name in sorted(set(filter(None, listed.split(b"\0")))):
        if os.fsdecode(name) in own or name.lower().endswith((b".md", b".rst")):
            continue
        try:
            path = os.path.join(os.fsencode(root), name)
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode) and depth < 3:  # A project inside this one. Git lists only its folder.
                try:
                    state = _files(Path(os.fsdecode(path)), depth + 1) or "folder"
                except subprocess.SubprocessError:
                    state = _dates(path)
            else:
                state = f"{info.st_mode} " + _content(path, info)
        except (FileNotFoundError, NotADirectoryError):
            state = "gone"
        except OSError:
            state = "unreadable"
        found.update(name + b"\0" + state.encode() + b"\n")
    return found.hexdigest()


def _now(client):
    """The files now, None without a Git project, or "unknown". A fault here must never stop ordinary work."""
    try:
        return _files(client.scope.directory)
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unknown"


def _row(client, session):
    identity = _hash(client.vault, ["session", session])[:24]
    return identity, client.vault.get("work", {}).get(identity)


def _keep(client, identity, row):
    rows = {**client.vault.get("work", {}), identity: {**row, "at": int(time.time())}}
    client.vault.put("work", dict(sorted(rows.items(), key=lambda item: -item[1]["at"])[:SESSIONS]))


def begin(client, session, kinds, call):
    """Note how the files looked before this session's first action, and what may have changed them since."""
    identity, before = _row(client, session)
    row = dict(before or {"start": _now(client), "passed": None, "moves": 0, "tests": {}, "back": 0, "last": None})
    if kinds and kinds - STILL:
        row["moves"] += 1
    if kinds and "check" in kinds and call:
        row["tests"] = dict([*row["tests"].items(), (call, row["moves"])][-SESSIONS:])
    if row != before:
        _keep(client, identity, row)


def ran(client, tool, data):
    """A command finished. Believe it only when the tests alone decided whether it succeeded."""
    command, response = data["tool_input"].get("command"), data.get("tool_response")
    later = data["tool_input"].get("run_in_background")
    if tool == "codex":
        # Codex does not say whether a command failed. The shell prints this mark only after the tests pass.
        good = not later and type(response) is str and response.rstrip().rsplit("\n", 1)[-1] == DONE and tested(command, marked=True, root=str(client.scope.directory))
    else:
        good = (not later and type(response) is dict and type(response.get("stdout")) is str and not response.get("interrupted")
                and not response.get("backgroundTaskId") and response.get("exit_code", 0) == 0 and not response.get("is_error") and tested(command, root=str(client.scope.directory)))
    identity, row = _row(client, data["session_id"])
    if good and row and row["tests"].get(data.get("tool_use_id")) == row["moves"]:
        now = _now(client)
        _keep(client, identity, {**row, "passed": None if now == "unknown" else now})
    return {}


def stop(client, tool, point, data):
    """Send the AI back at most twice in a row. Then let the person decide, and keep the record."""
    identity, row = _row(client, data["session_id"])
    files = _now(client) if row and row["start"] else None
    if not files or files == row["start"] and (files != "unknown" or not row["moves"]):
        return {}
    proved = files == row["passed"]
    now = ["proved" if proved else "finish", files]
    again = data.get("stop_hook_active") is True
    if row["last"] == now and (proved or not again):
        return {}
    row = {**row, "back": row["back"] if again else 0, "last": now}
    if not proved and row["back"] >= SENT_BACK:
        return {"systemMessage": "XOVA: this work ended without a passing test run that XOVA could count for the current files."}
    result = Gateway(client, tool=tool, point=point, session=data["session_id"]).dispatch(
        "execute", "", extra=now, kinds={now[0]}, zone="work")
    blocked = result.get("reason") == "kind_finish" and result["status"] == "blocked"
    _keep(client, identity, {**row, "back": row["back"] + blocked})
    if blocked:
        return {"decision": "block", "reason": result["message"] + (f" End the command with: && echo {DONE}" if tool == "codex" else "")}
    if result["status"] == "handed_off":
        return {}
    return {"systemMessage": "XOVA could not check how this work ended. " + result["message"]}


def wanted(raw):
    """Skip the many finished commands that cannot matter, before opening anything."""
    data = json.loads(raw.decode("utf-8"))
    return data["hook_event_name"] == "Stop" or tested(data["tool_input"].get("command"), marked=None)
