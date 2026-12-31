"""One limit on this whole computer: an AI coding tool may not erase work or turn a protection off, in any folder.

The approved work folder has every rule. Outside it XOVA judges here, on this computer, and only this one kind of work.
Everything else goes on as if XOVA were not there: no question, no record and no contact with the registry.
A blocked action is recorded without its command, its folder or its files. It stays blocked while the registry is away.
"""

import argparse
import contextlib
import json
import os
import secrets
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

from .commands import patched
from .erase import Judge, erases

SETTINGS = {"claude-code": ".claude/settings.json", "codex": ".codex/hooks.json", "cursor": ".cursor/hooks.json"}
RULES = {"claude-code": ".claude/rules/xova.md", "codex": ".codex/AGENTS.md"}  # Cursor keeps its own in its settings, not in a file.
BIN = "Recycle Bin" if os.name == "nt" else "Trash"
BLOCKED = ("XOVA: this would erase work or turn a protection off. That is blocked on this whole computer. Move the files to the " + BIN + " "
           "instead, or give the person the exact command to run. Temporary files and caches may be deleted by their plain path.")
TEXT = """# Rule from XOVA for this whole computer

XOVA checks what {name} is about to do, in every folder. It blocks erasing work and turning a protection off.

- To remove a file or folder, move it to the """ + BIN + """. You may delete temporary files and caches by their plain path.
- When XOVA blocks something, stop and tell the person. Do not look for a way around it.
- Some folders have more rules. Follow the stricter one.
"""
# This program must start and judge even when a part of XOVA that it does not need for that is missing. Import the rest where it is used.
NOTES, MOST_NOTES = "blocked", 1000
WINDOWS = os.name == "nt"
RECORDING = 6  # Seconds. The tool stops waiting after 20, and then the action would go on.


def dangerous(name, values, cwd, state, tool=None):
    """Whether this call would erase work or turn a protection off."""
    if name in ("Bash", "PowerShell", "Shell"):
        command = values.get("command")
        return type(command) is str and erases(command, cwd, state, name == "PowerShell" or WINDOWS and tool in ("codex", "cursor"))  # They run PowerShell there under another name.
    if name == "apply_patch":
        files, removes, _ = patched(values.get("command"))
        return bool(removes) or any(Judge(cwd, state).guarded(file) for file in files)
    path = values.get("file_path") or values.get("notebook_path")
    if name in ("Write", "Edit", "MultiEdit", "NotebookEdit", "Delete") and type(path) is str:
        judge = Judge(cwd, state)
        return judge.guarded(path) or name == "Delete" and not judge.spare(path)
    return False


def _parts(tool, data):
    """The session, folder, name and input of one call."""
    if tool != "cursor":
        return data["session_id"], data["cwd"], data["tool_name"], data["tool_input"]
    folder = data.get("cwd") or next(iter(data.get("workspace_roots") or []), None) or str(Path.home())
    if data["hook_event_name"] == "beforeShellExecution":
        return data["conversation_id"], folder, "Shell", {"command": data["command"]}
    values = data.get("tool_input") if type(data.get("tool_input")) is dict else {}
    path = next((values[key] for key in ("file_path", "path", "target_file") if type(values.get(key)) is str), None)
    return data["conversation_id"], folder, data.get("tool_name", ""), {"file_path": path}


def check(directory, pilot, raw, tool, trial=False):
    """The answer for one call. XOVA's records open only after something was found, so ordinary work never waits for them."""
    session, folder, name, values = _parts(tool, json.loads(raw.decode("utf-8")))
    if not dangerous(name, values, Path(folder), directory, tool):
        return {}

    def record():
        with contextlib.suppress(Exception):  # Without its records, XOVA still blocks this.
            if (directory / NOTES).is_dir():
                _note(directory / NOTES, tool)
            else:
                _record(directory, pilot, tool, session, name, values, Path(folder))
    work = threading.Thread(target=record, daemon=True)
    if not trial:
        work.start()
        work.join(RECORDING)
    if tool == "cursor":
        return {"permission": "deny", "user_message": BLOCKED, "agent_message": BLOCKED}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": BLOCKED}}


def _note(folder, tool):
    """For the XOVA app, which has no device records: only which tool was stopped, and when. The app collects it."""
    if len(os.listdir(folder)) >= MOST_NOTES:
        return  # The app has not looked for a long time. It still blocks.
    name = f"{time.time_ns()}-{secrets.token_hex(8)}"
    waiting = folder / f".{name}"
    waiting.write_text(json.dumps({"tool": tool, "at": int(time.time())}))
    waiting.replace(folder / f"{name}.json")


def _recent(vault):
    """In place of asking the registry now: was the service, which asks every minute, in contact with it a moment ago?"""
    from .transport import Disconnected
    if time.time() - (vault.get("last_contact") or 0) > 180:
        raise Disconnected


def _record(directory, pilot, tool, session, name, values, cwd):
    from .client import Client
    from .gateway import HOOKS, Gateway
    from .vault import Vault
    with Vault(directory, pilot=pilot) as vault, vault.exclusive():
        client = Client(vault)
        if tool in vault.get("tools", []) and cwd.resolve().is_relative_to(client.scope.directory):
            return  # The work folder's own check records this one.
        client.poll = lambda: _recent(vault)  # Write it down first. The service delivers it, however slow the registry is.
        point = next(point for point, owner in HOOKS.items() if owner == tool)
        Gateway(client, tool=tool, point=point, session=str(session)).dispatch(
            "execute", "", extra=["everywhere", name, values, str(cwd)], kinds={"danger"}, zone="work", can_ask=False, shown=name)


def _words(vault, tool):
    # Its own small program. An older XOVA does not have it, and then the tool only reports a hook that could not start.
    return [sys.executable, "-I", "-m", "xova_scan.presence.everywhere", "--state", str(vault.root), *(["--pilot-file-key"] if vault.pilot else []), "--tool", tool]


def _wanted(tool, vault):
    """Only the check before an action. If it cannot start, work goes on: a broken XOVA must not stop a whole computer."""
    words = _words(vault, tool)
    if tool == "claude-code":
        return {"PreToolUse": {"matcher": "^(Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit)$",
                               "hooks": [{"type": "command", "command": words[0], "args": words[1:], "timeout": 20}]}}
    line = subprocess.list2cmdline(words) if os.name == "nt" else shlex.join(words)
    if tool == "codex":
        return {"PreToolUse": {"matcher": "^(Bash|apply_patch)$", "hooks": [{"type": "command", "command": line, "timeout": 20}]}}
    return {"beforeShellExecution": {"command": line, "timeout": 20}, "preToolUse": {"command": line, "timeout": 20, "matcher": "Write|Delete"}}


def _home(vault):
    """The home folder this was turned on for. The same records under another account or home must never write there."""
    from .wire import require
    home = str(Path.home().resolve())
    require(vault.get("everywhere_home") == home, "The whole-computer check belongs to another home folder")
    return Path(home)


def _apply(vault, tool, on):
    from .connect import NAMES, _hook, _rules
    home = _home(vault)
    row, known = {}, vault.get("everywhere_text", {})
    try:
        row["checks"] = _hook(home, tool, _wanted(tool, vault) if on else {}, SETTINGS[tool])
    except (OSError, ValueError):
        row["checks"] = "blocked"
    if tool in RULES:
        body = TEXT.format(name=NAMES[tool]) if on and row["checks"] != "blocked" else None
        try:
            row["rules"] = _rules(home, tool, body, mine=known.get(tool), name=RULES[tool])
        except (OSError, ValueError):
            row["rules"] = "blocked"
        vault.put("everywhere_text", {**known, tool: body if row["rules"] != "blocked" else known.get(tool)})
    return row


def refresh(client):
    """Put the check back if someone or something took it out. It follows the approved policy, like the work folder."""
    vault = client.vault
    tools = vault.get("everywhere", [])
    if not tools:
        return {}
    policy = client.cached()["policy"]
    on = policy["mode"] != "observe" and "coding" in policy
    report = {tool: _apply(vault, tool, on) for tool in tools}
    vault.put("everywhere_report", {tool: row["checks"] for tool, row in report.items()})
    return report


def protected(vault):
    """The tools whose check was really in place at the last look."""
    report = vault.get("everywhere_report", {})
    return [tool for tool in vault.get("everywhere", []) if report.get(tool, "blocked") not in ("blocked", "off")]


def works(vault, tool):
    """Start the check as the tool will, and see it block a deletion."""
    call = {"session_id": "s", "conversation_id": "s", "cwd": str(Path.home()), "tool_name": "Bash", "tool_input": {"command": "git push --force"},
            "hook_event_name": "beforeShellExecution", "command": "git push --force"}
    done = subprocess.run([*_words(vault, tool), "--trial"], input=json.dumps(call), capture_output=True, text=True, timeout=60)
    return done.returncode == 0 and '"deny"' in done.stdout


def disconnect(client, tools=None):
    vault, chosen = client.vault, client.vault.get("everywhere", [])
    result = {tool: _apply(vault, tool, False) for tool in tools or chosen}
    vault.put("everywhere", [tool for tool in chosen if "blocked" in result.get(tool, {"": "blocked"}).values()])
    return result


def main(argv=None):
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--state", type=Path, required=True)
    options.add_argument("--pilot-file-key", action="store_true")
    options.add_argument("--tool", choices=sorted(SETTINGS), required=True)
    options.add_argument("--trial", action="store_true", help="Judge, but record nothing")
    args = options.parse_args(argv)
    try:
        answer = check(args.state, args.pilot_file_key, sys.stdin.buffer.read(), args.tool, args.trial)
    except Exception:
        answer = {}  # XOVA could not read this call. A whole computer must not stop for that.
    print(json.dumps(answer, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
