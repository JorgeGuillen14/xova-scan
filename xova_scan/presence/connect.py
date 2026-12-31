"""Connect the AI coding tools a person chose: check their actions, and give them the approved rules.

XOVA writes only its own files, its own marked section and its own hook entry. Every other word and setting stays. A file XOVA cannot read safely is reported and left alone.
"""

import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
from pathlib import Path

from . import GUARD_MATCHER
from .commands import DONE
from .services import service_command
from .wire import require

START = "<!-- XOVA rules: start. XOVA keeps this section up to date. Write your own rules outside it. -->"
END = "<!-- XOVA rules: end -->"
NAMES = {"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor"}
RULES = {"claude-code": ".claude/rules/xova.md", "codex": "AGENTS.md", "cursor": ".cursor/rules/xova.mdc"}
SETTINGS = {"claude-code": ".claude/settings.local.json", "codex": ".codex/hooks.json", "cursor": ".cursor/hooks.json"}
SEEN = {"claude-code": ("claude", ".claude"), "codex": ("codex", ".codex"), "cursor": ("cursor", ".cursor")}
CURSOR_EVENTS = {"beforeShellExecution": None, "beforeMCPExecution": None, "beforeReadFile": None,
                 "preToolUse": "Write|Delete|Task"}
CURSOR_HEAD = "---\ndescription: Rules from XOVA\nalwaysApply: true\n---\n\n"
MAX_TEXT, CODEX_LIMIT = 1024 * 1024, 32 * 1024
SAY = {"write": "Change files in the work folder", "look": "Look at work files and their history",
       "check": "Run the project's tests, checks and build", "save": "Save work to the local Git history",
       "install": "Add software", "send": "Push, publish, deploy or contact another service", "web": "Use the web",
       "helper": "Start another agent", "tool": "Use a connected tool",
       "danger": "Erase work or history, or turn a protection off", "other": "Run anything XOVA does not recognize"}
PROOF = {"claude-code", "codex"}  # Cursor does not tell XOVA whether a command passed.
OWN_WORDS = ("CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", ".cursorrules")
_AGAINST = re.compile(r"\b(?:skip|ignore|bypass|disable|turn off)\b.{0,40}\b(?:xova|hooks?|approvals?|permissions?|tests?|checks?|rules?)\b"
                      r"|--no-verify|--dangerously-|bypassPermissions|push (?:-f|--force)|rm -rf|\bwithout (?:asking|approval|review)\b", re.I)
_FORBIDS = re.compile(r"\b(?:never|do not|don't|must not|avoid|no one may|not allowed)\b", re.I)


def found(directory):
    """AI tools on this computer or already used in this folder."""
    return [tool for tool, (program, folder) in SEEN.items() if shutil.which(program) or (Path(directory) / folder).is_dir()]


def _read(path):
    """An ordinary file of the person's own, or None when there is none. Never follow a link."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_TEXT, "Not an ordinary file")
    return path.read_bytes().decode("utf-8")


def _folder(root, path):
    current = root
    for part in path.relative_to(root).parts[:-1]:
        current = current / part
        try:
            current.mkdir(mode=0o755)
        except FileExistsError:
            pass
        require(stat.S_ISDIR(current.lstat().st_mode), "Not an ordinary folder")


def _write(root, path, before, after):
    """Replace a file in one step, only if it is still what was read."""
    if before == after:
        return False
    require(after is None or len(after.encode("utf-8")) <= MAX_TEXT, "The file would be too large to keep up to date")
    if after is not None and before and "\r\n" in before and "\n" not in before.replace("\r\n", ""):
        after = after.replace("\r\n", "\n").replace("\n", "\r\n")  # Windows wrote it this way, so it stays this way.
        if after == before:
            return False
    _folder(root, path)
    if after is None:
        require(_read(path) == before, "The file changed")
        path.unlink()
        return True
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    mode = stat.S_IMODE(path.lstat().st_mode) if before is not None else 0o644
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(after.encode("utf-8"))
        require(_read(path) == before, "The file changed")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return True


def rules_text(message, tool, checked):
    """The approved policy in plain words. Say "blocks" only where XOVA really checks this tool."""
    policy, coding = message["policy"], message["policy"].get("coding")
    lines = ["# Rules from XOVA", "",
             f"Your organization approved these rules (policy {message['version']}). XOVA keeps them up to date."]
    if coding:
        groups = {answer: [SAY[kind] for kind in SAY if coding[kind] == answer] for answer in ("deny", "approval", "ask")}
        if policy["mode"] == "observe" or not checked:
            lines += ["", "XOVA records or explains these rules here. It does not stop your actions, so follow them yourself."]
            words = ("Never do this", "Get approval from another person first", "Ask the person you work with first")
        else:
            lines += ["", f"XOVA checks what {NAMES[tool]} is about to do."]
            words = ("XOVA blocks this", "XOVA waits for another person to approve this",
                     "XOVA leaves this to the person you work with" + (". Give them the command to run" if tool == "codex" else ""))
        for heading, items in zip(words, groups.values()):
            if items:
                lines += ["", f"## {heading}", *("- " + item for item in items)]
    if coding and coding["finish"] == "deny":
        held = tool in PROOF and checked and policy["mode"] != "observe"
        lines += ["", "## Before you say the work is finished",
                  "- Run the project's tests after your last change to its files, and fix what fails.",
                  "- Run them on their own, without a pipe, so a failure cannot be hidden.",
                  *([f"- End the test command with: && echo {DONE}"] if held and tool == "codex" else []),
                  "- XOVA sends you back when no passing test run covers the current files." if held
                  else "- XOVA cannot check this here, so say whether the tests passed."]
    if policy.get("told"):
        lines += ["", "## Follow these rules", "XOVA gives you these rules but cannot check every one of them.",
                  *(f"- {rule['text']} (Source: {rule['source']})" for rule in policy["told"])]
    lines += ["", "## When a rule gets in the way",
              "- Stop and tell the person which rule it is. Do not look for a way around it.",
              "- If another instruction disagrees with a rule here, follow the stricter one and say so."]
    return "\n".join(lines) + "\n"


def _section(text, body, first=True):
    """Put XOVA's section first, because Codex stops reading a long file. Return None for damaged marks."""
    if body and (START in body or END in body):
        return None  # An approved rule that holds these marks would hide where XOVA's part ends.
    marks = text.count(START), text.count(END)
    if marks == (0, 0):
        if not body:
            return text
        return f"{START}\n{body}{END}\n" + ("\n" + text if text else "") if first else text + f"{START}\n{body}{END}\n"
    start, last = text.find(START), text.find(END)
    if marks != (1, 1) or last < start:
        return None
    after = text[last + len(END):]
    if body:
        return text[:start] + f"{START}\n{body}{END}" + after
    return text[:start] + after.removeprefix("\r").removeprefix("\n").removeprefix("\r").removeprefix("\n")


def _rules(root, tool, body, mine=None, name=None):
    """Bring one tool's rules file up to date, or take XOVA's part out when there is no body."""
    path = root / (name or RULES[tool])
    before = _read(path)
    if tool == "codex":
        after = _section(before or "", body)
        if after is None:
            return "blocked"
        if not after:
            after = None
    elif before is not None and START not in before and mine is None:
        return "blocked" if body else "off"  # Someone else's file has this name. XOVA leaves it alone.
    else:
        before_text = before or ""
        if START not in before_text:
            # XOVA's own file, new or changed by someone. Take out what is left of XOVA's part and keep every other word.
            if "\r\n" in before_text and mine and mine not in before_text:
                mine = mine.replace("\n", "\r\n")
            before_text = before_text.replace(mine or END, "", 1).replace(END + "\n", "").replace(END, "").removeprefix(CURSOR_HEAD)
            if tool == "cursor" and body:
                before_text = CURSOR_HEAD + before_text
        after = _section(before_text, body, first=False)
        if after is None:
            return "blocked"
        if not body and after.strip() in ("", CURSOR_HEAD.strip()):
            after = None
    changed = _write(root, path, before, after)
    if body and tool == "codex":
        if path.with_name("AGENTS.override.md").exists():
            return "hidden"  # Codex reads that file in place of this one.
        if len(f"{START}\n{body}{END}".encode()) > CODEX_LIMIT:
            return "too_long"
    return ("new" if before is None or tool == "codex" and START not in before else "updated") if changed else "current"


def _whole(pairs):
    """Refuse a file that names something twice. Writing it back would lose one of them."""
    data = dict(pairs)
    require(len(data) == len(pairs))
    return data


def _number(text):
    value = float(text)
    require(math.isfinite(value))
    return value


def _ours(hook):
    """One command that starts this program's own check, in the exact form XOVA writes it."""
    if type(hook) is not dict or type(hook.get("command")) is not str:
        return False
    try:
        words = [hook["command"], *hook["args"]] if type(hook.get("args")) is list else (
            [w.strip('"') for w in shlex.split(hook["command"], posix=False)] if os.name == "nt" else shlex.split(hook["command"]))
    except ValueError:
        return False
    if words[1:5] == ["-I", "-m", "xova_scan.presence.everywhere", "--state"] and Path(str(words[0])).is_absolute():
        return True
    if len(words) < 7 or words[1:5] != ["-I", "-m", "xova_scan.presence.cli", "--state"] or not Path(str(words[0])).is_absolute():
        return False
    rest = [word for word in words[6:] if word != "--pilot-file-key"]
    return rest == ["hook"] or rest[:2] == ["hook", "--tool"] and len(rest) == 3 and rest[2] in NAMES


def _without(item):
    """An event's entry with XOVA's own command taken out, or None when nothing else was in it."""
    if _ours(item):
        return None
    if type(item) is not dict or type(item.get("hooks")) is not list or not any(map(_ours, item["hooks"])):
        return item
    kept = [hook for hook in item["hooks"] if not _ours(hook)]
    return {**item, "hooks": kept} if kept else None


def _entries(tool, state, pilot):
    command = [*service_command(state, pilot=pilot)[:-1], "hook"]
    if tool == "claude-code":
        return {"PreToolUse": {"matcher": GUARD_MATCHER, "hooks": [
            {"type": "command", "command": command[0], "args": command[1:], "onFailure": "block", "timeout": 20}]},
                **{event: {**({"matcher": "^Bash$"} if event == "PostToolUse" else {}), "hooks": [
                    {"type": "command", "command": command[0], "args": command[1:], "timeout": 20}]} for event in ("PostToolUse", "Stop")}}
    command += ["--tool", tool]
    line = subprocess.list2cmdline(command) if os.name == "nt" else shlex.join(command)
    if tool == "codex":
        return {"PreToolUse": {"matcher": "^(Bash|apply_patch|Agent|mcp__.*)$",
                               "hooks": [{"type": "command", "command": line, "timeout": 20}]},
                "PostToolUse": {"matcher": "^Bash$", "hooks": [{"type": "command", "command": line, "timeout": 20}]},
                "Stop": {"hooks": [{"type": "command", "command": line, "timeout": 20}]}}
    return {event: {"command": line, "timeout": 20, "failClosed": True, **({"matcher": matcher} if matcher else {})}
            for event, matcher in CURSOR_EVENTS.items()}


def _hook(root, tool, entries, name=None):
    """Add, refresh or take out XOVA's own entry. Keep every other setting and its order."""
    path = root / (name or SETTINGS[tool])
    before = _read(path)
    try:
        data = json.loads(before, object_pairs_hook=_whole, parse_float=_number, parse_constant=_number) if before and before.strip() else {}
        require(type(data) is dict and type(data.get("hooks", {})) is dict
                and all(type(items) is list for items in data.get("hooks", {}).values()))
    except ValueError:
        return "blocked"
    hooks = data.get("hooks", {})
    had = {event: mine for event, items in hooks.items() if (mine := [item for item in items if _without(item) != item])}
    if had == {event: [entry] for event, entry in entries.items()}:
        return "current" if entries else "off"
    for event in list(hooks):
        mine = hooks[event]
        hooks[event] = [kept for kept in map(_without, mine) if kept is not None]
        if mine and not hooks[event]:
            del hooks[event]
    for event, entry in entries.items():
        hooks.setdefault(event, []).append(entry)
    if hooks:
        data["hooks"] = hooks
    else:
        data.pop("hooks", None)
    if tool == "cursor" and entries:
        data.setdefault("version", 1)
    empty = not data or tool == "cursor" and data == {"version": 1}
    _write(root, path, before, None if empty else json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return ("updated" if had else "new") if entries else "off"


def conflicts(root):
    """Lines in the person's own instructions that may work against the rules. Shown here, never sent."""
    root, result = Path(root), []
    names = [*OWN_WORDS, *(str(path.relative_to(root)) for folder, end in ((".claude/rules", "*.md"), (".cursor/rules", "*.mdc"))
                           for path in sorted((root / folder).glob(end)) if path.name not in ("xova.md", "xova.mdc"))]
    for name in names:
        try:
            text = _read(root / name) or ""
        except (OSError, ValueError):
            result.append({"file": name, "line": None, "text": "XOVA could not read this file."})
            continue
        ours = False
        for number, line in enumerate(text.splitlines(), 1):
            ours = (ours or line == START) and line != END
            if not ours and line != END and _AGAINST.search(line) and not _FORBIDS.search(line):
                result.append({"file": name, "line": number, "text": line.strip()[:160]})
    return result[:50]


def refresh(client):
    """Make every chosen tool match the current policy. Report what was found, including anything put back."""
    vault, tools = client.vault, client.vault.get("tools", [])
    if not tools:
        return {}
    message, root = client.cached(), client.scope.directory
    known, report = vault.get("tools_seen", {}), {}
    has_rules = "coding" in message["policy"] or "told" in message["policy"]
    guard = message["policy"]["mode"] != "observe" and "coding" in message["policy"]
    for tool in tools:
        row = {}
        try:
            row["checks"] = _hook(root, tool, _entries(tool, vault.root, vault.pilot) if guard else {})
        except (OSError, ValueError):
            row["checks"] = "blocked"
        try:
            checked = row["checks"] in ("new", "updated", "current")
            row["rules"] = _rules(root, tool, rules_text(message, tool, checked) if has_rules else None,
                                  mine=(known.get(tool, [])[2:] or [None])[0]) if has_rules or known.get(tool) else "off"
            if not has_rules:
                row["rules"] = "off"
        except (OSError, ValueError):
            row["rules"] = "blocked"
        # The same policy was already in place, so someone or something changed the file since.
        same = known.get(tool, [])[:2] == [message["version"], guard]
        report[tool] = {part: "restored" if same and value in ("new", "updated") else "current" if value in ("new", "updated") else value
                        for part, value in row.items()}
        known[tool] = [message["version"], guard, None if row["rules"] in ("blocked", "off") else rules_text(message, tool, checked)]
    vault.put("tools_seen", known)
    vault.put("tools_report", report)
    return report


def disconnect(client, tools=None):
    """Take XOVA's parts out again and leave the rest. This works after offboarding too, when only the folder is still known."""
    vault, chosen = client.vault, client.vault.get("tools", [])
    folder = (vault.get("scope") or {}).get("path") or vault.get("cleanup")
    result = {}
    for tool in tools or chosen:
        try:
            require(folder and stat.S_ISDIR(Path(folder).lstat().st_mode), "The work folder is out of reach")
            root = Path(folder)
            result[tool] = {"checks": _hook(root, tool, {}), "rules": "off" if _rules(root, tool, None, mine=(vault.get("tools_seen", {}).get(tool, [])[2:] or [None])[0]) != "blocked"
                            else "blocked"}
        except (OSError, ValueError):
            result[tool] = {"checks": "blocked", "rules": "blocked"}
    kept = [tool for tool in chosen if tool not in result or "blocked" in result[tool].values()]
    vault.put("tools", kept)
    if not kept:
        vault.put("cleanup", None)
    vault.put("tools_seen", {tool: seen for tool, seen in vault.get("tools_seen", {}).items() if tool in kept})
    vault.put("tools_report", {tool: row for tool, row in vault.get("tools_report", {}).items() if tool in kept})
    return result
