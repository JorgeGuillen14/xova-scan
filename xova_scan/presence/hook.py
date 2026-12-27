"""Answer an AI coding tool before it acts. An allowed request returns control to the tool's own permission system."""

import json
import os
import subprocess
from pathlib import Path

from .client import Client
from .commands import inside, kinds_of, patched
from .gateway import HOOKS, Gateway
from .scope import classify
from .wire import require

MAX_INPUT = 1024 * 1024
MAPPING = {"Read": "read", "Edit": "edit", "MultiEdit": "edit", "NotebookEdit": "edit", "Write": "create",
           "Bash": "execute", "PowerShell": "execute", "Shell": "execute", "apply_patch": "edit",
           "WebFetch": "external", "WebSearch": "external", "web_search": "external",
           "Agent": "delegate", "Task": "delegate", "Glob": "read", "Grep": "read", "Delete": "execute"}
OWN = ("xova_read_file", "xova_edit_file", "xova_create_file")
ASK = {"send": "send work outside this computer", "install": "add software", "web": "use the web", "tool": "use a connected tool",
       "write": "change work files", "save": "save to the Git history", "check": "run checks", "look": "look at work files",
       "helper": "start another agent", "other": "run something XOVA does not recognize"}


def answer(tool, decision, message=""):
    """The same answer in the exact form each tool understands."""
    if tool == "cursor":
        said = {"user_message": message, "agent_message": message} if message else {}
        return {"permission": decision, **said}
    if decision == "allow":
        return {}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": message}}


def denied(message, tool="claude-code"):
    return answer(tool, "deny", message)


def _unique(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj))
    return obj


EVENTS = ("PostToolUse", "Stop")  # After an action, and when the tool says it is finished.


def _question(tool, data):
    """Reduce each tool's own message to a session, a folder, a tool name and its input."""
    event = data["hook_event_name"]
    if tool != "cursor":
        if event in EVENTS:
            return data["session_id"], data["cwd"], event, {}, False
        require(event == "PreToolUse" and type(data.get("tool_input")) is dict)
        return data["session_id"], data["cwd"], data["tool_name"], data["tool_input"], True
    folders = data["workspace_roots"]
    require(type(folders) is list and len(folders) == 1, "Open one work folder at a time")
    session, folder = data["conversation_id"], data.get("cwd") or folders[0]
    if event == "beforeShellExecution":
        return session, folder, "Shell", {"command": data["command"]}, True
    if event == "beforeMCPExecution":
        return session, folder, f"mcp__{data.get('mcp_server_name') or 'unnamed'}__{data['tool_name']}", {"input": data["tool_input"]}, True
    if event == "beforeReadFile":
        return session, folder, "Read", {"file_path": data["file_path"]}, False
    # Cursor accepts "ask" here but does not act on it, so XOVA never relies on it.
    require(event == "preToolUse" and type(data.get("tool_input")) is dict)
    values = data["tool_input"]
    path = next((values[key] for key in ("file_path", "path", "target_file") if type(values.get(key)) is str), None)
    return session, folder, data["tool_name"], {**values, **({"file_path": path} if path else {})}, False


def _work(tool, name, values, cwd, scope):
    """The action, file, kinds of work and place of one call. A place of None means the file decides it."""
    root = str(scope.directory)
    if name in ("Bash", "PowerShell", "Shell"):
        # PowerShell has its own language. XOVA only looks for danger there and asks about the rest.
        found = kinds_of(values.get("command"), str(cwd), root)
        return "execute", "", found | ({"other"} if name == "PowerShell" else set()), "work"
    if name == "apply_patch":
        files, removes, creates = patched(values.get("command"))
        places = {classify(scope.relative(str(cwd / file))) for file in files}
        zone = next((z for z in ("outside", "restricted") if z in places), "work") if files else "outside"
        return ("execute", "", {"danger"}, zone) if removes else ("create" if creates else "edit", "", {"write"}, zone)
    if name in ("Glob", "Grep"):
        path = values.get("path")
        return "read", "", {"look"}, "work" if path is None or type(path) is str and inside(path, cwd, root) else "outside"
    action = MAPPING.get(name, "unknown")
    if action in ("read", "create", "edit"):
        path = values.get("file_path") or values.get("notebook_path")
        file = scope.relative(str(cwd / path)) if type(path) is str else ""
        if action == "create" and file:
            try:
                scope.metadata(file)
                action = "edit"
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                file = ""
        return action, file, None if action == "read" else {"write"}, None
    kind = {"external": "web", "delegate": "helper", "execute": "danger"}.get(action, "tool" if name.startswith("mcp__") else "other")
    return action, "", {kind}, "work"


def _commits(root):
    """The commits a push could send. A permission for them does not cover commits added afterwards."""
    if not (root / ".git").exists():
        return None
    env = {"PATH": os.environ.get("PATH", os.defpath), "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    return [subprocess.run(["git", "-C", str(root), *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=5, check=True).stdout
            for args in (("rev-parse", "--revs-only", "HEAD"), ("for-each-ref", "--format=%(objectname) %(refname)", "refs/heads", "refs/tags"))]


def evaluate(vault, raw, tool="claude-code"):
    require(0 < len(raw) <= MAX_INPUT)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    session, folder, name, values, can_ask = _question(tool, data)
    require(type(session) is str and 0 < len(session) <= 512 and type(name) is str)
    client = Client(vault)
    with vault.exclusive():
        try:
            scope = client.scope
        except (OSError, ValueError):
            if client.identity.get("repository_check"):
                client.flag_repository()
                client.poll()
            return denied("Check the approved work folder with your reviewer.", tool)
        cwd = Path(folder)
        if name in EVENTS:
            from . import finish
            point = next(point for point, owner in HOOKS.items() if owner == tool)
            return finish.ran(client, tool, data) if name == "PostToolUse" else finish.stop(client, tool, point, data)
        require(cwd.is_absolute() and cwd.resolve(strict=True).is_relative_to(scope.directory),
                "Open the approved work folder first")
        if name in ["mcp__xova__" + own for own in OWN]:
            return answer(tool, "allow")  # These calls use their own named execution point.
        action, file, kinds, zone = _work(tool, name, values, cwd, scope)
        point = next(point for point, owner in HOOKS.items() if owner == tool)
        # A description beside a command is only for people. Rewording it is not a new request.
        exact = values["command"] if type(values.get("command")) is str and action == "execute" else values
        if kinds and "send" in kinds:
            exact = [exact, _commits(scope.directory)]
        result = Gateway(client, tool=tool, point=point, session=session).dispatch(
            action, file, extra=[name, exact], kinds=kinds, zone=zone, can_ask=can_ask and tool != "codex",
            shown=values["command"][:500] if action == "execute" and type(values.get("command")) is str else name)
        if tool != "cursor" and result.get("status") in ("handed_off", "ask"):
            from .finish import begin
            begin(client, session, kinds, data.get("tool_use_id"))
    if result.get("status") == "handed_off":
        return answer(tool, "allow")
    if result.get("status") == "ask":
        return answer(tool, "ask", f"XOVA: this would {ASK[result['kind']]}. Your work policy asks you to decide.")
    return denied(result.get("message", "XOVA requires review before this tool call."), tool)


def run(directory, pilot, stream, tool="claude-code"):
    from .vault import Vault
    after = False
    try:
        raw = stream.read(MAX_INPUT + 1)
        after = tool != "cursor" and json.loads(raw.decode("utf-8")).get("hook_event_name") in EVENTS
        if after:
            from .finish import wanted
            if not wanted(raw):
                print("{}")
                return 0
        with Vault(directory, pilot=pilot) as vault:
            decision = evaluate(vault, raw, tool)
    except Exception:
        if after:
            print("{}")  # Nothing is about to run. A fault here only means that XOVA has no proof.
            return 0
        decision = denied("XOVA could not verify work access. Check the service or contact your reviewer.", tool)
    print(json.dumps(decision, separators=(",", ":")))
    return 0
