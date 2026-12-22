"""Claude Code PreToolUse adapter. An allowed request returns control to the client's own permission system."""

import json
from pathlib import Path

from .client import Client
from .gateway import Gateway, HOOK
from .wire import require

MAPPING = {"Read": "read", "Edit": "edit", "MultiEdit": "edit", "Write": "create",
           "Bash": "execute", "PowerShell": "execute", "WebFetch": "external", "WebSearch": "external",
           "Agent": "delegate", "Task": "delegate"}


def denied(message):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": message}}


def _unique(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj))
    return obj


def evaluate(vault, raw):
    require(0 < len(raw) <= 256 * 1024)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    require(data["hook_event_name"] == "PreToolUse" and type(data.get("tool_input")) is dict)
    session = data["session_id"]
    require(type(session) is str and 0 < len(session) <= 512)
    client = Client(vault)
    with vault.exclusive():
        try:
            scope = client.scope
        except (OSError, ValueError):
            if client.identity.get("repository_check"):
                client.flag_repository()
                client.poll()
            return denied("Check the approved work folder with your reviewer.")
        cwd = Path(data["cwd"])
        require(cwd.is_absolute() and cwd.resolve(strict=True).is_relative_to(scope.directory),
                "Open the approved work folder first")
        tool = data["tool_name"]
        if tool in ("mcp__xova__xova_read_file", "mcp__xova__xova_edit_file", "mcp__xova__xova_create_file"):
            return {}  # These calls use their own named execution point.
        values = data["tool_input"]
        action = MAPPING.get(tool, "unknown")
        name = ""
        if action in ("read", "create", "edit"):
            path = values.get("file_path")
            name = scope.relative(str(cwd / path)) if type(path) is str else ""
            if action == "create" and name:
                try:
                    scope.metadata(name)
                    action = "edit"
                except FileNotFoundError:
                    pass
                except (OSError, ValueError):
                    name = ""
        gateway = Gateway(client, tool="claude-code", point=HOOK, session=session)
        result = gateway.dispatch(action, name, extra=[tool, values])
    if result.get("status") == "handed_off":
        return {}
    return denied(result.get("message", "XOVA requires review before this tool call."))


def run(directory, pilot, stream):
    from .vault import Vault
    try:
        with Vault(directory, pilot=pilot) as vault:
            decision = evaluate(vault, stream.read(256 * 1024 + 1))
    except Exception:
        decision = denied("XOVA could not verify work access. Check the service or contact your reviewer.")
    print(json.dumps(decision, separators=(",", ":")))
    return 0
