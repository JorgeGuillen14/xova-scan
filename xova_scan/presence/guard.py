"""Stand between any AI app and one of its tool servers, and ask the work policy before each action.

It works for every app that starts tool servers as local programs, also when that app has no checks of its own. The app
starts this program, and this program starts the real one. A refused call never reaches the real program. Anything that
XOVA cannot read or check is refused as well.
"""

import json
import subprocess
import sys
import threading
import uuid

from .hook import MAX_INPUT, _unique, evaluate

# What an app needs to start, stay connected and see what is offered. Everything else is an action, also a method that is new or unknown.
FREE = {"initialize", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list", "logging/setLevel"}
KNOWN = ("jsonrpc", "id", "method", "params", "result", "error")
UNSURE = "XOVA could not verify work access. Check the service or contact your reviewer."


def _refusal(identifier, message, method):
    if method == "tools/call":
        return {"jsonrpc": "2.0", "id": identifier, "result": {"content": [{"type": "text", "text": message}], "isError": True}}
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": -32000, "message": message}}


def check(directory, pilot, session, server, params):
    """None when the policy allows this call, or the reason to show."""
    from .vault import Vault
    try:
        with Vault(directory, pilot=pilot) as vault:
            asked = {"hook_event_name": "PreToolUse", "session_id": session, "cwd": str(_folder(vault)),
                     "tool_name": f"mcp__{server}__{params['name']}", "tool_input": params.get("arguments") or {}}
            said = evaluate(vault, json.dumps(asked).encode(), "mcp-guard")
    except Exception:
        return UNSURE
    return None if said == {} else said["hookSpecificOutput"]["permissionDecisionReason"]


def _folder(vault):
    from .client import Client
    return Client(vault).scope.directory


def forward(line, ask):
    """(what the real program may see, what the app gets back). Rebuilt from what was checked, so both read the same words."""
    try:
        data = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
        if type(data) is not dict or len(line) > MAX_INPUT:
            return None, None
    except (ValueError, RecursionError):
        return None, None
    # Some programs read "Method" as "method". Only the exact words go on, so nothing passes that was not checked.
    data = {key: data[key] for key in KNOWN if key in data}
    method, identifier = data.get("method"), data.get("id")
    answers = method is None and identifier is not None and ("result" in data or "error" in data)  # The app answers the program.
    notes = type(method) is str and method.startswith("notifications/") and "id" not in data
    if not (answers or notes or type(method) is str and method in FREE):
        params = data.get("params")
        if type(method) is not str:
            reason = UNSURE
        elif method != "tools/call":
            reason = ask({"name": method, "arguments": params if type(params) is dict else {}})
        elif type(params) is not dict or type(params.get("name")) is not str or type(params.get("arguments") or {}) is not dict \
                or any(key not in ("name", "arguments") and key.casefold() in ("name", "arguments") for key in params):
            reason = UNSURE
        else:
            reason = ask(params)
        if reason is not None:
            return None, _refusal(identifier, reason, method) if identifier is not None else None
    return json.dumps(data, separators=(",", ":")).encode() + b"\n", None


def run(directory, pilot, server, command, source=None, target=None):
    source, target = source or sys.stdin.buffer, target or sys.stdout.buffer
    session, lock = uuid.uuid4().hex, threading.Lock()
    real = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def back():
        for line in real.stdout:
            with lock:
                target.write(line)
                target.flush()

    reader = threading.Thread(target=back, daemon=True)
    reader.start()
    try:
        for line in iter(lambda: source.readline(MAX_INPUT + 1), b""):
            onward, answer = forward(line, lambda params: check(directory, pilot, session, server, params))
            if answer:
                with lock:
                    target.write(json.dumps(answer, separators=(",", ":")).encode() + b"\n")
                    target.flush()
            if onward:
                real.stdin.write(onward)
                real.stdin.flush()
    except BrokenPipeError:
        pass
    finally:
        try:
            real.stdin.close()
        except BrokenPipeError:
            pass
        try:
            code = real.wait(timeout=5)
        except subprocess.TimeoutExpired:
            real.kill()
            code = real.wait()
        reader.join(timeout=2)
        if not reader.is_alive():
            real.stdout.close()
    return code
