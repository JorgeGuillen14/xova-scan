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

UNSURE = "XOVA could not verify work access. Check the service or contact your reviewer."


def _refusal(identifier, message):
    return {"jsonrpc": "2.0", "id": identifier, "result": {"content": [{"type": "text", "text": message}], "isError": True}}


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
    if data.get("method") == "tools/call":
        params, identifier = data.get("params"), data.get("id")
        if type(params) is not dict or type(params.get("name")) is not str or type(params.get("arguments") or {}) is not dict:
            reason = UNSURE
        else:
            reason = ask(params)
        if reason:
            return None, _refusal(identifier, reason) if identifier is not None else None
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
    return code
