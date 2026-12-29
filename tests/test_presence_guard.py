"""The guard in front of a tool server. A refused or unreadable call never reaches the real program."""

import io
import json
import sys

import pytest

from xova_scan.presence import guard

REAL = [sys.executable, "-c", "import sys\nfor line in sys.stdin: print(line, end='', flush=True)"]  # Says back what reached it.


def call(name="delete", identifier=1, **extra):
    return json.dumps({"jsonrpc": "2.0", "id": identifier, "method": "tools/call", "params": {"name": name, "arguments": {}, **extra}}).encode() + b"\n"


def through(monkeypatch, *lines, reason=None):
    monkeypatch.setattr(guard, "check", lambda directory, pilot, session, server, params: reason if params["name"] == "delete" else None)
    out = io.BytesIO()
    assert guard.run(None, True, "files", REAL, io.BytesIO(b"".join(lines)), out) == 0
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_a_refused_call_gets_an_answer_and_never_reaches_the_program(monkeypatch):
    said = through(monkeypatch, call(), call("read", 2), reason="Blocked")
    by_id = {item["id"]: item for item in said}
    assert len(said) == 2 and "method" not in by_id[1] and by_id[1]["result"] == {"content": [{"type": "text", "text": "Blocked"}], "isError": True}
    assert by_id[2]["method"] == "tools/call"


@pytest.mark.parametrize("line", [
    b"not json\n", b"[" + call().strip() + b"]\n", b"\xff\xfe\n",
    b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"delete"}}\n',  # Two readers could read this differently.
    json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "delete"}}).encode() + b"\n",  # Nobody waits for an answer.
])
def test_what_cannot_be_read_for_sure_is_dropped(monkeypatch, line):
    assert through(monkeypatch, line, reason="Blocked") == []


@pytest.mark.parametrize("params", [None, [], {"name": 3}, {"name": "read", "arguments": "x"}])
def test_a_malformed_call_is_refused(monkeypatch, params):
    line = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params}).encode() + b"\n"
    assert through(monkeypatch, line)[0]["result"]["isError"] is True


def test_everything_else_passes_unchanged(monkeypatch):
    message = {"jsonrpc": "2.0", "id": "a", "method": "initialize", "params": {"clientInfo": {"name": "é"}}}
    assert through(monkeypatch, json.dumps(message).encode() + b"\n") == [message]


def test_without_a_working_connection_nothing_runs(tmp_path):
    out = io.BytesIO()
    guard.run(tmp_path / "no vault", True, "files", REAL, io.BytesIO(call("read")), out)
    assert json.loads(out.getvalue())["result"] == {"content": [{"type": "text", "text": guard.UNSURE}], "isError": True}
