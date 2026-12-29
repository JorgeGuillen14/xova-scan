"""The guard in front of a tool server. A refused or unreadable call never reaches the real program."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xova_scan.presence import guard

REAL = [sys.executable, "-c", "import sys\nfor line in sys.stdin: print(line, end='', flush=True)"]  # Says back what reached it.


def call(name="delete", identifier=1, **extra):
    return json.dumps({"jsonrpc": "2.0", "id": identifier, "method": "tools/call", "params": {"name": name, "arguments": {}, **extra}}).encode() + b"\n"


class GuardTests(unittest.TestCase):
    def folder(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        return Path(made.name).resolve()

    def swap(self, place, name, value):
        change = patch.object(place, name, value)
        change.start()
        self.addCleanup(change.stop)

    def through(self, *lines, reason=None):
        self.swap(guard, "check", lambda directory, pilot, session, server, params: reason if params["name"] == "delete" else None)
        out = io.BytesIO()
        assert guard.run(None, True, "files", REAL, io.BytesIO(b"".join(lines)), out) == 0
        return [json.loads(line) for line in out.getvalue().splitlines()]

    def test_a_refused_call_gets_an_answer_and_never_reaches_the_program(self):
        said = self.through(call(), call("read", 2), reason="Blocked")
        by_id = {item["id"]: item for item in said}
        assert len(said) == 2 and "method" not in by_id[1] and by_id[1]["result"] == {"content": [{"type": "text", "text": "Blocked"}], "isError": True}
        assert by_id[2]["method"] == "tools/call"

    def test_what_cannot_be_read_for_sure_is_dropped(self):
        for line in [
            b"not json\n", b"[" + call().strip() + b"]\n", b"\xff\xfe\n",
            b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"delete"}}\n',  # Two readers could read this differently.
            json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "delete"}}).encode() + b"\n",  # Nobody waits for an answer.
        ]:
            with self.subTest(line=line):
                assert self.through(line, reason="Blocked") == []

    def test_a_malformed_call_is_refused(self):
        for params in [None, [], {"name": 3}, {"name": "read", "arguments": "x"}]:
            with self.subTest(params=params):
                line = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params}).encode() + b"\n"
                assert self.through(line)[0]["result"]["isError"] is True

    def test_everything_else_passes_unchanged(self):
        message = {"jsonrpc": "2.0", "id": "a", "method": "initialize", "params": {"clientInfo": {"name": "é"}}}
        assert self.through(json.dumps(message).encode() + b"\n") == [message]

    def test_without_a_working_connection_nothing_runs(self):
        tmp_path = self.folder()
        out = io.BytesIO()
        guard.run(tmp_path / "no vault", True, "files", REAL, io.BytesIO(call("read")), out)
        assert json.loads(out.getvalue())["result"] == {"content": [{"type": "text", "text": guard.UNSURE}], "isError": True}

    def test_every_other_method_is_checked_too(self):
        for method in ["resources/read", "prompts/get", "completion/complete", "vendor/erase", "Tools/Call"]:
            with self.subTest(method=method):
                asked = []
                self.swap(guard, "check", lambda directory, pilot, session, server, params: asked.append(params["name"]) or "Blocked")
                out = io.BytesIO()
                guard.run(None, True, "files", REAL, io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}).encode() + b"\n"), out)
                assert asked == [method] and json.loads(out.getvalue()) == {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "Blocked"}}

    def test_a_message_without_a_clear_method_never_passes(self):
        for message in [{"id": 1, "method": 7}, {"id": 1}, {"method": None}]:
            with self.subTest(message=message):
                assert all("error" in said for said in self.through(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n"))

    def test_the_app_can_answer_the_program_and_send_notes(self):
        messages = [{"jsonrpc": "2.0", "id": 3, "result": {}}, {"jsonrpc": "2.0", "method": "notifications/initialized"}]
        assert self.through(*[json.dumps(m).encode() + b"\n" for m in messages], reason="Blocked") == messages

    def test_a_name_in_other_letters_never_slips_through(self):
        """Some programs read "Method" as "method". XOVA sends on only the words that it checked."""
        def never(params):
            raise AssertionError("ping needs no check")
        onward, answer = guard.forward(b'{"id":1,"method":"ping","Method":"tools/call","params":{"name":"delete"}}', never)
        assert json.loads(onward) == {"id": 1, "method": "ping", "params": {"name": "delete"}} and answer is None
        onward, _ = guard.forward(b'{"id":1,"result":{},"METHOD":"tools/call"}', never)
        assert "METHOD" not in json.loads(onward)
        onward, answer = guard.forward(b'{"id":1,"method":"tools/call","params":{"name":"read","Name":"delete"}}', lambda params: None)
        assert onward is None and answer["result"]["isError"]
        onward, answer = guard.forward(b'{"id":1,"method":"tools/call","params":{"name":"run","Arguments":{"cmd":"rm"}}}', lambda params: None)
        assert onward is None and answer["result"]["isError"], "The policy would not have seen these arguments"

    def test_a_refusal_without_words_is_still_a_refusal(self):
        onward, answer = guard.forward(b'{"id":1,"method":"tools/call","params":{"name":"delete"}}', lambda params: "")
        assert onward is None and answer["result"]["isError"]


if __name__ == "__main__":
    unittest.main()
