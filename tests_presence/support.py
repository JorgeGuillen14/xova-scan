"""Loopback-free registry double. Uses the real wire signatures and a private temporary vault."""

import copy
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xova_scan.presence import transport, wire
from xova_scan.presence.client import Client
from xova_scan.presence.gateway import Gateway
from xova_scan.presence.vault import Vault, now


def definition():
    return {"name": "Test policy", "mode": "govern", "cache_seconds": 3600,
            "rules": {"read": "allow", "create": "allow", "edit": "approval", "delete": "deny",
                      "execute": "deny", "external": "deny", "delegate": "deny", "unknown": "deny"},
            "offline_read": False, "suspend_on_bypass": False, "suspend_on_risk": False,
            "control": "", "obligation": ""}


def compile_table(policy):
    def entry(action, zone, connection):
        decision = policy["rules"][action] if zone == "work" else "deny"
        if policy["mode"] == "observe":
            return {"decision": "observe", "reason": "would_" + decision}
        if zone != "work":
            return {"decision": "deny", "reason": zone}
        if connection == "offline" and (action != "read" or decision != "allow" or not policy["offline_read"]):
            return {"decision": "deny", "reason": "online_required"}
        return {"decision": decision, "reason": "rule_" + action}
    table = {c: {z: {a: entry(a, z, c) for a in policy["rules"]} for z in ("work", "restricted", "outside")}
             for c in ("online", "offline")}
    if "coding" in policy:
        def answer(kind, connection):
            decision = policy["coding"][kind]
            if policy["mode"] == "observe":
                return {"decision": "observe", "reason": "would_" + decision}
            if connection == "offline" and kind not in ("finish", "proved") and not (kind == "look" and policy["offline_read"] and decision == "allow"):
                return {"decision": "deny", "reason": "online_required"}
            return {"decision": decision, "reason": "kind_" + kind}
        table["coding"] = {c: {k: answer(k, c) for k in policy["coding"]} for c in ("online", "offline")}
    return table


CODING = {"write": "allow", "look": "allow", "check": "allow", "save": "allow", "install": "ask", "send": "approval",
          "web": "ask", "helper": "allow", "tool": "ask", "danger": "deny", "other": "ask", "finish": "deny", "proved": "allow"}


class Registry:
    origin = "https://registry.example.invalid"
    repo = "training/project"

    def __init__(self, ownership="byod"):
        self.key = wire.Ed25519PrivateKey.generate()
        self.pin = wire.public(self.key)
        self.identity = {"org": "org-" + secrets.token_hex(12), "repo": self.repo, "class": ownership,
                         "device": "device-1", "owner": "employee", "agent": "work-agent"}
        self.token = ".".join(("xova1", self.identity["org"], self.pin, secrets.token_urlsafe(32)))
        self.policy = definition()
        self.version = 1
        self.calls = []
        self.events = []
        self.requests = {}
        self.state = "pending"
        self.offline = False
        self.drop_after = self.decline = self.reply_override = self.bundle_override = None

    def bundle(self, current):
        body = {"v": 1, **self.identity, "policy": copy.deepcopy(self.policy), "matrix": compile_table(self.policy),
                "version": self.version, "issued": current, "expires": current + self.policy["cache_seconds"],
                "review_due": current + 90 * 86400}
        if self.bundle_override:
            self.bundle_override(body)
        return wire.signed(self.key, "policy", body)

    def __call__(self, origin, path, envelope):
        if self.offline:
            raise transport.Disconnected()
        assert origin == self.origin
        extras = {}
        if path == "enroll":
            assert envelope["token"] == self.token
            proof = envelope["proof"]
            self.device_key = proof["message"]["public_key"]
            record = wire.verify(self.device_key, "enroll", proof)
            assert record["token_hash"] == wire.digest(self.token.encode())
            kind, challenge = path, wire.digest(proof)
        else:
            assert path == "exchange"
            record = wire.verify(self.device_key, path, envelope)
            kind, challenge, body = record["kind"], wire.digest(envelope), record["body"]
            assert record["org"] == self.identity["org"] and record["device"] == self.identity["device"]
            if self.decline and kind == "event":
                code, self.decline = self.decline, None
                raise transport.Declined(code, "Declined test record")
            if kind == "event":
                assert body["seq"] == len(self.events) + 1
                self.events.append(copy.deepcopy(body))
                extras = {"accepted": wire.digest(body), "duplicate": False}
            elif kind == "request":
                request = body["request"]
                state, prior = self.requests.setdefault(request, ("pending", copy.deepcopy(body)))
                assert prior == body
                extras = {"request": request, "decision": state}
            elif kind == "redeem":
                request = body["request"]
                assert self.requests[request] == ("approved", body)
                self.requests[request] = ("used", body)
                extras = {"request": request, "decision": "permit", "request_hash": body["request_hash"]}
            elif kind == "rotate":
                proof = wire.verify(body["new_key"], "rotate", body["proof"])
                assert proof["old_key"] == self.device_key and proof["new_key"] == body["new_key"]
                self.device_key = body["new_key"]
            elif kind == "retire":
                self.state = "revoked"
            else:
                assert kind == "poll"
        self.calls.append((kind, copy.deepcopy(record)))
        reply = {"v": 1, **self.identity, "now": (current := now()), "state": self.state, "seq": len(self.events),
                 "last_hash": wire.digest(self.events[-1]) if self.events else None, "challenge": challenge, **extras}
        if self.state == "active":
            reply["bundle"] = self.bundle(current)  # One moment for both, as the real registry does.
        if self.drop_after == kind:
            self.drop_after = None
            raise transport.Disconnected()
        if self.reply_override:
            self.reply_override(reply)
        return wire.signed(self.key, "reply", reply)


class PresenceCase(unittest.TestCase):
    ownership = "byod"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.work = self.base / "sample folder"
        self.work.mkdir()
        self.state = self.base / "private state"
        mock = patch("xova_scan.presence.vault._key", return_value=secrets.token_bytes(32))
        mock.start()
        self.addCleanup(mock.stop)
        self.vault = Vault(self.state, create=True)
        self.addCleanup(self.vault.close)
        self.registry = Registry(self.ownership)
        self.client = Client(self.vault, request=self.registry)
        self.gateway = Gateway(self.client, session="test-session")

    def prepare(self):
        r = self.registry
        self.client.prepare(r.origin, r.token, self.work, r.repo, self.ownership)

    def admit(self):
        self.prepare()
        assert self.client.enroll()["state"] == "pending"
        self.registry.state = "active"
        self.client.poll()
