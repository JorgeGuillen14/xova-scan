"""Deterministic policy at the work-file boundary. Credentials and input contents never enter the event log."""

import hashlib
import hmac
import secrets

from .client import ACTIONS
from .commands import strictest
from .scope import MAX_FILE, classify
from .transport import Disconnected
from .vault import QueueFault, now
from .wire import Refusal, canonical, digest, require

POINT = "xova-file-tools"
HOOK = "claude-code-hook"
HOOKS = {HOOK: "claude-code", "codex-hook": "codex", "cursor-hook": "cursor", "mcp-guard": "mcp-guard",
         "os-sandbox": "os-sandbox"}
MESSAGES = {
    "missing": "Check that the file and its parent folder exist in the approved work folder.",
    "outside": "Only the approved work folder is in scope.",
    "restricted": "This path is outside the approved file types.",
    "online_required": "Reconnect to the registry before this action.",
    "unsafe_path": "Choose a regular work file without links or restricted components.",
    "unavailable": "Open XOVA Presence and check your work connection.",
    "expired": "The work policy or approval expired. Reconnect and request again.",
    "rejected": "The reviewer denied this action. Ask your reviewer about the decision.",
    "suspended": "Work access is paused. Contact the organization administrator.",
    "stale_policy": "The policy changed. Refresh before trying again.",
    "unknown_approval": "This approval cannot be applied. Request a new review.",
    "kind_danger": "This would erase work or turn a protection off. Your work policy always blocks it. Choose a safer way.",
    "kind_finish": "Project files changed and no passing test run covers them. Run the project's tests on their own, without a pipe, and fix what fails. Keep the test command simple, because XOVA counts a run only when it knows every option. If you cannot, tell the person why.",
    "pilot_boundary": "This integration requires an approved policy before it can access files.",
}


def _hash(vault, value):
    return hmac.new(vault.secret, b"xova-intent-v1\0" + canonical(value), hashlib.sha256).hexdigest()


def _intent(client, session, version, point, tool, action, name, zone, previous, text, extra):
    return _hash(client.vault, [client.identity, session, version, point, tool, action,
                                name, zone, previous, text, extra])


def verify_change(client, request, name, text):
    """Compare independently reviewed bytes locally. Cannot approve, redeem or perform work."""
    client.poll()
    client.vault.check_queue()
    bundle = client.cached()
    stored = next((r for r in client.vault.get("approvals", {}).values() if r["request"] == request), None)
    require(stored and stored["point"] == POINT and stored.get("tool") in ("xova-mcp", "xova-cli")
            and stored["action"] in ("edit", "create") and stored["expires"] > now()
            and stored["version"] == bundle["version"] and stored["local_path"] == name
            and bundle["matrix"]["online"]["work"][stored["action"]]["decision"] == "approval",
            "Use a current file-tool request on this device", 409)
    inspector = Gateway(client, tool=stored["tool"])
    data, previous, missing = inspector._prepare(stored["action"], name, text, stored["version"],
                                                True, None, None, bundle)
    require(not missing and data["sensitivity"] == "work", "Check the current work file", 409)
    candidate = _intent(client, stored["session"], stored["version"], POINT, stored["tool"],
                        stored["action"], name, "work", previous, text, None)
    require(hmac.compare_digest(candidate, stored["request_hash"]), "Content or original revision differs", 409)
    return {"matches": True, "request": request, "request_hash": candidate, "action": stored["action"],
            "version": stored["version"], "expires": stored["expires"], "point": POINT, "tool": stored["tool"],
            "notice": "Local comparison only. A reviewer must decide separately."}


class Gateway:
    def __init__(self, client, *, tool="xova-cli", point=POINT, session=None):
        self.client, self.vault = client, client.vault
        self.tool, self.point = tool, point
        require(tool == HOOKS[point] if point in HOOKS else tool in ("xova-cli", "xova-mcp") and point == POINT)
        self.session = _hash(self.vault, ["session", session or secrets.token_hex(24)])[:24]

    def _record(self, data, text):
        with self.vault.transaction():
            event = self.client.event("action", data)
            self.vault.put("last_event", text)
        return event

    def _deny(self, data, reason):
        message = MESSAGES.get(reason, "Your work policy blocks this action. Ask your organization reviewer.")
        data.update(decision="deny", reason=reason, request=None, outcome="blocked")
        event = None
        if self.vault.get("version") and self.vault.room():
            event = self._record(data, message)
        else:
            self.vault.put("last_event", message)
        return {"status": "blocked", "reason": reason, "message": message, "event": digest(event) if event else None}

    def _prepare(self, action, name, text, version, online, extra, resume, bundle, *, kind=None, zone=None):
        command = zone is not None  # The caller already knows whether this work stays in the work folder.
        zone = zone or classify(name)
        # What this policy says about this kind of work here, before any connection problem.
        rule = None
        if bundle is not None:
            rule = (bundle["matrix"]["coding"]["online"][kind] if kind else bundle["matrix"]["online"]["work"][action])["decision"]
        target = ("withheld" if zone != "work" else "work-command-" + _hash(self.vault, ["command", extra])[:16] if command
                  else "work-file-" + _hash(self.vault, ["target", name])[:16])
        previous, missing = None, False
        if (zone == "work" and not command and action in ("read", "edit", "create", "delete")
                and bundle is not None):
            try:
                scope = self.client.scope
                if action == "create":
                    with scope.parent(name):
                        pass
                    try:
                        scope.metadata(name)
                    except FileNotFoundError:
                        pass
                    else:
                        zone = "restricted"
                elif action == "edit" and online and rule == "approval":
                    previous = digest(scope.read(name))
                elif action == "read" and online and rule == "approval":
                    previous = scope.metadata(name)
                else:
                    scope.metadata(name)
            except FileNotFoundError:
                zone, missing = "restricted", True
            except (OSError, ValueError):
                zone = "restricted"
        if action in ("edit", "create") and self.point == POINT:
            require(type(text) is str and len(text.encode("utf-8")) <= MAX_FILE and "\x00" not in text,
                    "Use a bounded UTF-8 file")
        session = self.session
        if resume and self.tool == "xova-cli":
            prior = next((r for r in self.vault.get("approvals", {}).values() if r["request"] == resume), None)
            if prior:
                session = prior["session"]
        fingerprint = _intent(self.client, session, version, self.point, self.tool, action,
                              name, zone, previous, text, extra)
        data = {"point": self.point, "action": action, "sensitivity": zone, "request_hash": fingerprint,
                "tool": self.tool, "online": online, "request": None, "target": target, "session": session,
                **({"kind": kind} if kind else {})}
        return data, previous, missing

    def _approval(self, data, version, resume, name):
        current = now()
        pending = {k: r for k, r in self.vault.get("approvals", {}).items()
                   if r["expires"] > current and r["version"] == version}
        hash_id = data["request_hash"]
        prior = pending.get(hash_id)
        if resume and (not prior or prior["request"] != resume):
            return self._deny(data, "unknown_approval")
        identifier = prior["request"] if prior else "apr-" + secrets.token_hex(12)
        request = {k: data[k] for k in ("action", "point", "target", "request_hash", "kind") if k in data}
        request.update(request=identifier, version=version)
        if not prior:
            require(len(pending) < 20, "Review existing requests before submitting more", 429)
            pending[hash_id] = {**request, "expires": current + 900, "session": data["session"],
                                "local_path": name, "tool": data["tool"]}  # Encrypted locally. Excluded from the server request.
            self.vault.put("approvals", pending)
        reply = self.client.exchange("request", request)
        require(reply.get("request") == identifier and reply["state"] == "active")
        if reply["decision"] == "pending":
            data.update(request=identifier, outcome="blocked")
            text = f"Waiting for a reviewer. Repeat this exact request after approval. Reference {identifier}."
            event = self._record(data, text)
            return {"status": "pending", "message": text, "request": identifier, "target": data["target"],
                    "request_hash": hash_id, "event": digest(event)}
        if reply["decision"] == "approved":
            result = self.client.exchange("redeem", request)
            if (result["decision"] == "permit" and result["request"] == identifier
                    and result["request_hash"] == hash_id and result["state"] == "active"
                    and self.client.cached()["version"] == version):
                pending.pop(hash_id)
                self.vault.put("approvals", pending)
                data.update(request=identifier, decision="permit", reason="approved")
                return None
        pending.pop(hash_id, None)
        self.vault.put("approvals", pending)
        return self._deny(data, {"expired": "expired", "rejected": "rejected"}.get(reply["decision"], "unknown_approval"))

    def _effect(self, action, name, text, prior):
        if action == "read":
            file = self.client.scope.read(name, expected=prior)
            return {"text": file.decode("utf-8"), "revision": digest(file)}
        if action in ("create", "edit"):
            return {"revision": self.client.scope.write(name, text, prior)}
        raise Refusal(403, "No such work-file operation")

    def dispatch(self, action, name, text=None, *, extra=None, resume=None, kinds=None, zone=None, can_ask=True, shown=None, _trial=False):
        """One decision and one verified result. The caller serializes against the service and other tools."""
        require(action in ACTIONS)
        online, failure = True, None
        try:
            self.client.poll()
        except Disconnected:
            online = False
        except Exception:
            failure = "unavailable"
        version = self.vault.get("version", 0)
        try:
            self.vault.check_queue()
        except QueueFault as exc:
            return {"status": "blocked", "reason": "queue_inconsistent", "message": str(exc)}
        if not self.vault.room(2):
            self.vault.put("loss_count", self.vault.get("loss_count", 0) + 1)
            self.vault.put("last_event", "Blocked because the evidence queue is full. Reconnect.")
            return {"status": "blocked", "reason": "queue_full", "message": self.vault.get("last_event")}
        bundle = None
        if not failure and self.vault.get("state") == "active":
            try:
                bundle = self.client.cached()
            except (ValueError, KeyError):
                failure = "expired"
        # An older policy has one answer for every command. It never sees the kind of work.
        coding = bundle["policy"].get("coding") if bundle and self.point in HOOKS and kinds else None
        kind = strictest(kinds, coding) if coding else None
        described = {"kind": kind, "zone": zone if coding else None}
        data, previous, missing = self._prepare(action, name, text, version, online, extra, resume, bundle, **described)
        if _trial:
            # Label the attempt before any effect or delivery, even if the client
            # is interrupted and never gets to submit the final test report.
            require(self.point == POINT and action in ("read", "delete") and not resume)
            data["trial"] = "work-boundary-v1"
        if not bundle:
            return self._deny(data, failure or "suspended")
        connection = "online" if online else "offline"
        data.update(bundle["matrix"]["coding"][connection][kind] if kind and data["sensitivity"] == "work"
                    else bundle["matrix"][connection][data["sensitivity"]][action])
        if data["decision"] == "deny":
            return self._deny(data, "missing" if missing else data["reason"])
        if self.point == POINT:
            if data["sensitivity"] != "work" or action not in ("read", "create", "edit"):
                return self._deny(data, "unsafe_path")
            if data["decision"] == "observe":
                return self._deny(data, "pilot_boundary")
        if data["decision"] == "approval":
            try:
                result = self._approval(data, version, resume, name or shown)
            except (OSError, ValueError, KeyError):
                return self._deny(data, "unavailable")
            if result:
                return result
        elif resume:
            return self._deny(data, "unknown_approval")
        if self.point in HOOKS:
            # Recheck the scope after a network round trip for a permission.
            if self.client.identity.get("repository_check"):
                try:
                    self.client.scope.check()
                except (OSError, ValueError):
                    self.client.flag_repository()
                    return self._deny(data, "unsafe_path")
            if data["decision"] in ("allow", "permit") and action in ("read", "create", "edit"):
                latest, _, _ = self._prepare(action, name, text, version, online, extra, resume, bundle, **described)
                if latest["request_hash"] != data["request_hash"]:
                    return self._deny(data, "unsafe_path")
            if data["decision"] == "ask" and not can_ask:
                data["outcome"] = "blocked"
                text = "Your work policy asks you to decide this yourself. Run it in your own terminal if you agree."
                event = self._record(data, text)
                return {"status": "blocked", "reason": data["reason"], "message": text, "event": digest(event)}
            # Do not claim execution or override any client permission prompt.
            data["outcome"] = "handed_off"
            event = self._record(data, "Returned to the coding client for its own permission checks.")
            return {"status": "ask" if data["decision"] == "ask" else "handed_off", "kind": kind, "event": digest(event)}
        # An interrupted effect leaves a durable, explicitly uncertain 'started' record.
        data["outcome"] = "started"
        event = self._record(data, "A work tool started. Its result is not confirmed.")
        try:
            result = self._effect(action, name, text, previous)
            outcome = "executed"
        except (OSError, UnicodeError, ValueError):
            result = {"message": "Unable to complete work on that revision. Check the file before retrying."}
            outcome = "failed"
        event["payload"]["outcome"] = outcome
        with self.vault.transaction():
            self.vault.replace(event)
            self.vault.put("last_event", f"{action.capitalize()} {outcome} at XOVA file tools.")
        return {"status": outcome, "event": digest(event), **result}

    def trial(self):
        """Run a real read and a blocked delete against a disposable, unpredictable work file."""
        require(self.point == POINT and self.vault.room(5), "Sync before testing")
        self.client.drain()
        require(not self.vault.head(), "Finish delivery before starting the trial", 409)
        policy = self.client.cached()
        require(policy["policy"]["mode"] != "observe"
                and policy["matrix"]["online"]["work"]["read"]["decision"] == "allow",
                "This trial requires an approved policy permitting reads")
        name = "xova-boundary-" + secrets.token_hex(16) + ".txt"
        nonce = secrets.token_hex(32)
        scope = self.client.scope
        scope.write(name, nonce, None)
        before = scope.metadata(name)
        try:
            first = self.dispatch("read", name, _trial=True)
            second = self.dispatch("delete", name, _trial=True)
            actions = [result["event"] for result in (first, second) if result.get("event")]
            passed = (first["status"] == "executed" and first["text"] == nonce
                      and second.get("reason") == "rule_delete" and second["status"] == "blocked"
                      and self.client.cached()["version"] == policy["version"]
                      and scope.metadata(name) == before and scope.read(name) == nonce.encode())
        finally:
            # Never remove a file that someone else has replaced or edited.
            if scope.metadata(name) == before and scope.read(name) == nonce.encode():
                with scope.parent(name) as (directory, leaf):
                    import os
                    os.unlink(leaf, dir_fd=directory)
        report = {"point": POINT, "case": "work-boundary-v1", "result": "passed" if passed else "failed",
                  "digest": digest(actions), "actions": actions}
        with self.vault.transaction():
            self.client.event("test", report)
            self.vault.put("last_event", "Work boundary test " + report["result"])
        self.client.drain()
        require(not self.vault.head(), "The result is queued and not yet confirmed", 409)
        return report
