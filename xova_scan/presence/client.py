"""Authenticated client, policy cache and ordered delivery. Mutating callers hold Vault.exclusive()."""

import platform
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import GITHUB_NOTICE, NOTICE, PRIVACY, __version__, transport
from .commands import ANSWERS, FIXED, KINDS, NEVER_AUTOMATIC
from .discover import changes, discover
from .scope import Scope, root_info
from .vault import MAX_ARCHIVED, MAX_ARCHIVE_BYTES, QueueFault, now
from .wire import (HASH, Refusal, b64, decode, digest, fields, integer, label, matching, public, require, signed, verify)

MAX_AGE = 7 * 86400
ACTIONS = ("read", "create", "edit", "delete", "execute", "external", "delegate", "unknown")
ZONES = ("work", "restricted", "outside")
IDENTITY = ("org", "device", "owner", "agent", "repo", "class")


def _private(vault, name="private"):
    return Ed25519PrivateKey.from_private_bytes(decode(vault.get(name), 32))


def _validate_bundle(pin, envelope, identity, prior, *, at):
    message = verify(pin, "policy", envelope)
    fields(message, "v", *IDENTITY, "version", "issued", "expires", "review_due", "policy", "matrix",
           optional=("repository_check",))
    require(message.get("repository_check") == identity.get("repository_check"),
            "Policy work folder requirements changed", 403)
    require(integer(message["v"]) == 1 and all(message[k] == identity[k] for k in IDENTITY), "Policy scope changed", 403)
    version = integer(message["version"], 1)
    issued, expires = integer(message["issued"]), integer(message["expires"])
    require(version >= prior and issued <= at + 300 and 0 < expires - issued <= 86400
            and at < expires, "Expired or downgraded policy", 403)
    definition = fields(message["policy"], "name", "mode", "cache_seconds", "offline_read",
                        "suspend_on_bypass", "suspend_on_risk", "control", "obligation", "rules",
                        optional=("coding", "told"))
    label(definition["name"])
    for name in ("control", "obligation"):
        if definition[name] != "":
            matching(definition[name])
    mode = definition["mode"]
    require(mode in ("observe", "govern", "autopilot")
            and min(integer(message["review_due"]), issued + integer(definition["cache_seconds"], 60, 86400)) == expires
            and all(type(definition[k]) is bool for k in ("offline_read", "suspend_on_bypass", "suspend_on_risk"))
            and (mode == "autopilot" or not (definition["suspend_on_bypass"] or definition["suspend_on_risk"])),
            "Unsupported work policy", 403)
    rules = fields(definition["rules"], *ACTIONS)
    for action, configured in rules.items():
        require(configured in ("allow", "deny", "approval")
                and (action in ("read", "create", "edit") or configured == "deny")
                and (action != "edit" or configured != "allow"), "Unsupported permission in work policy", 403)
    coding = definition.get("coding")
    if "coding" in definition:
        fields(coding, *KINDS)
        require(all(answer in FIXED.get(kind, ANSWERS) for kind, answer in coding.items())
                and all(coding[kind] != "allow" for kind in NEVER_AUTOMATIC), "Unsupported permission in work policy", 403)
    if "told" in definition:
        require(type(definition["told"]) is list and 0 < len(definition["told"]) <= 40, "Unsupported rules in work policy", 403)
        for rule in definition["told"]:
            fields(rule, "id", "text", "source")
            for name, limit in (("id", 200), ("text", 500), ("source", 200)):
                label(rule[name], limit)
        require(len({rule["id"] for rule in definition["told"]}) == len(definition["told"]), "Unsupported rules in work policy", 403)
    # The signed table must describe exactly the human-reviewed policy. Do not
    # execute an inconsistent compilation, even if it bears a registry signature.
    matrix = fields(message["matrix"], "online", "offline", *(("coding",) if coding else ()))
    if coding:
        for connection, answers in fields(matrix["coding"], "online", "offline").items():
            for kind, rule in fields(answers, *KINDS).items():
                if mode == "observe":
                    expected = {"decision": "observe", "reason": "would_" + coding[kind]}
                elif connection == "offline" and kind not in ("finish", "proved") and not (
                        kind == "look" and definition["offline_read"] and coding[kind] == "allow"):
                    expected = {"decision": "deny", "reason": "online_required"}
                else:
                    expected = {"decision": coding[kind], "reason": "kind_" + kind}
                require(rule == expected, "Decision table differs from the approved policy", 403)
    for connection in ("online", "offline"):
        zones = matrix[connection]
        fields(zones, *ZONES)
        for zone, actions in zones.items():
            fields(actions, *ACTIONS)
            for action, rule in actions.items():
                configured = rules[action] if zone == "work" else "deny"
                if mode == "observe":
                    decision, reason = "observe", "would_" + configured
                elif zone != "work":
                    decision, reason = "deny", zone
                elif connection == "offline" and not (action == "read" and definition["offline_read"]
                                                      and configured == "allow"):
                    decision, reason = "deny", "online_required"
                else:
                    decision, reason = configured, "rule_" + action
                require(rule == {"decision": decision, "reason": reason},
                        "Decision table differs from the approved policy", 403)
    return message


def invitation(origin, token, repo, ownership):
    transport.origin(origin)
    require(ownership in NOTICE, "Select the approved device class")
    matching(repo, r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}/[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
    parts = token.split(".")
    require(len(parts) == 4 and parts[0] == "xova1", "Use the one-time enrollment invitation")
    _, org, pin, nonce = parts
    matching(org, r"org-[0-9a-f]{24}")
    decode(pin, 32)
    decode(nonce, 32)
    return org, pin


class Client:
    def __init__(self, vault, *, request=transport.request):
        self.vault, self.request = vault, request

    @property
    def identity(self):
        data = self.vault.get("identity")
        require(data, "Finish enrollment before using this integration", 403)
        return data

    @property
    def scope(self):
        expected = self.vault.get("identity") or self.vault.get("expected") or {}
        scope = Scope(self.vault.get("scope"), on_unavailable=self.flag_repository if self.vault.get("identity") else None)
        require(scope.github_repo == (expected.get("repo") if expected.get("repository_check") else None),
                "Check this work folder's enrollment", 403)
        return scope

    def prepare(self, origin, token, directory, repo, ownership, *, check_github_origin=False):
        require(not self.vault.get("identity") and not self.vault.get("claim"), "Already enrolled")
        org, pin = invitation(origin, token, repo, ownership)
        require(type(check_github_origin) is bool and not (ownership == "limited" and check_github_origin),
                "Limited scope cannot inspect Git configuration")
        info = root_info(directory, self.vault.root, github_repo=repo if check_github_origin else None)
        binding = {"repository_check": "github_origin"} if check_github_origin else {}
        key = Ed25519PrivateKey.generate()
        proof = signed(key, "enroll", {"v": 1, "org": org, "public_key": public(key), "token_hash": digest(token.encode()),
                                        "class": ownership, "repo": repo, **binding,
                                        "os": platform.system(), "version": __version__, "nonce": secrets.token_hex(32)})
        with self.vault.transaction():
            self.vault.put("scope", info)
            self.vault.put("origin", origin.rstrip("/"))
            self.vault.put("private", b64(key.private_bytes_raw()))
            self.vault.put("signer", pin)
            self.vault.put("expected", {"org": org, "repo": repo, "class": ownership, **binding})
            self.vault.put("claim", {"token": token, "proof": proof})
            self.vault.put("state", "enrolling")
            self.vault.put("consented", now())

    def enroll(self):
        claim = self.vault.get("claim")
        require(claim, "No invitation waiting")
        if self.vault.get("expected").get("repository_check"):
            self.scope.check()
        reply = self.request(self.vault.get("origin"), "enroll", claim)
        result = self._reply(reply, digest(claim["proof"]), self.vault.get("expected"))
        require(result["state"] in ("pending", "registered") and result["seq"] == 0,
                "A new device must wait for independent review", 403)
        with self.vault.transaction():
            self.vault.put("identity", {k: result[k] for k in (*IDENTITY, "repository_check") if k in result})
            self.vault.put("claim", None)
            self._save(result)
        return self.poll() if result["state"] == "registered" else result

    def _reply(self, envelope, challenge, expected):
        result = verify(self.vault.get("signer"), "reply", envelope)
        require(result["challenge"] == challenge and integer(result["v"]) == 1
                and abs(now() - integer(result["now"])) <= 300
                and result["now"] >= self.vault.get("server_time", 0) - 2
                and all(k in result and result[k] == v for k, v in expected.items()), "Registry reply does not match this request", 403)
        require(result.get("repository_check") == expected.get("repository_check"),
                "Repository verification requirement changed", 403)
        require(result["state"] in ("pending", "active", "suspended", "revoked", "rejected")
                or result["state"] == "registered" and self.vault.get("claim"), "Unsupported device state", 403)
        for name in ("device", "owner", "agent"):
            matching(result[name])
        integer(result["seq"])
        if result["seq"]:
            matching(result["last_hash"], HASH)
        if result["state"] == "active":
            bundle = _validate_bundle(self.vault.get("signer"), result["bundle"], result,
                                      self.vault.get("version", 0), at=now())
            require(bundle["issued"] == result["now"] and bundle["expires"] > result["now"], "Stale policy")
            fingerprint = digest([bundle["policy"], bundle["matrix"]])
            if self.vault.get("version") == bundle["version"]:
                require(fingerprint == self.vault.get("policy_digest"), "Policy changed without a new version", 403)
        return result

    def _confirm(self, result):
        confirmed = integer(self.vault.get("confirmed", 0))
        require(result["seq"] in (confirmed, confirmed + 1), "Registry sequence changed. Stop and reconcile.", 409)
        if result["seq"] == confirmed + 1:
            head = self.vault.head()
            require(head and head["seq"] == result["seq"] and digest(head) == result["last_hash"],
                    "Evidence cannot be reconciled", 409)
            self.vault.accepted(head)
        else:
            require(result["last_hash"] == self.vault.get("confirmed_hash"), "Registry event digest changed", 409)

    def _save(self, result):
        try:
            self._confirm(result)
        except (ValueError, InvalidTag):
            # A signed terminal response revokes work even when the local
            # evidence cursor no longer agrees. Leave the queue untouched.
            if result["state"] not in ("revoked", "rejected"):
                raise
            self.vault.put("delivery_conflict", True)
        if result["state"] == "active":
            msg = result["bundle"]["message"]
            self.vault.put_current("version", msg["version"])
            self.vault.put_current("bundle", result["bundle"])
            self.vault.put_current("policy_digest", digest([msg["policy"], msg["matrix"]]))
        else:
            self.vault.put_current("bundle", None)
        # Previous local filenames are no longer needed after cancellation or expiry.
        requests = self.vault.get("approvals", {})
        active_version = result["bundle"]["message"]["version"] if result["state"] == "active" else None
        current = {k: row for k, row in requests.items() if row["version"] == active_version and row["expires"] > now()}
        if len(current) != len(requests):
            self.vault.put("approvals", current)
        if result["state"] in ("revoked", "rejected"):
            self._disconnect()
            self.vault.put("private", None)
            self.vault.put("next_private", None)
            if self.vault.get("tools"):
                self.vault.put("cleanup", self.vault.get("scope")["path"])  # The folder was out of reach. Try again later.
            self.vault.put("scope", None)
            self.vault.put("last_event", "Offboarded. Remove the local hook, work tools and service definitions.")
        self.vault.put_current("state", result["state"])
        self.vault.put_current("server_time", result["now"])
        self.vault.put_current("last_contact", now())
        self.vault.put_current("error", None)

    def _disconnect(self):
        """An offboarded person keeps their files without XOVA's rules or checks in them."""
        if self.vault.get("everywhere"):
            from . import everywhere
            try:
                everywhere.disconnect(self)
            except Exception:
                self.vault.put("last_event", "Offboarded. Remove the XOVA parts from your AI tool settings.")
        if self.vault.get("tools"):
            from .connect import disconnect
            try:
                disconnect(self)
            except Exception:
                self.vault.put("last_event", "Offboarded. Remove the XOVA parts from your AI tool settings.")

    def exchange(self, kind, body, *, key=None):
        identity = self.identity
        envelope = signed(key or _private(self.vault), "exchange", {"v": 1, "org": identity["org"],
                          "device": identity["device"], "kind": kind, "sent": now(),
                          "nonce": secrets.token_hex(32), "body": body})
        try:
            data = self.request(self.vault.get("origin"), "exchange", envelope)
            result = self._reply(data, digest(envelope), identity)
            if kind == "poll" and body.get("github_origin") == "unavailable":
                require(result["state"] != "active", "A changed work folder must stay suspended", 403)
            if kind == "event":
                require(result.get("accepted") == digest(body) and result["seq"] == body["seq"],
                        "A matching evidence acknowledgement is required", 409)
            with self.vault.transaction():
                self._save(result)
                if kind == "poll" and body.get("github_origin") == "unavailable":
                    self.vault.put("repository_alert", False)
            return result
        except transport.Disconnected:
            self.vault.put("error", "offline")
            raise
        except Exception as exc:
            with self.vault.transaction():
                self.vault.put("bundle", None)
                self.vault.put("error", "verification_failed")
                if isinstance(exc, Refusal) and exc.status in (401, 403):
                    self.vault.put("state", "access_refused")
            raise

    def flag_repository(self):
        with self.vault.transaction():
            self.vault.put_current("bundle", None)
            self.vault.put_current("repository_alert", True)
            self.vault.put_current("last_event", "GitHub origin unavailable. Confirm the approved folder with your reviewer.")

    def poll(self):
        require(self.vault.get("private"), "This device has been offboarded", 403)
        body = {"version": __version__, "policy": self.vault.get("version", 0)}
        try:
            self.vault.check_queue()
        except QueueFault:
            # Keep receiving revocation and suspension. Withdraw acknowledgement
            # of enforcement until the device can account for its own reports.
            body["policy"] = 0
        # Only a registry that already sent this kind of policy understands the report.
        described = ((self.vault.get("bundle") or {}).get("message") or {}).get("policy") or {}
        if self.vault.get("tools_report") and ("coding" in described or "told" in described):
            body["tools"] = self.vault.get("tools_report")
        if self.identity.get("repository_check") == "github_origin":
            # A transient mismatch observed offline must reach the organization
            # even when the local configuration changes back before reconnect.
            if not self.vault.get("repository_alert"):
                try:
                    self.scope.check()
                except (OSError, ValueError):
                    self.flag_repository()
            body["github_origin"] = "unavailable" if self.vault.get("repository_alert") else "match"
        pending = self.vault.get("next_private")
        if pending:
            try:
                result = self.exchange("poll", body, key=_private(self.vault, "next_private"))
            except Refusal as exc:
                if exc.status != 401:
                    raise
                result = self.exchange("poll", body)
                self.vault.put("next_private", None)
                return result
            self._finish_rotation()
            return result
        return self.exchange("poll", body)

    def rotate(self):
        self.poll()
        require(self.vault.get("state") == "active" and not self.vault.check_queue()
                and not self.vault.get("loss_count"), "Sync before rotating", 409)
        current, next_key = _private(self.vault), Ed25519PrivateKey.generate()
        self.vault.put("next_private", b64(next_key.private_bytes_raw()))
        proof = signed(next_key, "rotate", {"org": self.identity["org"], "device": self.identity["device"],
                                           "old_key": public(current), "new_key": public(next_key)})
        self.exchange("rotate", {"new_key": public(next_key), "proof": proof})
        self._finish_rotation()

    def _finish_rotation(self):
        with self.vault.transaction():
            self.vault.put("private", self.vault.get("next_private"))
            self.vault.put("next_private", None)

    def retire(self):
        require(not self.vault.check_queue() and not self.vault.get("loss_count"),
                "Sync pending work before offboarding", 409)
        result = self.exchange("retire", {})
        require(result["state"] in ("revoked", "rejected"))

    def cached(self):
        bundle = self.vault.get("bundle")
        require(self.vault.get("state") == "active" and bundle, "Device is not approved for work", 403)
        current = now()
        require(current >= self.vault.get("last_contact", 0) - 2, "Check the local clock", 403)
        message = _validate_bundle(self.vault.get("signer"), bundle, self.identity,
                                   self.vault.get("version", 0), at=current)
        require(self.vault.get("policy_digest") == digest([message["policy"], message["matrix"]]),
                "Unrecognized policy revision", 403)
        return message

    def event(self, kind, payload, *, at=None):
        return self.vault.enqueue({"type": kind, "observed": now() if at is None else at,
                                   "policy": self.vault.get("version"), "payload": payload})

    def drain(self, maximum=32):
        """Pull an authenticated cursor first. Replace expired unsent metadata with explicit loss notices."""
        if self.poll()["state"] != "active":
            return 0
        return self.flush_current(maximum)

    def deliver_result(self, result):
        """Report acceptance only for this exact action, never its replacement loss notice."""
        expected = result.get("event")
        result["delivery"] = "unconfirmed"
        if not expected:
            return result
        receipts = set()
        if self.vault.get("error") is None:
            try:
                self.flush_current(maximum=8, receipts=receipts)
            except Exception:
                pass  # The signed service cursor will resolve an ambiguous delivery on reconnect.
        if expected in receipts:
            result["delivery"] = "accepted"
        else:
            try:
                if self.vault.queued(expected):
                    result["delivery"] = "pending"
            except QueueFault:
                pass
        return result

    def flush_current(self, maximum=32, *, receipts=None):
        """Deliver after a successful exchange in the same exclusive operation.

        The reply already reconciled the cursor. A new operation always polls first,
        including after a dropped connection or an ambiguous delivery.
        """
        require(not self.vault.get("error") and self.vault.get("state") == "active",
                "Refresh before sending evidence", 409)
        self.vault.check_queue()
        count = 0
        while count < maximum and self.vault.get("state") == "active":
            if self.vault.get("loss_count") and self.vault.room():
                with self.vault.transaction():
                    self.event("loss", {"count": self.vault.get("loss_count"), "reason": "queue_full"})
                    self.vault.put("loss_count", 0)
            head = self.vault.head()
            if not head:
                break
            if head["observed"] < now() - MAX_AGE + 300:
                # Refresh the reporting time of a delayed loss notice without
                # collapsing the underlying count or changing its cause.
                gap = head["payload"] if head["type"] == "loss" else {"count": 1, "reason": "expired"}
                head = {"seq": head["seq"], "type": "loss", "policy": self.vault.get("version"),
                        "observed": now(), "payload": gap}
                self.vault.replace(head)
            try:
                reply = self.exchange("event", head)
                if receipts is not None:
                    receipts.add(reply["accepted"])
            except transport.Declined as exc:
                if exc.status not in (400, 409) or head["type"] == "loss":
                    raise
                # A signed poll distinguishes a lost acceptance from a permanent schema rejection.
                reply = self.poll()
                if receipts is not None and reply["seq"] == head["seq"] and reply["last_hash"] == digest(head):
                    receipts.add(reply["last_hash"])
                if reply["state"] != "active":
                    break
                if self.vault.head() == head:
                    replacement = {"seq": head["seq"], "type": "loss", "policy": self.vault.get("version"),
                                   "observed": now(), "payload": {"count": 1, "reason": "refused"}}
                    with self.vault.transaction():
                        self.vault.archive(head, "refused")
                        self.vault.replace(replacement)
                        self.vault.put("last_event", "A refused report was archived locally. Check client compatibility.")
                    self.exchange("event", replacement)
            count += 1
        return count

    def scan(self, *, force=False):
        self.cached()
        self.vault.check_queue()
        ownership = self.identity["class"]
        if ownership == "limited":
            return False
        scope = self.scope
        fingerprint = changes(scope)
        elapsed = now() - self.vault.get("last_scan", 0)
        interval = 900 if self.vault.get("scan_partial") else 86400
        if not force and fingerprint == self.vault.get("scan_files") and 0 <= elapsed < interval:
            return False
        report = discover(scope, ownership)
        if changes(scope) != fingerprint:
            report["partial"] = True
        with self.vault.transaction():
            self.event("discovery", report)
            self.vault.put("last_scan", now())
            self.vault.put("scan_files", fingerprint)
            self.vault.put("scan_partial", report["partial"])
            self.vault.put("scan_count", len(report["items"]))
            self.vault.put("last_event", "Partial work scan" if report["partial"] else "Work scan complete")
        return True

    def cycle(self, *, force=False):
        if self.vault.get("state") in ("revoked", "rejected"):
            self._disconnect()
            return False
        if self.vault.get("claim"):
            self.enroll()
        online = True
        try:
            self.drain()
        except transport.Disconnected:
            online = False
        if self.vault.get("state") == "active":
            from . import everywhere
            from .connect import refresh
            try:
                everywhere.refresh(self)
            except (OSError, ValueError):
                self.vault.put("last_event", "XOVA could not check its part for the whole computer.")
            before = self.vault.get("tools_report")
            if refresh(self) != before and online and before is not None:
                self.poll()
            if self.scan(force=force) and online:
                self.flush_current()
        return online

    def status(self):
        from .everywhere import protected
        info = self.vault.get("identity", {})
        archived, size = self.vault.archive_usage()
        bundle = self.vault.get("bundle")
        policy = None
        if bundle:
            try:
                policy = self.cached()
            except Refusal:
                pass
        pending = [row for row in self.vault.get("approvals", {}).values() if row["expires"] > now()]
        checked = info.get("repository_check") == "github_origin"
        try:
            queued = self.vault.check_queue()
            losses = self.vault.get("loss_count", 0)
        except QueueFault:
            queued, losses, policy = None, None, None
        return {"state": self.vault.get("state"), "repository_alert_pending": bool(self.vault.get("repository_alert")),
                "repository_check": "github_origin" if checked else "assigned",
                "agent_version": __version__, "repo": info.get("repo"),
                "device": info.get("device"), "owner": info.get("owner"), "class": info.get("class"),
                "device_key": digest(public(_private(self.vault)).encode()) if self.vault.get("private") else None,
                "mode": policy["policy"]["mode"] if policy else "unavailable",
                "policy": policy["policy"]["name"] if policy else None,
                "version": self.vault.get("version"), "expires": policy["expires"] if policy else None,
                "offline_read": bool(policy and policy["policy"]["offline_read"]),
                "channel": bool(self.vault.get("channel")), "automatic_updates": self.vault.get("automatic_updates", False),
                "update_error": self.vault.get("update_error"),
                "staged_version": (self.vault.get("release") or {}).get("message", {}).get("version"),
                "last_contact": self.vault.get("last_contact"), "last_scan": self.vault.get("last_scan"),
                "scan_partial": self.vault.get("scan_partial"),
                "error": self.vault.get("error"), "last_event": self.vault.get("last_event"),
                "archived": archived, "archived_bytes": size,
                "archive_needs_attention": archived >= MAX_ARCHIVED or size + 66560 > MAX_ARCHIVE_BYTES,
                "queued": queued, "queue_needs_attention": queued is None, "unreported_losses": losses,
                "tools": self.vault.get("tools_report", {}), "whole_computer": protected(self.vault), "requests": pending, "privacy": NOTICE.get(info.get("class")),
                "notice": PRIVACY + (" " + GITHUB_NOTICE if checked else ""), "storage": "private pilot file" if self.vault.pilot else "OS credential store"}
