"""Run any AI program inside the limits of the approved work folder. macOS itself enforces them.

This is for programs that have no checks of their own. The program and everything it starts can change files only in the
work folder, in the folders that a person named, and in temporary storage. It cannot read common stores of keys. XOVA
records each attempt that macOS stopped. Inside the work folder this does not judge what the program does.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from .client import Client
from .gateway import Gateway
from .vault import Vault
from .wire import Refusal, require

SECRETS = (".ssh", ".aws", ".azure", ".config/gcloud", ".config/gh", ".config/op", ".gnupg", ".kube", ".docker/config.json", ".netrc", ".npmrc", ".pypirc",
           ".git-credentials", ".config/git/credentials", ".cargo/credentials.toml", ".terraform.d", ".config/anthropic", ".claude", ".claude.json",
           ".codex", ".cursor", ".gemini", ".hermes/.env", "Library/Keychains", "Library/Cookies", "Library/Application Support/Claude",
           "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox")
OWN_KEY = {".hermes/.env": ".hermes"}  # This program's own key. Naming its folder opens it.
POINT = "os-sandbox"
MOST = 20


def _quoted(path):
    text = str(path)
    require(not re.search(r'["\\\x00-\x1f]', text), "Use a folder with a plain name")
    return f'"{text}"'


def _real(path, sure=False):
    """The place as macOS stores it. A Mac takes "Library" and "library" for the same folder, so comparing typed names is not enough."""
    path = Path(path).resolve()
    if sys.platform != "darwin":
        return path
    import fcntl
    try:
        place = os.open(path, os.O_EVTONLY | os.O_NONBLOCK)
    except OSError:  # It does not exist, or macOS keeps it closed.
        require(not sure, "XOVA cannot open this folder to check it. Name another one")
        return path
    try:
        return Path(os.fsdecode(fcntl.fcntl(place, fcntl.F_GETPATH, bytes(1024)).split(b"\0", 1)[0]))
    except OSError:
        return path
    finally:
        os.close(place)


def profile(folders, home, label, offline=False, *, keep=(), private=()):
    """Later rules win, so the exceptions follow the general refusal."""
    noted = f'(with message "{label}")'
    # Some people keep the real file elsewhere and link to it. macOS looks at the real place.
    secrets = {s: list(dict.fromkeys([home / s, _real(home / s)])) for s in SECRETS}
    # Naming one program's folder opens it. Naming a folder that holds several, such as .config, does not open the keys in it.
    closed = [p for s, places in secrets.items() for p in places if any(p != k and p.is_relative_to(k) for k in keep)
              and not (s in OWN_KEY and _real(home / OWN_KEY[s]) in keep)]
    return "\n".join([
        "(version 1)", "(allow default)", f"(deny file-write* {noted})",
        "(allow file-write* " + " ".join(f"(subpath {_quoted(f)})" for f in folders) + ' (regex #"^/dev/"))',
        f"(deny file-read* file-write* {noted} " + " ".join(f"(subpath {_quoted(p)})" for places in secrets.values() for p in places) + ")",
        *(f"(allow file-read* file-write* (subpath {_quoted(k)}))" for k in keep),
        *(f"(deny file-read* file-write* {noted} (subpath {_quoted(p)}))" for p in closed),
        *(f"(deny file-read* file-write* {noted} (subpath {_quoted(p)}))" for p in private),
        # Another program could otherwise do the work without these limits.
        f"(deny appleevent-send {noted})", f"(deny lsopen {noted})",
        *([f'(deny network-outbound {noted})', '(allow network-outbound (remote ip "localhost:*") (remote unix-socket))'] if offline else []),
        f'(deny network-outbound {noted} (remote unix-socket (path-regex #"[Dd]ocker.*[.]sock$")))'])


def _log(label, since):
    return subprocess.run(["/usr/bin/log", "show", "--style", "ndjson", "--start", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since)),
                           "--predicate", f'eventMessage CONTAINS "{label}"'], capture_output=True, text=True, timeout=60)


def stopped(label, since):
    """What macOS refused, from its own log. Only the kind of attempt and the place."""
    missed = Refusal(503, "The limits were on, but XOVA could not read what macOS stopped, so nothing was recorded")
    try:
        done = _log(label, since)
    except (OSError, subprocess.TimeoutExpired):
        raise missed from None
    if done.returncode:
        raise missed
    found = []
    for line in done.stdout.splitlines():
        try:
            text = json.loads(line).get("eventMessage", "")
        except ValueError:
            continue
        hit = re.search(r"deny\(\d+\) (file-[a-z-]+|network-outbound) ([^\n]*)", text)
        if hit and hit.groups() not in found:
            found.append(hit.groups())
    return found


def narrow(keep, home, private):
    """A folder that a person named. Never one that holds the whole home or XOVA's own records. Keys inside it stay closed (profile)."""
    found = []
    for folder in keep:
        folder = _real(Path(folder).resolve(strict=True), sure=True)
        require(folder.is_dir() and not any(_real(p).is_relative_to(folder) for p in (home, private)),
                "Name a smaller folder. This one holds your whole home or XOVA's own records")
        found.append(folder)
    return found


def run(directory, pilot, name, program, keep=(), offline=False):
    require(sys.platform == "darwin", "This needs macOS")
    home, private = _real(Path.home()), _real(directory)
    keep = narrow(keep, home, private)
    with Vault(directory, pilot=pilot) as vault:
        client = Client(vault)
        client.poll()
        require(client.cached()["policy"]["mode"] != "observe", "This needs an approved policy that controls work", 409)
        work = _real(client.scope.directory)
    # Ctrl-C belongs to the program. XOVA stays until it has recorded what was stopped. The program does not inherit this.
    before = signal.signal(signal.SIGINT, lambda *_: None)
    try:
        label, since = "xova-" + uuid.uuid4().hex, time.time() - 1
        # A new, private folder for temporary files. The usual one is a setting that the caller could point anywhere.
        with tempfile.TemporaryDirectory(prefix="xova-") as scratch:
            limits = profile([work, _real(scratch)], home, label, offline, keep=keep, private=[private])
            done = subprocess.run(["/usr/bin/sandbox-exec", "-p", limits, *program], env={**os.environ, "TMPDIR": scratch})
        time.sleep(1)  # The system log follows a moment later.
        attempts = stopped(label, since)
        if attempts:
            with Vault(directory, pilot=pilot) as vault, vault.exclusive():
                gate = Gateway(Client(vault), tool=POINT, point=POINT, session=label)
                for kind, place in attempts[:MOST]:
                    result = gate.dispatch("execute", "", extra=[name, kind, place], kinds={"danger"}, zone="outside", can_ask=False, shown=kind)
                    if result.get("status") != "blocked":
                        raise Refusal(503, "XOVA could not record what was stopped")
            print(f"XOVA: macOS stopped {len(attempts)} attempt(s) outside the approved limits. {min(len(attempts), MOST)} are in the record:", file=sys.stderr)
            for kind, place in attempts[:MOST]:
                print(f"  {kind} {place}", file=sys.stderr)
        return done.returncode
    finally:
        signal.signal(signal.SIGINT, before)
