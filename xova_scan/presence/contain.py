"""Run any AI program inside the limits of the approved work folder. macOS itself enforces them.

This is for programs that have no checks of their own. The program and everything it starts can change files only in the
work folder, in the folders that a person named, and in temporary storage. It cannot read common stores of keys. XOVA
records each attempt that macOS stopped. Inside the work folder this does not judge what the program does.
"""

import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

from .client import Client
from .gateway import Gateway
from .vault import Vault
from .wire import Refusal, require

SECRETS = (".ssh", ".aws", ".azure", ".config/gcloud", ".gnupg", ".kube", ".docker/config.json", ".netrc", "Library/Keychains")
POINT = "os-sandbox"
MOST = 20


def _quoted(path):
    text = str(path)
    require(not re.search(r'["\\\x00-\x1f]', text), "Use a folder with a plain name")
    return f'"{text}"'


def profile(folders, home, label, offline=False):
    """Later rules win, so the exceptions follow the general refusal."""
    noted = f'(with message "{label}")'
    return "\n".join([
        "(version 1)", "(allow default)", f"(deny file-write* {noted})",
        "(allow file-write* " + " ".join(f"(subpath {_quoted(f)})" for f in folders) + ' (regex #"^/dev/"))',
        f"(deny file-read* file-write* {noted} " + " ".join(f"(subpath {_quoted(home / s)})" for s in SECRETS) + ")",
        *([f'(deny network-outbound {noted})', '(allow network-outbound (remote ip "localhost:*") (remote unix-socket))'] if offline else [])])


def stopped(label, since):
    """What macOS refused, from its own log. Only the kind of attempt and the place."""
    done = subprocess.run(["/usr/bin/log", "show", "--style", "ndjson", "--start", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since)),
                           "--predicate", f'eventMessage CONTAINS "{label}"'], capture_output=True, text=True, timeout=60)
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


def run(directory, pilot, name, program, keep=(), offline=False):
    require(sys.platform == "darwin", "This needs macOS")
    with Vault(directory, pilot=pilot) as vault:
        client = Client(vault)
        client.poll()
        require(client.cached()["policy"]["mode"] != "observe", "This needs an approved policy that controls work", 409)
        work = Path(client.scope.directory).resolve()
    folders = [work, Path(os.environ.get("TMPDIR", "/tmp")).resolve(), *(Path(k).resolve(strict=True) for k in keep)]
    label, since = "xova-" + uuid.uuid4().hex, time.time() - 1
    done = subprocess.run(["/usr/bin/sandbox-exec", "-p", profile(folders, Path.home().resolve(), label, offline), *program])
    time.sleep(1)  # The system log follows a moment later.
    attempts = stopped(label, since)
    if attempts:
        with Vault(directory, pilot=pilot) as vault, vault.exclusive():
            gate = Gateway(Client(vault), tool=POINT, point=POINT, session=label)
            for kind, place in attempts[:MOST]:
                result = gate.dispatch("execute", "", extra=[name, kind, place], kinds={"danger"}, zone="outside", can_ask=False, shown=kind)
                if result.get("status") != "blocked":
                    raise Refusal(503, "XOVA could not record what was stopped")
        print(f"XOVA: macOS stopped {len(attempts)} attempt(s) outside the approved limits:", file=sys.stderr)
        for kind, place in attempts[:MOST]:
            print(f"  {kind} {place}", file=sys.stderr)
    return done.returncode
