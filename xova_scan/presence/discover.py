"""Metadata-only work discovery. Never run the full home scan in the service."""

import json
import os
import platform
from functools import cache
from pathlib import Path

from .. import (MAX_BYTES, _command_target, _dependencies, _keyish, _package, _scan_apps,
                _servers, _unpinned, _url_target)
from . import GUARD_MATCHER
from .wire import digest, require

MANIFESTS = ("package.json", "requirements.txt", "pyproject.toml")
CONFIGS = (".mcp.json", ".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json",
           ".vscode/mcp.json")


@cache
def identifiers():
    """Load the packaged vocabulary only for a discovery that needs it, including zip-based updates."""
    from pkgutil import get_data
    return json.loads(get_data(__package__, "identifiers.json"))


def changes(scope):
    states = {}
    for item in (*MANIFESTS, *CONFIGS):
        try:
            states[item] = scope.metadata(item)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            states[item] = "unavailable"
    return digest(states)


class Findings:
    def __init__(self):
        self.items = set()
        self.summary = {"partial": False, "mcp_count": 0, "remote_count": 0, "unpinned_count": 0,
                        "credential_fields": False, "hook_configured": False, "bypass_requested": False}
        self.models = set()

    def add(self, kind, name, where=None, *, package=""):
        if name in identifiers()[kind] and len(self.items) < 150:
            self.items.add((kind, name, package))
        elif len(self.items) >= 150:
            self.summary["partial"] = True

    def incomplete(self):
        self.summary["partial"] = True

    def config(self, path, data):
        require(type(data) is dict)
        if path.startswith(".claude/"):
            self.add("ai_config", "Claude Code")
            # These are requests in a specific file. Higher-precedence
            # settings or the actual running client may behave differently.
            disabled = data.get("disableAllHooks", False)
            permissions = data.get("permissions", {})
            self.summary["bypass_requested"] |= disabled is True
            require(type(permissions) is dict)
            self.summary["bypass_requested"] |= permissions.get("defaultMode") == "bypassPermissions"
            require(type(disabled) is bool and type(permissions.get("defaultMode", "")) is str)
            hooks = data.get("hooks", {})
            require(type(hooks) is dict)
            hooks = hooks.get("PreToolUse", [])
            require(type(hooks) is list)
            for group in hooks:
                require(type(group) is dict and type(group.get("hooks")) is list)
                for hook in group["hooks"]:
                    require(type(hook) is dict)
                    args = hook.get("args", [])
                    if (hook.get("type") == "command" and hook.get("onFailure") == "block"
                            and group.get("matcher") == GUARD_MATCHER
                            and type(hook.get("command")) is str and Path(hook["command"]).is_absolute()
                            and type(args) is list and len(args) in (6, 7)
                            and args[:4] == ["-I", "-m", "xova_scan.presence.cli", "--state"]
                            and type(args[4]) is str and Path(args[4]).is_absolute()
                            and args[5:] in (["hook"], ["--pilot-file-key", "hook"])):
                        self.summary["hook_configured"] = True
            model = data.get("model")
            if type(model) is str:
                self.models.add(next((val for val in ("opus", "sonnet", "haiku", "default") if val in model.lower()), "other"))
        elif path.startswith(".cursor/"):
            self.add("ai_config", "Cursor")
        for _, server in _servers(data, incomplete=self.incomplete):
            if self.summary["mcp_count"] >= 10000:
                self.summary["partial"] = True
                break
            self.summary["mcp_count"] += 1
            remote = isinstance(server.get("url"), str)
            cmd, args = server.get("command"), server.get("args")
            if (remote == ("command" in server) or ("url" in server and not remote)
                    or (not remote and not (type(cmd) is str and cmd.strip()))
                    or ("args" in server and (type(args) is not list or any(type(v) is not str for v in args)))
                    or any(type(server.get(k, {})) is not dict for k in ("env", "headers"))):
                self.incomplete()
            program, has_secret = _command_target(cmd, args)
            if remote:
                address, credentials = _url_target(server["url"])
                if not address.startswith(("http://", "https://")):
                    self.incomplete()
                has_secret |= credentials
            self.summary["remote_count"] += int(remote)
            if not remote and _unpinned(program, args):
                self.summary["unpinned_count"] += 1
            for block in ("env", "headers"):
                if type(server.get(block)) is dict and any(_keyish(k) for k in server[block]):
                    has_secret = True
            self.summary["credential_fields"] |= has_secret
            if not remote and (program.removesuffix(".exe") == "xova-file-tools" or
                               type(args) is list and args[:3] == ["-I", "-m", "xova_scan.presence.mcp"]):
                self.add("ai_config", "XOVA file tools")
            plain = not remote and type(cmd) is str and len(cmd.split()) == 1 and "envFile" not in server
            package = _package(program, args, server.get("env")) if plain else None
            # Never send user-selected names, arguments, server URLs or private package names.
            self.add("mcp_server", "MCP server", package=package if package in identifiers()["packages"] else "")

    def result(self):
        return {**self.summary, "models": sorted(self.models),
                "items": [{"kind": kind, "name": name, "package": package} for kind, name, package in sorted(self.items)]}


def _unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def _invalid_number(_value):
    raise ValueError("Invalid JSON number")


def _document(text):
    return json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_number)


def discover(scope, ownership):
    require(ownership in ("managed", "byod"), "No scanning in limited mode")
    report = Findings()
    if ownership == "managed":
        import shutil
        try:
            _scan_apps(Path("/Applications"), report, Path.home(), platform.system())
            # The same installation directories are checked during manual and background sync.
            if os.name == "nt":
                folders = [Path.home() / "AppData/Roaming/npm", Path.home() / ".local/bin",
                           Path.home() / "AppData/Local/Microsoft/WinGet/Links",
                           Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "nodejs"]
            else:
                folders = [Path.home() / ".local/bin", Path.home() / ".npm-global/bin", Path.home() / ".cargo/bin",
                           Path("/opt/homebrew/bin"), Path("/usr/local/bin"), Path("/usr/bin")]
            search = os.pathsep.join(map(str, folders))
            for name in identifiers()["ai_cli"]:
                # Some Windows runtimes prepend the process working directory
                # for bare commands. Probe only the named installation paths.
                found = (any(shutil.which(str(folder / name), path=search) for folder in folders)
                         if os.name == "nt" else shutil.which(name, path=search))
                if found:
                    report.add("ai_cli", name)
        except OSError:
            report.summary["partial"] = True
    for item in (*MANIFESTS, *CONFIGS):
        try:
            text = scope.read(item, MAX_BYTES).decode("utf-8")
            if item in MANIFESTS:
                for name in _dependencies(Path(item), text, load_json=_document, incomplete=report.incomplete):
                    report.add("ai_library", name.lower().replace("_", "-"))
            else:
                report.config(item, _document(text))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            report.summary["partial"] = True
    return report.result()
