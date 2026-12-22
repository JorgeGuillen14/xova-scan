"""Metadata-only work discovery. Never run the full home scan in the service."""

import json
import os
import platform
import shutil
from importlib.resources import files
from pathlib import Path

from .. import (MAX_BYTES, _command_target, _dependencies, _keyish, _package, _scan_apps,
                _servers, _unpinned)
from .wire import digest, require

IDENTIFIERS = json.loads(files(__package__).joinpath("identifiers.json").read_text(encoding="utf-8"))
MANIFESTS = ("package.json", "requirements.txt", "pyproject.toml")
CONFIGS = (".mcp.json", ".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json",
           ".vscode/mcp.json")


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
        if name in IDENTIFIERS[kind] and len(self.items) < 150:
            self.items.add((kind, name, package))
        elif len(self.items) >= 150:
            self.summary["partial"] = True

    def config(self, path, data):
        require(type(data) is dict)
        if path.startswith(".claude/"):
            self.add("ai_config", "Claude Code")
            hooks = data.get("hooks") or {}
            permissions = data.get("permissions") or {}
            require(type(hooks) is dict and type(permissions) is dict)
            hooks = hooks.get("PreToolUse") or []
            require(type(hooks) is list)
            for group in hooks:
                require(type(group) is dict and type(group.get("hooks", [])) is list)
                for hook in group.get("hooks", []):
                    require(type(hook) is dict)
                    args = hook.get("args") or []
                    if (hook.get("type") == "command" and hook.get("onFailure") == "block"
                            and type(args) is list and args[:3] == ["-I", "-m", "xova_scan.presence.cli"]
                            and args[-1] == "hook"):
                        self.summary["hook_configured"] = True
            self.summary["bypass_requested"] |= permissions.get("defaultMode") == "bypassPermissions"
            model = data.get("model")
            if type(model) is str:
                self.models.add(next((val for val in ("opus", "sonnet", "haiku", "default") if val in model.lower()), "other"))
        elif path.startswith(".cursor/"):
            self.add("ai_config", "Cursor")
        for _, server in _servers(data):
            if self.summary["mcp_count"] >= 10000:
                self.summary["partial"] = True
                break
            self.summary["mcp_count"] += 1
            remote = isinstance(server.get("url"), str)
            cmd, args = server.get("command"), server.get("args")
            program, has_secret = _command_target(cmd, args)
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
            self.add("mcp_server", "MCP server", package=package if package in IDENTIFIERS["packages"] else "")

    def result(self):
        return {**self.summary, "models": sorted(self.models),
                "items": [{"kind": kind, "name": name, "package": package} for kind, name, package in sorted(self.items)]}


def _unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def discover(scope, ownership):
    require(ownership in ("managed", "byod"), "No scanning in limited mode")
    report = Findings()
    if ownership == "managed":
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
            for name in IDENTIFIERS["ai_cli"]:
                if shutil.which(name, path=search):
                    report.add("ai_cli", name)
        except OSError:
            report.summary["partial"] = True
    for item in (*MANIFESTS, *CONFIGS):
        try:
            text = scope.read(item, MAX_BYTES).decode("utf-8")
            if item in MANIFESTS:
                for name in _dependencies(Path(item), text):
                    report.add("ai_library", name.lower().replace("_", "-"))
            else:
                report.config(item, json.loads(text, object_pairs_hook=_unique))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            report.summary["partial"] = True
    return report.result()
