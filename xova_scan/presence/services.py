"""Generate user-scoped service definitions. Installation is always an explicit operator step."""

import os
import plistlib
import subprocess
import sys
from pathlib import Path

from .wire import require


def _systemd(arg):
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def _powershell(arg):
    return "'" + arg.replace("'", "''") + "'"


def service_command(state, *, pilot=False, tray=False):
    args = [sys.executable, "-I", "-m", "xova_scan.presence.cli", "--state", str(state)]
    require(all(item.isprintable() for item in args), "Invalid installation path")
    if pilot:
        args.append("--pilot-file-key")
    return args + (["tray"] if tray else ["serve"])


def definition(system, state, *, pilot=False, tray=False, continuous=False):
    command = service_command(state, pilot=pilot, tray=tray)
    scheduled = not (continuous or tray)
    if scheduled:
        command[-1] = "tick"
    if system == "Windows" and os.name == "nt" and Path(command[0]).with_name("pythonw.exe").is_file():
        command[0] = str(Path(command[0]).with_name("pythonw.exe"))
    title = "org.xova.presence" + (".status" if tray else "")
    if system == "Darwin":
        return title + ".plist", plistlib.dumps({
            "Label": title, "ProgramArguments": command, "RunAtLoad": True,
            **({"StartInterval": 60} if scheduled else {"KeepAlive": {"SuccessfulExit": False} if not tray else False}),
            "ProcessType": "Interactive" if tray else "Background",
            "ThrottleInterval": 30, "Umask": 0o077,
            "EnvironmentVariables": {"PATH": f"{Path.home()}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"},
        })
    if system == "Windows":
        require(not pilot, "Windows requires Credential Manager")
        name = "XOVA Presence" + (" Status" if tray else "")
        repeat = (
            "$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) "
            "-RepetitionInterval (New-TimeSpan -Minutes 1)\r\n"
            "$start.Repetition = $repeat.Repetition\r\n"
            if scheduled else "")
        script = (
            "$ErrorActionPreference = 'Stop'\r\n"
            "$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name\r\n"
            "$start = New-ScheduledTaskTrigger -AtLogOn -User $user\r\n"
            + repeat +
            "$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited\r\n"
            "$action = New-ScheduledTaskAction -Execute " + _powershell(command[0])
            + " -Argument " + _powershell(subprocess.list2cmdline(command[1:])) + "\r\n"
            "$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew "
            "-ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable "
            "-RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 2) -AllowStartIfOnBatteries "
            "-DontStopIfGoingOnBatteries\r\n"
            "Register-ScheduledTask -TaskName " + _powershell(name)
            + " -Principal $principal -Trigger $start -Action $action -Settings $settings\r\n"
        )
        return title + ".ps1", script.encode("utf-8-sig")
    require(system == "Linux", "Unsupported service manager")
    target = "graphical-session.target" if tray else "default.target"
    restart = "always" if scheduled else "on-failure"
    delay = 60 if scheduled else 30
    text = ("[Unit]\nDescription=XOVA Presence" + (" status" if tray else "") + "\nAfter=network.target\n"
            "[Service]\nType=simple\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\n"
            "ExecStart=" + " ".join(map(_systemd, command)) + "\n"
            f"Restart={restart}\nRestartSec={delay}\nTimeoutStopSec=25\n[Install]\nWantedBy=" + target + "\n")
    return title + ".service", text.encode()


def integration_settings(state, *, pilot=False, guard=False):
    common = service_command(state, pilot=pilot)[:-1]
    # Claude Code's direct executable form does not involve a shell on any supported OS.
    settings = {"mcp_local": {"command": common[0], "args": ["-I", "-m", "xova_scan.presence.mcp", *common[4:]]},
                "notice": "Use local settings only. Do not commit personal installation paths."}
    if guard:
        hook = {"type": "command", "command": common[0], "args": [*common[1:], "hook"],
                "onFailure": "block", "timeout": 20}
        settings["claude_settings_local"] = {"hooks": {"PreToolUse": [{
            "matcher": "^(Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|Task|Agent|WebFetch|WebSearch|mcp__.*)$",
            "hooks": [hook]
        }]}}
    return settings
