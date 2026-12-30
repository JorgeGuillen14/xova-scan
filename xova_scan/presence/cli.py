"""Enroll one approved work repository, run the reporting service and inspect local activity."""

import argparse
import json
import platform
import random
import re
import signal
import sys
import threading
from pathlib import Path

from . import GITHUB_NOTICE, NOTICE, PRIVACY, __version__


def parser():
    cli = argparse.ArgumentParser(prog="xova-presence", description=__doc__, allow_abbrev=False)
    cli.add_argument("--version", action="version", version=__version__)
    cli.add_argument("--state", type=Path, help="Private installation directory, outside the work repository")
    cli.add_argument("--pilot-file-key", action="store_true", help="Unix test only. Lower assurance than the OS vault.")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("privacy", help="Show the collection boundary without opening a vault")
    enroll = commands.add_parser("enroll", help="Present an invitation once. Another reviewer must admit the device.")
    enroll.add_argument("--origin", required=True, help="Organization HTTPS origin")
    enroll.add_argument("--repo", required=True, help="Exact owner/name on your invitation")
    enroll.add_argument("--work", required=True, type=Path, help="Dedicated local work folder")
    enroll.add_argument("--accept-scope", required=True, choices=list(NOTICE), help="Confirm the collection boundary")
    enroll.add_argument("--check-github-origin", action="store_true",
                        help="Consent to local .git/config checks and suspension on a nonmatching GitHub origin")
    enroll.add_argument("--replace", action="store_true",
                        help="Replace an unanswered invitation or an offboarded enrollment. Archive undelivered reports.")
    enroll.add_argument("--token-stdin", action="store_true", help="Read a single invitation line from standard input")
    commands.add_parser("resume-enrollment", help="Retry the same signed enrollment after a lost response")
    commands.add_parser("status", help="Show last contact, policy, privacy and pending requests")
    commands.add_parser("serve", help="Report changes and refresh policy until stopped")
    commands.add_parser("tick", help="One service cycle with durable retry and signed update checks")
    commands.add_parser("tray", help="Show desktop work status and collection scope")
    commands.add_parser("window", help="Open a local, read-only work status window")
    sync = commands.add_parser("sync", help="Refresh, send queued events and check approved configuration changes")
    sync.add_argument("--scan", action="store_true", help="Also run today's scoped discovery now")
    for action, description in (
        ("copy-archive", "Make and verify a new sealed copy of locally archived metadata"),
        ("verify-archive", "Check a sealed copy using this installation's original key"),
        ("release-archive", "Release only archived rows in an unchanged, verified local copy"),
    ):
        archive = commands.add_parser(action, help=description)
        archive.add_argument("--file", type=Path, required=True)
        if action != "copy-archive":
            archive.add_argument("--sha256", required=True)
        if action == "release-archive":
            archive.add_argument("--confirm", action="store_true", required=True)
    commands.add_parser("rotate", help="Replace this device key and confirm it with the registry")
    retire = commands.add_parser("retire", help="Revoke this enrollment and forget the local signing key")
    retire.add_argument("--confirm", action="store_true", required=True)
    commands.add_parser("trial", help="Test one real read and one blocked delete on a disposable file")
    hook = commands.add_parser("hook", help="Answer an AI coding tool before it acts. The tool runs this itself.")
    hook.add_argument("--tool", choices=("claude-code", "codex", "cursor"), default="claude-code")
    guard = commands.add_parser("guard", help="Start a tool server and check each of its actions first. Put this in front of the server's own command.")
    guard.add_argument("--name", required=True, help="The name of the server in the AI app's settings")
    guard.add_argument("program", nargs=argparse.REMAINDER, help="-- and then the server's own command")
    contain = commands.add_parser("contain", help="On a Mac, run any AI program so that it can only change the approved work folder")
    contain.add_argument("--name", required=True, help="What to call this program in the record")
    contain.add_argument("--keep", action="append", default=[], help="Another folder that the program may change, such as its own settings")
    contain.add_argument("--offline", action="store_true", help="Also stop every connection that leaves this computer")
    contain.add_argument("program", nargs=argparse.REMAINDER, help="-- and then the program's own command")
    connect = commands.add_parser("connect", help="Connect your AI coding tools in this work folder to the approved rules")
    connect.add_argument("tools", nargs="*", help="claude-code, codex or cursor. Leave empty for every tool XOVA finds")
    connect.add_argument("--everywhere", action="store_true", help="On this whole computer, only block erasing work and turning a protection off")
    connect.add_argument("--yes", action="store_true", help="Agree to the listed changes without a question")
    disconnect = commands.add_parser("disconnect", help="Take XOVA's rules and checks out of your AI coding tools")
    disconnect.add_argument("tools", nargs="*", help="Leave empty for every connected tool")
    disconnect.add_argument("--everywhere", action="store_true", help="Only take out the check for the whole computer")
    settings = commands.add_parser("integration-settings", help="Print local work tool settings for explicit review")
    settings.add_argument("--include-guard", action="store_true",
                          help="Include a blocking Claude Code hook. Requires a current Govern or Autopilot policy.")
    files = commands.add_parser("service-files", help="Generate new service files without installing them")
    files.add_argument("--output", type=Path, required=True, help="New output folder outside the repository")
    files.add_argument("--system", choices=("Darwin", "Windows", "Linux"), default=platform.system())
    files.add_argument("--continuous", action="store_true", help="Keep a worker running between checks")
    files.add_argument("--tray", action="store_true", help="Include the optional tray service")
    tool = commands.add_parser("tool", help="Run a controlled work tool. Pipe UTF-8 content for create or edit.")
    tool.add_argument("action", choices=("read", "create", "edit", "delete"))
    tool.add_argument("path", help="Work-relative file name")
    tool.add_argument("--request", help="Resume an identical CLI request after approval")
    check = commands.add_parser("verify-change", help="Compare a pending file request to reviewed UTF-8 text on stdin")
    check.add_argument("request", help="Pending request reference")
    check.add_argument("path", help="Work-relative file name")
    channel = commands.add_parser("channel", help="Pin an independent software release key")
    channel.add_argument("--trusted-key", required=True)
    channel.add_argument("--origin", help="HTTPS update origin. Omit for manual file updates only.")
    channel.add_argument("--auto", action="store_true", help="Authorize daily automatic signed updates")
    update = commands.add_parser("update", help="Stage an authenticated wheel from files or the configured HTTPS origin")
    update.add_argument("--manifest", type=Path)
    update.add_argument("--wheel", type=Path)
    return cli


def _result(data, code=0):
    print(json.dumps(data, ensure_ascii=True, sort_keys=True, allow_nan=False, indent=2))
    return code


def _enroll(args, directory):
    from . import updates
    from .client import Client, invitation
    from .scope import root_info
    from .vault import Vault
    from .wire import require
    print(NOTICE[args.accept_scope], PRIVACY, sep="\n", file=sys.stderr)
    if args.check_github_origin:
        require(args.accept_scope != "limited", "Limited scope cannot inspect Git configuration")
        print(GITHUB_NOTICE, file=sys.stderr)
    if args.token_stdin:
        token = sys.stdin.buffer.readline(184).decode("ascii").rstrip("\r\n")
    else:
        require(sys.stdin.isatty(), "Use an interactive prompt or --token-stdin")
        import getpass
        token = getpass.getpass("One-time invitation: ")
    _, registry_key = invitation(args.origin, token, args.repo, args.accept_scope)
    root_info(args.work, directory.resolve(), github_repo=args.repo if args.check_github_origin else None)
    with Vault(directory, pilot=args.pilot_file_key, create=not args.replace) as vault, vault.exclusive():
        client = Client(vault)
        if args.replace:
            require(vault.get("release_key") != registry_key, "Use separate registry and release trust keys")
            vault.replace_enrollment()
        else:
            updates.provision(vault, registry_key)
        client.prepare(args.origin, token, args.work, args.repo, args.accept_scope,
                       check_github_origin=args.check_github_origin)
        client.enroll()
        return _result(client.status())


def _service(vault, argv, *, once=False):
    from . import updates
    from .client import Client
    from .vault import now
    client = Client(vault)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    failures = vault.get("service_failures", 0) if once else 0
    while not stop.is_set():
        try:
            with vault.exclusive():
                if vault.get("state") in ("revoked", "rejected"):
                    client.cycle()  # Only takes out what is left in a folder that was out of reach before.
                    return 0
                if once:
                    remaining = vault.get("next_retry", 0) - now()
                    if 0 < remaining <= 1000:
                        return 0
                connected = client.cycle()
                failures = 0 if connected else failures + 1
                automatic = vault.get("automatic_updates") and now() >= vault.get("next_update", 0)
                release = (vault.get("release") or {}).get("message", {}).get("version")
            if connected and automatic:
                try:
                    release = updates.fetch(vault, automatic=True)
                except Exception:
                    with vault.exclusive():
                        vault.put("update_error", "Update not installed. Check the authorized channel.")
                        vault.put("next_update", now() + 3600)
                else:
                    with vault.exclusive():
                        vault.put("next_update", now() + 86400)
                        vault.put("update_error", None)
            if not once and release and release != __version__:
                command = updates.launcher(vault, argv)
                vault.close()
                return updates.launch(command)
        except Exception as exc:
            failures += 1
            # Paths, input, provider responses and tracebacks never go to the service log.
            if failures == 1:
                print(f"Presence cycle deferred ({type(exc).__name__}). Check local status.", file=sys.stderr)
        delay = min(900, 15 * 2 ** min(6, failures)) if failures else 60
        delay = random.uniform(0.9, 1.1) * delay
        if once:
            if failures or vault.get("service_failures"):
                with vault.exclusive(), vault.transaction():
                    vault.put("service_failures", min(6, failures))
                    vault.put("next_retry", int(now() + delay) if failures else 0)
            return 0
        stop.wait(delay)
    return 0


def _definition(args, client):
    from .services import definition
    from .wire import require
    folder = args.output.expanduser().absolute()
    path = folder.resolve()
    require(not path.is_relative_to(client.scope.directory) and not path.is_relative_to(client.vault.root),
            "Keep service definitions outside work and private state")
    outputs = [definition(args.system, client.vault.root, pilot=client.vault.pilot, tray=tray, continuous=args.continuous)
               for tray in ([False, True] if args.tray else [False])]
    folder.mkdir(mode=0o700)
    for name, data in outputs:
        with (folder / name).open("xb") as out:
            out.write(data)
    return _result({"created": [name for name, _ in outputs], "installed": False})


def _tool(args, client, content):
    from .gateway import Gateway
    result = Gateway(client).dispatch(args.action, args.path, content, resume=args.request)
    client.deliver_result(result)
    return _result(result, {"executed": 0, "blocked": 3, "pending": 4}.get(result.get("status"), 1))


def _everywhere(args, client):
    from . import connect, everywhere
    from .wire import require
    policy = client.cached()["policy"]
    require(policy["mode"] != "observe" and "coding" in policy, "Publish rules for coding work before you use them on the whole computer")
    tools = args.tools or connect.found(Path.home())
    require(tools, "No supported AI coding tool was found. Name one, for example: xova-presence connect --everywhere codex")
    if not args.yes:
        print("In every folder on this computer, XOVA will block these tools from erasing work and from turning a protection off.\n"
              "It reports that it blocked something and when, never the command, the folder or a file name. It does not look at or report anything else.\n"
              "XOVA will add its part to these files:", file=sys.stderr)
        for tool in tools:
            print(f"  {connect.NAMES[tool]}: " + " and ".join("~/" + place[tool] for place in (everywhere.SETTINGS, everywhere.RULES) if tool in place),
                  file=sys.stderr)
        print("Your own words and settings stay. To take it out: xova-presence disconnect --everywhere", file=sys.stderr)
        require(sys.stdin.isatty(), "Add --yes to agree without a question")
        require(input("Protect this whole computer? (yes/no) ").strip().lower() in ("y", "yes"), "Nothing was changed")
    before, home = client.vault.get("everywhere", []), str(Path.home().resolve())
    require(client.vault.get("everywhere_home") in (None, home) or not before, "This was turned on for another home folder. Turn it off there first")
    require(client.scope.directory.resolve() != Path(home), "Your work folder is your home folder, so its own check already covers every folder in it")
    require(all(everywhere.works(client.vault, tool) for tool in tools), "The check did not start on this computer, so nothing was changed. Install XOVA's newest program first")
    client.vault.put("everywhere_home", home)
    client.vault.put("everywhere", sorted({*before, *tools}))
    report = everywhere.refresh(client)
    failed = [tool for tool in tools if report[tool]["checks"] == "blocked"]
    if failed:  # Never list a tool as protected when it is not.
        client.vault.put("everywhere", sorted({*before, *(set(tools) - set(failed))}))
        print("Not protected: " + ", ".join(connect.NAMES[tool] for tool in failed) + ". XOVA could not safely change its settings file.", file=sys.stderr)
    return _result({"whole_computer": report, "notice": "Restart open AI sessions. Codex also asks you to trust the new check. Type /hooks in Codex to do that."})


def _connect(args, client):
    from . import connect
    from .wire import require
    require(set(args.tools) <= set(connect.NAMES), "Choose from claude-code, codex and cursor")
    if args.command == "disconnect":
        from . import everywhere
        whole, wrong = {}, None
        try:
            whole = everywhere.disconnect(client, args.tools or None) if client.vault.get("everywhere") else {}
        except ValueError as exc:
            wrong = str(exc)
        left = [connect.NAMES[tool] for tool, row in whole.items() if "blocked" in row.values()]
        if left or wrong:
            print("The check for the whole computer is still in place" + (f" for {', '.join(left)}. XOVA could not safely change its settings file."
                                                                       if left else f". {wrong}."), file=sys.stderr)
        result = {"whole_computer": whole}
        if not args.everywhere:
            result = {"disconnected": connect.disconnect(client, args.tools or None), **(result if whole else {})}
        return _result(result, 1 if left or wrong else 0)
    client.poll()
    client.cached()
    if args.everywhere:
        return _everywhere(args, client)
    folder = client.scope.directory
    tools = args.tools or connect.found(folder)
    require(tools, "No supported AI coding tool was found. Name one, for example: xova-presence connect codex")
    if not args.yes:
        print(f"XOVA will change these files in {folder}:", file=sys.stderr)
        for tool in tools:
            print(f"  {connect.NAMES[tool]}: {connect.RULES[tool]} (the approved rules) and {connect.SETTINGS[tool]} "
                  "(a check before each action)", file=sys.stderr)
        print("Your own words and settings stay. XOVA keeps its part up to date until you run: xova-presence disconnect",
              file=sys.stderr)
        require(sys.stdin.isatty(), "Add --yes to agree without a question")
        require(input("Connect these tools? (yes/no) ").strip().lower() in ("y", "yes"), "Nothing was changed")
    client.vault.put("tools", sorted({*client.vault.get("tools", []), *tools}))
    report = connect.refresh(client)
    client.poll()
    return _result({"connected": report, "possible_conflicts": connect.conflicts(folder),
                    "notice": "Restart open AI sessions. Codex also asks you to trust the new check. Type /hooks in Codex to do that."})


def _execute(args, argv, updated):
    if args.command == "privacy":
        return _result({"classes": NOTICE, "notice": PRIVACY, "optional_github_check": GITHUB_NOTICE})
    from . import updates
    from .client import Client
    from .scope import MAX_FILE
    from .vault import Vault, state_directory
    from .wire import require

    command = args.command
    directory = (args.state or state_directory()).expanduser().absolute()
    pilot = args.pilot_file_key
    if command == "enroll" and not args.replace:
        return _enroll(args, directory)
    if not updated and command not in ("channel", "update"):
        with Vault(directory, pilot=pilot) as vault:
            launch = updates.launcher(vault, argv)
        if launch:
            return updates.launch(launch)
    if command == "enroll":
        return _enroll(args, directory)
    if command == "hook":
        from .hook import run
        return run(directory, pilot, sys.stdin.buffer, args.tool)
    if command == "guard":
        from .guard import run
        from .wire import require
        program = args.program[1:] if args.program[:1] == ["--"] else args.program
        require(program and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.name), "Give the server's name and its command")
        return run(directory, pilot, args.name, program)
    if command == "contain":
        from .contain import run
        from .wire import require
        program = args.program[1:] if args.program[:1] == ["--"] else args.program
        require(program and re.fullmatch(r"[A-Za-z0-9_. -]{1,64}", args.name), "Give a name and the program's command")
        return run(directory, pilot, args.name, program, args.keep, args.offline)
    if command in ("tray", "window"):
        from . import desktop
        return desktop.run(directory, pilot, tray=command == "tray")
    content = None
    if command == "verify-change" or (command == "tool" and args.action in ("create", "edit")):
        raw = sys.stdin.buffer.read(MAX_FILE + 1)
        require(len(raw) <= MAX_FILE, "Input exceeds the work limit")
        content = raw.decode("utf-8")
    with Vault(directory, pilot=pilot) as vault:
        client = Client(vault)
        if command in ("serve", "tick"):
            return _service(vault, argv, once=command == "tick")
        if command == "status":
            return _result(client.status())
        if command == "update" and not args.manifest and not args.wheel:
            return _result({"verified": updates.fetch(vault), "effective": "next launch"})
        with vault.exclusive():
            if command in ("copy-archive", "verify-archive", "release-archive"):
                from . import archive
                if command == "copy-archive":
                    return _result(archive.copy(vault, args.file))
                return _result(archive.verify(vault, args.file, args.sha256, release=command == "release-archive"))
            if command == "resume-enrollment":
                client.enroll()
            elif command == "sync":
                online = client.cycle(force=args.scan)
                return _result({**client.status(), "connected": online}, 0 if online else 2)
            elif command == "rotate":
                client.rotate()
            elif command == "retire":
                client.retire()
            elif command == "trial":
                from .gateway import Gateway
                result = Gateway(client).trial()
                return _result(result, 0 if result["result"] == "passed" else 1)
            elif command == "integration-settings":
                from . import services
                client.scope.check()
                if args.include_guard:
                    client.poll()
                    require(client.cached()["policy"]["mode"] != "observe",
                            "Admit the device and publish an enforcement policy before installing a guard")
                return _result(services.integration_settings(directory, pilot=pilot, guard=args.include_guard))
            elif command == "service-files":
                return _definition(args, client)
            elif command in ("connect", "disconnect"):
                return _connect(args, client)
            elif command == "tool":
                return _tool(args, client, content)
            elif command == "verify-change":
                from .gateway import verify_change
                return _result(verify_change(client, args.request, args.path, content))
            elif command == "channel":
                updates.configure(vault, args.trusted_key, args.origin, automatic=args.auto)
            elif command == "update":
                from .release import MAX_WHEEL
                require(args.manifest and args.wheel and args.manifest.stat().st_size <= 8192
                        and args.wheel.stat().st_size <= MAX_WHEEL, "Supply the signed manifest and wheel")
                version = updates.stage(vault, json.loads(args.manifest.read_bytes()), args.wheel.read_bytes())
                return _result({"verified": version, "effective": "next launch"})
            else:
                raise ValueError("Unsupported command")
            return _result(client.status())


def main(argv=None, *, updated=False):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--trusted-key" in argv:
        from .release import pin_arguments
        argv = pin_arguments(argv)
    args = parser().parse_args(argv)
    try:
        return _execute(args, argv, updated)
    except Exception as exc:
        if args.command == "hook":
            message = "XOVA could not verify the installation and work policy."
            return _result({"permission": "deny", "user_message": message, "agent_message": message} if args.tool == "cursor"
                           else {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                        "permissionDecisionReason": message}})
        if isinstance(exc, ImportError):
            message = "Install the signed Presence package with its required extras."
        elif isinstance(exc, OSError):
            message = "Check private storage and connectivity. Use resume-enrollment for an interrupted invitation."
        elif type(exc).__name__ == "Refusal":
            message = str(exc)
        else:
            message = "Could not verify this operation. Check enrollment, local state and key access."
        print("XOVA Presence: " + message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
