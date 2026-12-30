# XOVA Presence pilot

Presence reports a single approved work integration to one XOVA organization. The original `xova-scan` command remains an independent, local inventory tool. It neither enrolls a device nor starts the service.

## Before enrollment

Use one named account, one dedicated work directory and a private state directory on a local encrypted volume. IT provides the HTTPS origin, repository label, ownership class, a short-lived invitation and an independently verified installer. Verify the organization and signer with IT over a separate channel. Do not take an origin or release key from a repository, prompt, model response or unverified download. Do not commit a token, a generated service definition or a personal installation path.

| Scope accepted by the employee | What discovery reads |
| --- | --- |
| `managed` | Known application and command locations, potentially including personal installs, plus the work configuration below. Use only on company equipment. |
| `byod` | Selected files in the approved work directory. No host application inventory. |
| `limited` | No software scan. This integration still reports its health and work-tool decisions. |

Work discovery checks `package.json`, `pyproject.toml`, `requirements.txt`, `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/mcp.json` and `.vscode/mcp.json`. Supported names, library or MCP package identity, model family, configuration flags and counts may be reported. A credential flag is a reason to check storage locally. It does not disclose the value or prove misuse. Unsupported tools and locations can be missed. An observed configuration does not establish use.

An invalid or changing configuration, an unreadable application location or an indirect requirements file produces a partial result. The client retries unchanged partial scans after 15 minutes. It never follows a manifest into another directory. The unpinned count covers recognized package runners without an unambiguous exact version. It does not identify the bytes actually installed.

A reported bypass request means a scoped settings file requested bypass permissions or disabled hooks. A reported hook means the file contained the expected blocking hook pattern. Neither field establishes what ran. Claude Code can ignore the permission request or protect a managed hook through [settings precedence](https://code.claude.com/docs/en/settings) and [managed hook controls](https://code.claude.com/docs/en/hooks). Review the active configuration with IT before acting on a signal. Before an agent update, simulate and review any automatic suspension rule against both kinds of requests.

The registry receives the employee assignment, agent and device identifiers, OS family, client version, repository label, timestamps, policy results, pseudonymous session and work-file references. The endpoint does not submit source text, prompts, file paths, credential values or browsing history to the registry. File tools return requested text to the calling AI client. Only connect a client approved for this work. The work folder may contain sensitive information even with the filename restrictions.

## Install a signed release

Use Python 3.11 or later and a dedicated environment. Keep the environment outside both the work folder and the state directory. Obtain the bootstrap archive `verify.pyz` and its expected digest from separate, trusted channels. Verify that digest before running it. The archive uses the organization's preinstalled dependencies. The installer never resolves a dependency or runs setup code from the candidate wheel.

This example uses a POSIX shell in an approved download directory. On Windows use `py -3.13 -m venv` and the environment's `Scripts\python.exe`. Provision a reviewed dependency set or an approved wheelhouse. The optional desktop requires a Python build with Tk, Pystray 0.19.5 and a reviewed Pillow version. Omit `--desktop` for a headless agent.

```sh
python3 -m venv "$HOME/.local/share/xova-agent"
PY="$HOME/.local/share/xova-agent/bin/python"
"$PY" -I -m pip install --only-binary=:all: 'cryptography==50.0.2' 'keyring>=25.6,<27' 'mcp==1.30.0'
"$PY" -I verify.pyz verify --manifest release.json --wheel xova_scan-0.7.0-py3-none-any.whl \
  --trusted-key="$PUBLISHER_PIN" --min-serial "$MIN_SERIAL"
"$PY" -I verify.pyz install --gateway --manifest release.json --wheel xova_scan-0.7.0-py3-none-any.whl \
  --trusted-key="$PUBLISHER_PIN" --min-serial "$MIN_SERIAL"
"$PY" -I -m pip check
```

The publisher pin and minimum serial come from IT. The registry's evidence key and software release key have different purposes. A signature verifies the package against the pin. It does not provide Apple notarization, Microsoft signing, proof of a clean host or protection against an attacker controlling the local account. Keep the interpreter and launcher under organizational change control.

## Connect and admit

Activate the environment or use its absolute executable path. `xova-presence` below is equivalent to `"$PY" -I -m xova_scan.presence.cli`. Use `--state /absolute/private/directory` before the command if there are several authorized work installations. Keep that choice consistent.

```sh
xova-presence privacy
xova-presence enroll --origin https://registry.example.org --repo example/code \
  --work "$HOME/work/code" --accept-scope byod
xova-presence status
```

1. Confirm the scope first. Enter the single-use invitation at the prompt. For managed rollout, pass it on standard input with `--token-stdin`, never in command arguments or log files. It expires in 15 minutes.
2. The credential store must be unlocked. Presence uses macOS Keychain, Windows Credential Manager or Linux Secret Service. Test-only `--pilot-file-key` stores the wrapping key beside state on Unix and must be repeated for every command. Never use it with customer data.
3. Compare the device key fingerprint shown in `status` with the independent reviewer. A reviewer other than the issuer and employee admits the device in **Environment → Devices**. Until then the device receives no active policy.
4. Run `xova-presence sync --scan`. The first policy is observation only. Verify scope, inventory links and assigned version in the registry. On a limited installation expect no application inventory.
5. If a reply was lost, run `xova-presence resume-enrollment`. If the invitation was refused, obtain a new one and repeat `enroll` with `--replace`. Replacement is available for a failed enrollment or a terminated registration. Suspension requires a reviewer. Never delete the state directory to work around an enrollment problem.

## Background reporting and local status

```sh
xova-presence service-files --output "$HOME/xova-service-review"
xova-presence tick
xova-presence status
```

This creates new definitions for review. It does not register or start a service. Deploy them as the enrolled, unprivileged user. Use a dedicated account session with the same unlocked credential store, trusted CA configuration and absolute interpreter path. The default worker exits between checks, normally once per minute. It checks for work-configuration changes on each cycle and rescans daily. It backs off after failures. `--continuous` generates definitions for a resident worker instead. Pick one mode.

| Platform | Activation after administrator and employee review | Stop |
| --- | --- | --- |
| macOS | Install `org.xova.presence.plist` in the user's `~/Library/LaunchAgents`, check it with `plutil -lint`, then use `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.xova.presence.plist"`. | `launchctl bootout "gui/$(id -u)/org.xova.presence"` |
| Windows | Review the generated `org.xova.presence.ps1` and deploy it under the organization's script-signing policy. It registers a limited, interactive logon task named `XOVA Presence`. Check its history after logon. | Disable that task in Task Scheduler. |
| Linux | Place `org.xova.presence.service` in `~/.config/systemd/user`, run `systemctl --user daemon-reload` and `systemctl --user enable --now org.xova.presence.service`. Verify the next tick after a manifest change. | `systemctl --user disable --now org.xova.presence.service` |

With desktop dependencies installed, `xova-presence window` shows work status and local request details. `xova-presence tray` provides a separate menu. Add `--tray` at generation time for its own definition. Closing the tray leaves the worker running. The worker does not need a desktop window. Do not schedule both a generated worker and an additional timer.

## Control an approved coding workflow

1. In **Governance → Policies**, simulate a rule on one admitted test device. Have another eligible reviewer publish it. The latest assigned version wins, including a later fleet rollout. An all-device change also applies to future admissions. For a rollback submit the prior definition for independent publication as a new version.
2. After `sync`, run `xova-presence integration-settings --include-guard` inside the installed environment. This prints the local MCP entry and an optional Claude Code hook. It never edits the AI client's settings. Review interpreter, state location, matcher and failure behavior.
3. From the approved repository, register the `mcp_local` object under the server name `xova` at local scope. For example, `claude mcp add-json --scope local xova '<object>'` takes the inner object. Keep unrelated settings. Merge the reviewed `claude_settings_local` hooks into local settings through the supported configuration channel. Avoid duplicate matchers and keep personal paths out of source control. See [Claude Code MCP configuration](https://code.claude.com/docs/en/mcp) and [hook failure handling](https://code.claude.com/docs/en/hooks). The blocking failure option for command hooks requires Claude Code 2.1.295 or later. Confirm the installed version and test the actual managed configuration.
4. The named `xova-file-tools` point performs bounded work-relative read, create and edit operations on ordinary text files up to 128 KiB. Existing files cannot be overwritten through create. Editing needs independent approval. The safety boundary refuses links, traversal, restricted names, arbitrary commands, deletion and delegation. The integration is intentionally inactive for file effects until an enforcement policy is published. `claude-code-hook` can prevent supported native calls or return them to Claude Code for its own checks. A handoff does not establish execution. Direct programs, a disabled hook and other access paths remain outside this control.
5. Run `xova-presence trial` on an admitted work directory with a permitted read. It creates one disposable file, checks the permitted read and prohibited deletion, verifies the file and cleans up that unchanged test file. Have a reviewer separately sample ordinary work in **Evidence → Samples**. The trial does not count as ordinary work.

### One rulebook for Claude Code, Codex and Cursor

An organization can publish one answer for each kind of work: allow, ask the person, ask a different person, or block. It can also list approved rules in their exact words. Each person connects their own tools once, from any folder:

```sh
xova-presence connect                    # Every supported tool XOVA finds. Or name them: connect codex cursor
xova-presence disconnect                 # Takes XOVA's parts out again
```

`connect` lists the files it will change and asks first. In the work folder it writes only its own parts and leaves every other word and setting as it was.

| Tool | Approved rules | Check before each action |
| --- | --- | --- |
| Claude Code | `.claude/rules/xova.md` | `.claude/settings.local.json` |
| Codex | A marked section at the top of `AGENTS.md` | `.codex/hooks.json`. Codex asks the person to trust it once. |
| Cursor | `.cursor/rules/xova.mdc` | `.cursor/hooks.json` |

The background service puts these parts back when they are changed or removed, and tells the organization which tool was affected. It never sends the files or their text. `connect` also shows lines in the person's own instruction files that may work against the rules. Only that person sees them. Offboarding takes XOVA's parts out. If the folder is out of reach at that moment, XOVA tries again when it is back. When a file named `xova.md` or `xova.mdc` was already there, XOVA leaves it alone and reports that it could not add the rules.

XOVA reads a command to name the kind of work. It treats a command as routine only when it recognizes every part. Anything else counts as unknown. Erasing work and turning protection off are always blocked. This reader is not a sandbox. A project's own tests and scripts can still do whatever the project says.

A permission to push covers one repository, the commits that were there when it was requested and the places they go. Anything new needs a new permission. A push must be a command of its own, run from that repository's folder. The permission does not pin files that another command uploads.

**Before an AI says it is finished.** When project files changed, XOVA looks for a test command that passed on the files as they are now. Without one it sends the AI back, at most twice, then hands the decision to the person and keeps the record. A test run counts only when it decides the result alone, so a run behind a pipe or in the background does not count. In Codex, end the test command with `&& echo xova-tests-passed`, because Codex does not report failures. XOVA cannot judge whether the tests are good or cover the change. It needs a Git project. Notes ending in `.md` or `.rst` need no tests.

| Limit | Claude Code | Codex | Cursor |
| --- | --- | --- | --- |
| Can show the person a question | Yes | No. XOVA blocks, and the person can run the command. | For commands and connected tools only. Otherwise XOVA blocks. |
| If the check itself cannot run | The action is blocked | The action continues | The action is blocked |
| Checked before finishing | Yes | Yes | No. The rules ask for it. |
| Not covered | Sessions with hooks disabled | Its hosted web search, and hooks the person has not trusted | Cloud agents |

Claude Code and Codex were tested with their installed programs and a scripted local model. Cursor was tested only against its published hook format.

### One limit in every folder

The rules above cover the work folder. A person can also add one limit for every other folder on the computer:

```sh
xova-presence connect --everywhere       # Or name them: connect --everywhere claude-code codex
xova-presence disconnect --everywhere    # Takes only this check out again
```

It blocks two things: erasing work, and turning a protection off. Everything else goes on as before, with no question, no record and no contact with the registry. XOVA lists the files it will change and asks first. Before it changes them, it starts the check and makes sure that it blocks.

- **Still allowed:** deleting temporary files, caches, and build folders that the project's own `.gitignore` names.
- **Where it goes:** `~/.claude/settings.json`, `~/.codex/hooks.json` and `~/.cursor/hooks.json`, with a short rule in `~/.claude/rules/xova.md` and `~/.codex/AGENTS.md`. Other settings stay. Restart open sessions. Codex asks the person to trust the check once with `/hooks`.
- **What is recorded:** that something was blocked, when, and by which tool. Never the command, the folder or a file name.
- **When XOVA has a fault:** it still blocks when its server or its records are away. If the check itself cannot start, work goes on, because a fault in XOVA must not stop a whole computer.
- **Before you uninstall XOVA:** run `xova-presence disconnect --everywhere`, or the tools will keep reporting a check that cannot start.
- **If `disconnect` cannot run:** remove the entry that names `xova_scan.presence.everywhere` from the settings files above.

This check reads commands. It is a safety net against ordinary mistakes, not a sandbox and not a defense against someone who tries to get around it. It cannot see what a script, a program or a connected tool does inside, and it does not stop a file from being overwritten. It sometimes blocks a harmless deletion. Keep backups.

It was tested on macOS with the installed Claude Code and Codex. For Cursor, only its published hook format was used.

### Independent check of a pending change

For a create or edit, use the exact proposed complete UTF-8 bytes. Compare the request reference and digest with the reviewer over a separate channel. Do not insert text in a shell command, paste it into the registry or add a newline. The local comparison refreshes policy and checks the current revision. It cannot approve, redeem or execute a change.

```sh
xova-presence verify-change "$REQUEST_ID" src/example.py < "$REVIEWED_FILE"
```

A different authorized person decides in **Attention → Requests**. Repeat an approved MCP operation in the same session with the same path and bytes. For a CLI-originated request, run `xova-presence tool edit src/example.py --request "$REQUEST_ID" < "$REVIEWED_FILE"`. A CLI cannot resume an MCP request. Changes to content, original revision, version, device or session invalidate the grant. A read that requires approval also binds local file identity and revision metadata. Re-check an uncertain result before retrying. The native hook checks the target again immediately before handoff. A different program can still change it afterward. Use a private work folder without competing writers. File effects replace ordinary files and can change inherited permissions or extended attributes. Keep files with special access requirements outside this workflow. One approval is usable once for up to 15 minutes. CLI tool exit codes are 0 for executed, 3 for blocked, 4 for pending and 1 when unconfirmed. Check the file and the queue before retrying an uncertain outcome.

## Outages and offboarding

* An explicit denial, a bad signature and a network outage have different meanings. Only a permitted cached read with offline reads explicitly enabled can continue during an outage. The cache expires at its signed deadline or the admission deadline, whichever comes first. Offline writes and redemptions are refused. Disconnected endpoints cannot learn about a suspension immediately.
* The encrypted local queue holds at most 512 events or 8 MiB with space reserved before starting work. Queue exhaustion blocks new effects. Delivery is ordered and idempotent. Over-age metadata is reported as a gap after reconnect. Terminal or refused submissions can remain in a separate encrypted local archive. Review the archived count with IT before decommissioning. Protect the state directory and OS key together.
* A tool reports an effect separately from delivery. An accepted report requires a matching signed acknowledgment of the original action. A pending report is still in the encrypted queue. Unconfirmed delivery can mean that the registry received only a gap notice. Check the queue and any archived records before retrying.
* Before new work, the client verifies the queued records against the local encrypted counters and checks the records themselves. If verification fails, work pauses and the next poll withholds policy acknowledgment. Revocation still applies. Preserve the installation, contact IT and compare the local records with the registry and retained checkpoints. Do not reset a queue to make it look empty. A complete rollback of local state before any external contact can escape a local check.
* `xova-presence rotate` rotates the device signing key. To leave, reconnect and sync first, resolve undelivered work, run `xova-presence retire --confirm`, verify revocation at the registry, disable reviewed service and tray definitions, and remove only the XOVA-specific client entries. IT can revoke a lost device in the registry. An offline device may keep its cached read access until expiry. The organization determines the retention of encrypted local archives, old releases and OS wrapping keys. Do not remove a shared credential store.

## Publisher operations

Build on a controlled machine from a reviewed clean checkout. Keep the publisher's private key in a separate private directory on an encrypted volume and out of release archives. The test key from an integration run is never a production key.

```sh
python -I tools/build_bootstrap.py "$OUT/verify.pyz"
python -I -m pip wheel --no-deps --wheel-dir "$OUT" .
python -I "$OUT/verify.pyz" init-key --key-file "$KEYDIR/publisher.key" > "$OUT/release.pub"
python -I "$OUT/verify.pyz" sign --key-file "$KEYDIR/publisher.key" \
  --wheel "$OUT/xova_scan-0.7.0-py3-none-any.whl" --serial 1 --manifest "$OUT/release.json"
```

Generate a key only at initial provisioning. Use a new manifest file, strictly increasing serial and version for an upgrade. To return to an earlier signed wheel, sign that earlier wheel again with a higher serial and `--rollback-from` naming the installed version. A release authorization expires after 30 days by default. A staged wheel is validated again before it runs.

For manual updates use `xova-presence update --manifest /approved/release.json --wheel /approved/<filename>`. For optional HTTPS distribution publish the manifest at `/xova/releases/release.json` and the signed wheel beside it. Authorize checks with `xova-presence channel --trusted-key="$PUBLISHER_PIN" --origin https://updates.example.org --auto`. Omit `--auto` to stop automatic checks. Restart the client to use newly staged code. The updater does not install new dependencies. A new interpreter, dependency set or publisher pin requires a separate managed deployment.

## Runtime compatibility

On first enrollment, patched SQLite engines use a local write-ahead log. The agent keeps full synchronous commits for the start of a work operation and its outcome. Older engines create a rollback journal instead. XOVA uses the upstream version threshold of 3.51.3 or later, allows the 3.44.6 and 3.50.7 fixes, and excludes the withdrawn 3.52.0 release. See [SQLite's checkpoint fix](https://sqlite.org/wal.html#the_wal_reset_bug) and [withdrawal notice](https://sqlite.org/releaselog/3_52_0.html).

Check the Python runtime installed for this user with `"$PY" -I -c 'import sqlite3; print(sqlite3.sqlite_version)'`. An older runtime refuses an existing write-ahead log. Restore the supported interpreter for this installation. Do not remove or move database sidecars, and never run a device vault from a shared or synchronized folder.

## If archived reports need attention

The separate local archive accepts at most 1,024 records or 16 MiB of encrypted metadata. An incompatible report or a change of enrollment that needs more space stops without advancing the delivery cursor. The employee can see the archived count and bytes with `xova-presence status`. Contact IT to resolve the incompatibility. Normal event age limits still apply to the queue.

IT can retain a sealed copy in a new file inside a private, access-controlled directory outside both the installation and the repository. Use the same installation and OS credential store to check it. This is a local record of metadata that could not be delivered. The file contains no wrapping key, no live queue and no registry acknowledgement.

```sh
xova-presence copy-archive --file "$PRIVATE_DIR/reviewed.xova"
# Retain the displayed sha256 in a protected IT record, then verify the retained copy.
xova-presence verify-archive --file "$PRIVATE_DIR/reviewed.xova" --sha256 "$ARCHIVE_SHA256"
```

Copy and verification leave the originals in place. Only after IT confirms the retention decision and checks recovery of the exact copy, run `xova-presence release-archive --confirm --file "$PRIVATE_DIR/reviewed.xova" --sha256 "$ARCHIVE_SHA256"` to free that batch. This operation rechecks the ciphertext, account key, contents and current local archive before removing matching archived rows in one transaction. It never removes active queued reports. A previously larger archive may require another batch with a fresh filename. Keep the original OS wrapping key and private state available for as long as the retained copy is needed. Never copy a pilot file key into production.

## Optional GitHub work folder check

For an ordinary GitHub checkout an administrator may require **Local GitHub origin** on an invitation. Accept only for an approved BYOD work folder or a managed device. Add `--check-github-origin` to `enroll` after reviewing the scope. Both sides must agree. The default remains an assigned repository label. A limited integration cannot opt into this check.

The agent reads up to 64 KiB of the selected folder's `.git/config` to compare a single `origin` with the assigned `owner/project`. Supported formats include `https://github.com/owner/project.git`, `git@github.com:owner/project.git` and `ssh://git@github.com/owner/project.git`. Extra remotes, URL rewrites, includes, alternate worktrees, push URLs, inline credentials, links, malformed or unsupported settings cannot establish a match. This origin check never launches Git, reads global configuration, connects to a remote or sends a remote URL. It reports a match or an unavailable signal. It does not establish repository ownership, the selected commit, the effective Git transport or the identity of the person at the keyboard.

Use `sync` shortly before admission or resumption. A missing or changed origin blocks work locally, including cached reads, and invalidates cached access. An offline mismatch is retained for the next connection even if the file changes back. A reported mismatch suspends an active integration and cancels outstanding approvals. Investigate it with the reviewer. After a fresh matching signal, an independent reviewer must resume access. If the scope was wrong, revoke and re-enroll. Do not disable a required check by downgrading the client.
