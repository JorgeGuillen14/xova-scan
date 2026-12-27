"""Opt-in, work-scoped presence. Importing xova_scan alone never loads this service or its dependencies."""

from .. import __version__

GUARD_MATCHER = "^(Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|Task|Agent|WebFetch|WebSearch|mcp__.*)$"

CONFIG = ("Reports approved work configuration names, supported libraries, model family, MCP counts, "
          "whether credentials appear configured, and signals for XOVA hooks and requests to bypass permissions or disable hooks.")
NOTICE = {
    "managed": "Also reports known AI apps and command-line tools on this computer, including personal installs. " + CONFIG,
    "byod": "Scans only the selected work folder. No host inventory. " + CONFIG,
    "limited": "Only this integration’s policy decisions and health. No application or work configuration scan.",
}
GITHUB_NOTICE = ("This integration also checks the local .git/config origin against the assigned GitHub project. "
                 "Only a match or unavailable signal is reported. A mismatch can suspend this integration. "
                 "No Git command, remote URL or configuration value is sent.")
PRIVACY = ("Reports are attributed to the assigned employee, device, session and registered agent. The registry "
           "receives OS family, agent version, declared repository, opaque targets and request references, actions, "
           "policy outcomes and times. Autopilot can pause work for reported bypass settings or linked device risk. "
           "No prompts, source text, local paths, key values, personal accounts or browser history are sent to the "
           "registry. Work tools return requested file content to the calling AI client. Local status can show file "
           "names and commands for requests. The work tools support small ordinary text files and never delete one. "
           "If you connect Claude Code, Codex or Cursor, XOVA adds the approved rules and a check to that tool's files in "
           "the work folder, puts them back if they change, and reports only which tool was affected. The registry learns "
           "the kind of each action, whether it was allowed, and whether tests passed before work ended, never the command itself.")
