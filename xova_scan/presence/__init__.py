"""Opt-in, work-scoped presence. Importing xova_scan alone never loads this service or its dependencies."""

from .. import __version__

NOTICE = {
    "managed": "Reports known AI app and CLI names, supported work configuration, policy decisions and health.",
    "byod": "Only the chosen work folder's supported configuration, policy decisions and health. No host inventory.",
    "limited": "Only this integration's policy decisions and health. No application or work configuration scan.",
}
PRIVACY = ("The registry gets device, OS family, agent version, work repository label, opaque file identifiers, "
           "policy outcomes and timestamps. Prompts, source text, local paths, key values, personal accounts "
           "and browsing history are excluded. Work tools return requested file content to the calling AI client.")
