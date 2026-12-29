"""Turn a scan into XOVA inventory import documents.

Each AI system in use becomes one entry that XOVA admits as DETECTED and Not reviewed.
Nothing here approves, assigns owners or claims a review. The department is an explicit
input, never invented. Same scan, same inputs: byte-identical documents.
"""
import hashlib
import re

SOURCE_SYSTEM = "xova-scan"
MAX_ENTRIES = 25
MAX_NOTE = 1000  # XOVA's discovery_note limit
SYSTEM_KINDS = {"mcp_server": "MCP server", "ai_app": "AI app", "ai_cli": "AI command-line tool",
                "ai_library": "AI library", "custom_agent": "Custom AI agent", "plugin": "AI plugin", "editor_extension": "AI editor add-on",
                "browser_extension": "AI browser add-on", "scheduled_job": "Scheduled job that runs AI", "local_model": "AI model file"}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "item"


def to_xova(report: dict, *, team: str, added_on: str, machine: str) -> list:
    if not isinstance(team, str) or not team.strip():
        raise ValueError("--team is required: XOVA needs the owning department, and xova-scan never guesses one")
    machine_id = hashlib.sha256(machine.encode()).hexdigest()[:12]
    reach_of = {name: cap for cap, names in report.get("reach", {}).items() for name in names}
    grouped, packages = {}, {}
    for f in report.get("found", []):
        if f["kind"] in SYSTEM_KINDS:
            grouped.setdefault((f["kind"], f["name"]), []).append(f["where"])
            packages.setdefault((f["kind"], f["name"]), set()).add(f.get("package") or "")
    entries = []
    for (kind, name), wheres in sorted(grouped.items()):
        label = SYSTEM_KINDS[kind]
        where = f"{len(wheres)} projects" if len(wheres) > 1 else wheres[0]
        pkgs = sorted(packages[(kind, name)]) if "" not in packages[(kind, name)] else []
        tail = f" Package: {pkgs[0]}." if len(pkgs) == 1 else ""  # one label, two packages: no single identity
        if name in reach_of:
            tail += f" Can reach: {reach_of[name]}."
        tail += " Not reviewed."
        head = f"Found by xova-scan {str(report.get('version', ''))[:40]} on {added_on}: {label} ("
        room = MAX_NOTE - len(head) - len(tail) - 2
        if len(where) > room:  # shorten the location, never the facts after it
            where = where[:max(room - 3, 0)] + "..."
        note = f"{head}{where}).{tail}"
        if len(note) > MAX_NOTE:  # tail alone too long (huge reach label): drop optional facts, keep the honest end
            note = f"{head[:MAX_NOTE - 40]}{where[:20]}...). Not reviewed."
        key = f"{kind}:{name}"
        entries.append({
            "entry_id": f"scan-{machine_id}-{_slug(kind)}-{_slug(name)}-{hashlib.sha256(key.encode()).hexdigest()[:8]}",
            "source_object_id": f"{machine_id}:{key}",
            "tool_name": name,
            **({"package_identity": pkgs[0]} if kind == "mcp_server" and len(pkgs) == 1 else {}),
            "owning_team": team.strip(),
            "added_on": added_on,
            "discovery_note": note,
            "status": "under_review",  # found, not reviewed; XOVA requires a lifecycle status
        })
    return [{"source_system": SOURCE_SYSTEM, "entries": entries[i:i + MAX_ENTRIES]}
            for i in range(0, len(entries), MAX_ENTRIES)] or [{"source_system": SOURCE_SYSTEM, "entries": []}]
