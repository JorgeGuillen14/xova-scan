"""Find AI by what it is, not by a list of names.

A program describes itself: its own summary, keywords, the AI services it may contact, the AI libraries it needs, the
command a scheduled job starts. That works for products nobody has listed yet. Reads small settings and package files
only. Never opens documents, chats or browsing history, and never records a value that could be a secret.
"""

import json
import os
import plistlib
import re
import shlex
from pathlib import Path

LIMIT = 1_000_000
# General words for the technology, then the few makers whose names other tools use to say what they work with.
WORDS = re.compile(r"\b(?:ai|a\.i\.|gpt|chatgpt|llms?|genai|(?:large )?language models?|generative|artificial intelligence|ai agents?|agentic|"
                   r"model context protocol|mcp|openai|anthropic|claude|gemini|copilot|codex|ollama|mistral|deepseek|perplexity)\b", re.I)
SERVICES = re.compile(r"\b(?:api\.openai\.com|chatgpt\.com|api\.anthropic\.com|claude\.ai|claude\.com|generativelanguage\.googleapis\.com|gemini\.google\.com|"
                      r"api\.mistral\.ai|api\.groq\.com|openrouter\.ai|api\.x\.ai|api\.deepseek\.com|api\.perplexity\.ai|localhost:11434|127\.0\.0\.1:11434)\b", re.I)
MAKERS = re.compile(r"^(?:com\.openai|com\.anthropic|com\.apple\.(?:siri\.|generative)|ai\.|com\.[a-z0-9-]*ai\.)", re.I)
TOOL_ONLY = {"mcp", "fastmcp", "@modelcontextprotocol/sdk"}  # A program can offer tools to an AI without being one.
IMPORTS = re.compile(r"^\s*(?:import|from)\s+(?:openai|anthropic|claude_agent_sdk|google\.genai|google\.generativeai|langchain\w*|litellm|ollama|transformers|"
                     r"llama_index|crewai|autogen\w*|mistralai|cohere|groq)\b|require\(['\"](?:openai|@anthropic-ai/[\w-]+)['\"]\)", re.M)


def _json(path):
    try:
        if path.stat().st_size > LIMIT:
            return None
        data = json.loads(path.read_text(encoding="utf-8", errors="strict"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def _plist(path):
    try:
        if path.stat().st_size > LIMIT:
            return None
        data = plistlib.loads(path.read_bytes())
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, plistlib.InvalidFileException, RecursionError):
        return None


def _inside(folder):
    try:
        return sorted(p for p in folder.iterdir() if not p.name.startswith("."))
    except OSError:
        return []


def _says(*parts):
    text = " ".join(p if isinstance(p, str) else " ".join(map(str, p)) if isinstance(p, (list, tuple)) else "" for p in parts)
    return bool(WORDS.search(text.replace("-", " ").replace("_", " ")))


def _uses(names, libraries):
    return any(str(n).lower() in libraries or str(n).lower().startswith("@anthropic-ai/") for n in names or ())


def _agents(home, rep):
    """Agents that a person, or another AI, wrote for an AI tool. One file is one agent."""
    for tool, folder in (("Claude Code", ".claude/agents"), ("Codex", ".codex/agents"), ("Cursor", ".cursor/agents"), ("Gemini", ".gemini/agents"),
                         ("OpenCode", ".config/opencode/agent"), ("Copilot", ".copilot/agents")):
        root = home / folder
        for path in sorted(p for suffix in ("*.md", "*.toml") for p in root.rglob(suffix)) if root.is_dir() else ():
            if path.stem.lower() not in ("readme", "agents", "license"):
                rep.add("custom_agent", path.stem, f"{tool}: {path}")


def _plugins(home, rep):
    """Add-ons for AI tools. Each one describes itself in plugin.json. Older versions of one add-on count once."""
    places = [("Claude Code", home / ".claude/plugins/cache", "*/*/*"), ("Claude Code", home / ".claude/plugins/synced", "*/*"),
              ("Codex", home / ".codex/plugins/cache", "*/*/*"), ("Cursor", home / ".cursor/plugins/cache", "*/*/*")]
    seen = set()
    for tool, root, shape in places:
        for folder in sorted(root.glob(shape), reverse=True) if root.is_dir() else ():
            about = next((d for d in map(_json, [folder / "plugin.json", *sorted(folder.glob(".*-plugin/plugin.json"))]) if d), None)
            if not about or not isinstance(about.get("name"), str) or (tool, about["name"]) in seen:
                continue
            seen.add((tool, about["name"]))
            rep.add("plugin", about["name"][:100], f"{tool}: {folder}")
            for agent in sorted((folder / "agents").glob("*.md")) if (folder / "agents").is_dir() else ():
                rep.add("custom_agent", agent.stem, f"{tool}: {agent}")
    listed = (_json(home / ".claude/plugins/installed_plugins.json") or {}).get("plugins")
    for key in sorted(listed) if isinstance(listed, dict) else ():  # Some add-ons do not describe themselves.
        if ("Claude Code", key.rsplit("@", 1)[0]) not in seen:
            rep.add("plugin", key.rsplit("@", 1)[0], f"Claude Code: {key}")
    # Claude's own app keeps add-ons that can act as small tool servers.
    for folder in _inside(home / "Library/Application Support/Claude/Claude Extensions"):
        if about := _json(folder / "manifest.json"):
            rep.add("plugin", str(about.get("display_name") or about.get("name") or folder.name)[:100], f"Claude app: {folder.name}")


def _connectors(home, rep):
    """Online services that the person's Claude account has connected. The file keeps only their names."""
    listed = (_json(home / ".claude.json") or {}).get("claudeAiMcpEverConnected")
    for name in listed if isinstance(listed, list) else ():
        if isinstance(name, str):
            rep.add("mcp_server", name.removeprefix("claude.ai ")[:100], "claude.ai connector")


def _helpers(home, rep):
    """Apps that an AI tool keeps in its own folder, for example to control the screen."""
    for tool in (".claude", ".codex", ".cursor", ".gemini"):
        for app in sorted((home / tool).glob("*/*.app")):
            rep.add("ai_app", app.stem, str(app))


def _editor_extensions(home, rep, libraries):
    # An editor can also bring its own. Editors that are AI themselves are already on the list as one thing.
    built_in = [p / "Contents/Resources/app/extensions" for p in _inside(Path("/Applications")) if p.suffix == ".app"
                and p.stem.casefold() not in {f["name"].casefold() for f in rep.found if f["kind"] == "ai_app"}]
    for place in [home / editor / "extensions" for editor in (".vscode", ".cursor", ".windsurf", ".antigravity", ".vscode-insiders")] + built_in:
        for folder in _inside(place):
            about = _json(folder / "package.json")
            if not about:
                continue
            offers = about.get("contributes") if isinstance(about.get("contributes"), dict) else {}
            # Many ordinary add-ons lend a function to an AI, or list themselves under "AI" in the shop. That does not make them AI.
            acts = any(k in offers for k in ("languageModels", "languageModelChatProviders"))
            if acts or _says(about.get("displayName"), about.get("description")) \
                    or _uses(about.get("dependencies"), libraries):
                name = about.get("displayName")
                name = about.get("name") if not isinstance(name, str) or name.startswith("%") else name
                rep.add("editor_extension", str(name)[:100], f"{place.parent.name.lstrip('.')}: {folder}")


def _browser_extensions(home, rep):
    support = home / "Library/Application Support"
    for browser in ("Google/Chrome", "Google/Chrome Beta", "Microsoft Edge", "BraveSoftware/Brave-Browser", "Arc/User Data", "Chromium", "Vivaldi", "Comet"):
        for profile in _inside(support / browser):
            for folder in _inside(profile / "Extensions"):
                versions = _inside(folder)
                about = _json(versions[-1] / "manifest.json") if versions else None
                if not about:
                    continue

                def word(value):
                    """Names may point into the language file that comes with the extension."""
                    found = re.fullmatch(r"__MSG_(\w+)__", value) if isinstance(value, str) else None
                    if not found:
                        return value if isinstance(value, str) else ""
                    words = _json(versions[-1] / "_locales" / str(about.get("default_locale", "en")) / "messages.json") or {}
                    entry = next((v for k, v in words.items() if k.lower() == found[1].lower()), {})
                    return str(entry.get("message", "")) if isinstance(entry, dict) else ""
                name, sites = word(about.get("name")), json.dumps([about.get(k) for k in ("host_permissions", "permissions", "externally_connectable")])
                if name and (_says(name, word(about.get("description"))) or SERVICES.search(sites)):
                    rep.add("browser_extension", name[:100], f"{browser}: {folder.name}")


def _jobs(home, rep, commands):
    """Scheduled work that starts an AI, or a script that does."""
    calls = re.compile(r"(?:^|[\s/\"'(;&|])(?:" + "|".join(map(re.escape, sorted(commands))) + r")(?=[\s\"');&|]|$)", re.M)
    for path in _inside(home / "Library/LaunchAgents"):
        job = _plist(path) if path.suffix == ".plist" else None
        words = [str(w) for w in (job or {}).get("ProgramArguments") or [(job or {}).get("Program", "")]]
        if not any(words):
            continue
        text = " ".join(words)
        found = calls.search(text) or _says(Path(words[0]).name) or MAKERS.match(str(job.get("Label", "")))
        inner = []
        for word in words:
            inner.append(word)  # The whole word too: a folder name can hold spaces.
            try:
                inner += shlex.split(word)
            except ValueError:
                pass
        for word in dict.fromkeys(inner):
            script = Path(os.path.expanduser(word))
            if found or not script.is_absolute() or script.suffix not in (".sh", ".py", ".js", ".mjs", ".ts", ".zsh", ""):
                continue
            try:
                if not script.is_file():
                    continue
                body = script.read_text(encoding="utf-8") if script.stat().st_size <= LIMIT else ""
            except (OSError, UnicodeError):
                continue
            found = calls.search(re.sub(r"^\s*#.*$", "", body, flags=re.M)) or IMPORTS.search(body) or SERVICES.search(body)
        if found:
            rep.add("scheduled_job", str(job.get("Label") or path.stem)[:100], str(path))


def _models(home, rep):
    manifests = home / ".ollama/models/manifests"
    for path in sorted(p for p in manifests.rglob("*") if p.is_file() and not p.name.startswith(".")) if manifests.is_dir() else ():
        parts = path.relative_to(manifests).parts
        rep.add("local_model", f"{'/'.join(parts[1:-1]).removeprefix('library/')}:{parts[-1]}", f"Ollama: {path}")
    for place, label in ((home / ".cache/huggingface/hub", "Hugging Face"), (home / ".lmstudio/models", "LM Studio"), (home / ".cache/lm-studio/models", "LM Studio")):
        for folder in _inside(place):
            if label == "Hugging Face" and folder.name.startswith("models--"):
                rep.add("local_model", folder.name.removeprefix("models--").replace("--", "/"), f"{label}: {folder}")
            elif label == "LM Studio":
                for model in _inside(folder):
                    rep.add("local_model", f"{folder.name}/{model.name}", f"{label}: {model}")


def _project(path):
    """A command can be a short script that starts a program somewhere else. That program's folder describes it."""
    try:
        with path.open("rb") as stream:
            text = stream.read(2000)
    except OSError:
        return None
    if not text.startswith(b"#!"):
        return None
    text = text.decode("utf-8", "replace")
    # A path in quotes can hold spaces.
    for found in [a or b for a, b in re.findall(r"\"(/[^\"\n$]+)\"|'(/[^'\n]+)'", text)] + re.findall(r"/[^\s\"'$]+", text):
        for folder in list(Path(found).parents)[:4]:
            try:
                about = (folder / "pyproject.toml").read_text(encoding="utf-8")[:LIMIT] if (folder / "pyproject.toml").is_file() else ""
            except (OSError, UnicodeError):
                continue
            if about:
                return [m for m in re.findall(r'^(?:name|description)\s*=\s*"([^"]*)"', about, re.M)]
    return None


def _programs(home, rep, libraries):
    """Command-line programs and shared libraries, from the description that each package carries."""
    seen = {(f["kind"], os.path.realpath(f["where"])) for f in rep.found}
    folders = [Path(p) for p in dict.fromkeys(os.environ.get("PATH", "").split(os.pathsep)) if p.startswith(("/opt/homebrew", "/usr/local", str(home)))]
    commands, packages = set(), set()
    for folder in folders:
        for path in _inside(folder):
            real = Path(os.path.realpath(path))
            if ("ai_cli", str(real)) in seen or not os.access(real, os.X_OK) or path.name in commands:
                continue
            package, project = next((p for p in list(real.parents)[:6] if p not in (home, *home.parents) and (p / "package.json").is_file()), None), _project(real)
            about = _json(package / "package.json") if package else None
            if about:
                # Keywords are for being found in a shop, so they are not proof. One package can bring several commands.
                ai = _says(about.get("name"), about.get("description")) or _uses(about.get("dependencies"), libraries - TOOL_ONLY)
                own = about.get("bin")
                if package in packages or isinstance(own, dict) and path.name != next(iter(own), path.name):
                    continue
            elif project:
                ai = _says(*project)
            else:
                ai = bool(MAKERS.match(".".join(real.parts[-3:-1]))) or _says(path.name)
            if ai:
                commands.add(path.name)
                packages.add(package)
                rep.add("ai_cli", path.name, f"{path} (package {about['name']})" if about and about.get("name") else str(path))
    # Docker keeps its own commands in one folder. Their names say what they are for.
    for path in _inside(home / ".docker/cli-plugins"):
        if path.exists() and re.search(r"\b(?:ai|agent|model|mcp)\b", path.name.replace("-", " ")):
            rep.add("mcp_server" if path.name.endswith("-mcp") else "ai_cli", path.name, str(path))
    places = [p for root in ("/opt/homebrew/lib", "/usr/local/lib") for p in Path(root).glob("python3*/site-packages")]
    places += Path("/Library/Frameworks/Python.framework/Versions").glob("3*/lib/python3*/site-packages")
    for place in places + [*(home / "Library/Python").glob("3*/lib/python/site-packages")]:
        for info in sorted(place.glob("*.dist-info")):
            try:
                about = (info / "METADATA").read_text(encoding="utf-8", errors="replace")[:20000].split("\n\n", 1)[0]
            except OSError:
                continue
            fields = {k.lower(): v for k, _, v in (line.partition(": ") for line in about.splitlines())}
            name = fields.get("name", "")
            if name.lower() != "xova-scan" and (name.lower().replace("_", "-") in libraries or _says(fields.get("summary"))):
                rep.add("ai_library", name, str(info))
    known = {f["name"] for f in rep.found}
    for root in ("/opt/homebrew/opt", "/usr/local/opt"):
        for recipe in sorted(Path(root).glob("*/.brew/*.rb")):
            try:
                about = re.search(r'^\s*desc "([^"]*)"', recipe.read_text(encoding="utf-8")[:LIMIT], re.M)
            except (OSError, UnicodeError):
                continue
            if recipe.stem not in known and (recipe.stem in libraries or about and _says(about[1])):
                known.add(recipe.stem)
                rep.add("ai_library", recipe.stem, str(recipe.parent.parent))
    for root in ("/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules"):
        for folder in _inside(Path(root)):
            for package in _inside(folder) if folder.name.startswith("@") else [folder]:
                about = _json(package / "package.json")
                if about and not about.get("bin") and (str(about.get("name")).lower() in libraries or _says(about.get("description"))):
                    rep.add("ai_library", str(about["name"]), str(package))


def _apps(home, apps_dir, rep):
    """Apps whose own details name an AI maker or say that they are AI."""
    known = {f["name"].casefold() for f in rep.found if f["kind"] == "ai_app"}
    for folder in (apps_dir, home / "Applications", Path("/System/Applications")):
        for app in _inside(folder):
            about = _plist(app / "Contents/Info.plist") if app.suffix == ".app" and app.stem.casefold() not in known else None
            if about and not about.get("LSBackgroundOnly") and (folder == Path("/System/Applications") or not about.get("LSUIElement")) and (MAKERS.match(str(about.get("CFBundleIdentifier", ""))) or _says(app.stem, about.get("CFBundleDisplayName"), about.get("CFBundleGetInfoString"))
                          or SERVICES.search(json.dumps(about.get("NSAppTransportSecurity", {}), default=str))):
                known.add(app.stem.casefold())
                rep.add("ai_app", app.stem, str(app))


def look(home, apps_dir, rep, libraries, commands):
    libraries = {str(name).lower() for name in libraries}
    _agents(home, rep)
    _plugins(home, rep)
    _connectors(home, rep)
    _editor_extensions(home, rep, libraries)
    _browser_extensions(home, rep)
    _programs(home, rep, libraries)
    _jobs(home, rep, {*commands, *(f["name"] for f in rep.found if f["kind"] == "ai_cli")})
    _models(home, rep)
    _apps(home, apps_dir, rep)
    _helpers(home, rep)
