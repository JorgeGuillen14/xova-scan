"""Optional macOS evidence. Emit catalog labels only, never arbitrary browser data."""
import ctypes
import json
import os
import plistlib
import re
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

SITES = {
    "grok.com": "Grok", "chatgpt.com": "ChatGPT", "chat.openai.com": "ChatGPT",
    "claude.ai": "Claude", "gemini.google.com": "Gemini", "aistudio.google.com": "AI Studio",
    "copilot.microsoft.com": "Copilot", "copilot.cloud.microsoft": "Copilot",
    "perplexity.ai": "Perplexity", "chat.deepseek.com": "DeepSeek", "poe.com": "Poe",
    "chat.mistral.ai": "Le Chat", "meta.ai": "Meta AI", "chat.qwen.ai": "Qwen",
    "notebooklm.google.com": "NotebookLM", "sora.com": "Sora", "character.ai": "Character AI",
    "lovable.dev": "Lovable", "v0.dev": "v0", "bolt.new": "Bolt", "grok.x.ai": "Grok",
    "chat.z.ai": "Z.ai", "claude.com": "Claude", "openrouter.ai": "OpenRouter",
    "midjourney.com": "Midjourney", "elevenlabs.io": "ElevenLabs", "suno.com": "Suno",
    "manus.im": "Manus", "you.com": "You.com", "phind.com": "Phind",
}
CHROMIUM = {"Chrome": "Google/Chrome", "Chrome Beta": "Google/Chrome Beta",
            "Chrome Canary": "Google/Chrome Canary", "Edge": "Microsoft Edge",
            "Brave": "BraveSoftware/Brave-Browser", "Arc": "Arc/User Data",
            "Chromium": "Chromium", "Vivaldi": "Vivaldi", "Opera": "com.operasoftware.Opera",
            "Comet": "Comet", "Atlas": "com.openai.atlas/browser-data-host"}
EXT_NAMES = ("ChatGPT", "Claude", "Grok", "Perplexity", "Gemini", "Copilot", "DeepSeek",
             "Grammarly", "QuillBot", "Monica AI", "Sider", "HARPA AI", "Merlin AI",
             "MaxAI", "ChatSonic", "ChatHub", "Otter.ai", "Fireflies.ai", "AIPRM")
QUERIES = {
    "Chromium": ("SELECT url FROM urls WHERE last_visit_time BETWEEN ? AND ?", 11644473600, 1000000),
    "Firefox": ("SELECT url FROM moz_places WHERE last_visit_date BETWEEN ? AND ?", 0, 1000000),
    "Safari": ("SELECT i.url FROM history_items i JOIN history_visits v ON i.id=v.history_item "
               "WHERE v.visit_time BETWEEN ? AND ?", -978307200, 1),
}


def site(url):
    if not isinstance(url, str) or len(url) > 32768:
        return
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return
    if parsed.scheme not in ("http", "https"):
        return
    if host in ("x.com", "www.x.com", "twitter.com", "mobile.x.com"):
        if re.match(r"^/(?:i/)?grok(?:/|$)", parsed.path, re.I):
            return "Grok"
        return
    for domain, name in SITES.items():
        if host == domain or host.endswith("." + domain):
            return name


def history(path, engine, days):
    sql, offset, scale = QUERIES[engine]
    now = time.time()
    bounds = (int((now - days * 86400 + offset) * scale), int((now + offset) * scale))
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=.3)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4_000_000)
        deadline = time.monotonic() + 5
        db.set_progress_handler(lambda: time.monotonic() > deadline, 1000)
        db.text_factory = lambda b: b.decode("utf8", "replace")
        return {label for (url,) in db.execute(sql, bounds) if (label := site(url))}


def metadata(path, decoder=json.loads):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError
    with path.open("rb") as stream:
        raw = stream.read(4_000_001)
    if len(raw) > 4_000_000:
        raise ValueError
    obj = decoder(raw)
    if not isinstance(obj, dict):
        raise ValueError
    return obj


def extension(name):
    if not isinstance(name, str):
        raise ValueError
    for label in EXT_NAMES:
        if re.search(r"(?<![a-z0-9])" + re.escape(label) + r"(?![a-z0-9])", name, re.I):
            return label
    if re.search(r"\b(?:AI|GPT|LLM|generative AI)\b", name, re.I):
        return "Possible AI extension"


def manifest_name(path):
    data = metadata(path)
    name = data.get("name", "")
    if isinstance(name, str) and name.startswith("__MSG_"):
        key = name[6:-2].casefold()
        locale = data.get("default_locale", "en")
        if not isinstance(locale, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", locale):
            raise ValueError
        for lang in dict.fromkeys([locale, "en", "en_US"]):
            folder = path.parent / "_locales" / lang
            if folder.is_symlink() or folder.parent.is_symlink():
                raise ValueError
            try:
                entries = metadata(folder / "messages.json")
            except FileNotFoundError:
                continue
            for k, value in entries.items():
                if k.casefold() == key and isinstance(value, dict):
                    return value.get("message")
        raise ValueError
    return name


def executables():
    # Darwin libproc PROC_UID_ONLY. No arguments, environment or shell.
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    ids = (ctypes.c_int * 65536)()
    size = lib.proc_listpids(4, os.getuid(), ids, ctypes.sizeof(ids))
    if size <= 0 or size >= ctypes.sizeof(ids):
        raise OSError
    buf = ctypes.create_string_buffer(4096)
    for pid in ids[:size // ctypes.sizeof(ctypes.c_int)]:
        if pid > 0 and lib.proc_pidpath(pid, buf, len(buf)) > 0:
            yield Path(os.fsdecode(buf.value)).name


def discover(home, apps, days, include_history, live, apps_dir=None):
    checks, gaps, hits = set(), set(), set()
    support = home / "Library/Application Support"
    errors = (OSError, ValueError, sqlite3.Error, RecursionError, OverflowError)

    def dirs(root, label):
        try:
            if root.is_symlink():
                raise ValueError
            return sorted(p for p in root.iterdir() if not p.is_symlink() and p.is_dir())
        except FileNotFoundError:
            return []
        except errors:
            gaps.add(label)
            return []

    def inspect(path, label, reader):
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError
            names = reader(path)
            checks.add(label)
            hits.update((label, n) for n in names if n)
        except FileNotFoundError:
            pass
        except errors:
            gaps.add(label)

    def firefox(path):
        addons = metadata(path).get("addons")
        if not isinstance(addons, list):
            raise ValueError
        for addon in addons:
            if isinstance(addon, dict) and addon.get("type") == "extension":
                locale = addon.get("defaultLocale")
                if isinstance(locale, dict):
                    yield extension(locale.get("name"))

    def profile(root, browser, engine):
        label = browser + " extension records"
        if engine == "Firefox":
            inspect(root / "extensions.json", label, lambda p: list(firefox(p)))
        elif engine == "Chromium":
            for ext in dirs(root / "Extensions", label):
                for version in dirs(ext, label):
                    inspect(version / "manifest.json", label, lambda p: [extension(manifest_name(p))])
        if include_history:
            filename = {"Firefox": "places.sqlite", "Chromium": "History", "Safari": "History.db"}[engine]
            inspect(root / filename, browser + " site visits", lambda p: history(p, engine, days))

    def safari_extension(path):
        data = metadata(path, plistlib.loads)
        info = data.get("NSExtension")
        if isinstance(info, dict) and info.get("NSExtensionPointIdentifier") in (
                "com.apple.Safari.web-extension", "com.apple.Safari.extension"):
            return [extension(data.get("CFBundleDisplayName") or data.get("CFBundleName", ""))]
        return []

    label = "Safari extension records"
    for root in ([apps_dir] if apps_dir else []) + [home / "Applications"]:
        for app in dirs(root, label):
            if app.suffix.casefold() != ".app" or (app / "Contents").is_symlink():
                continue
            for plugin in dirs(app / "Contents/PlugIns", label):
                if plugin.suffix == ".appex" and not (plugin / "Contents").is_symlink():
                    inspect(plugin / "Contents/Info.plist", label, safari_extension)

    for browser, relative in CHROMIUM.items():
        root = support / relative
        if root.is_symlink():
            gaps.add(browser)
            continue
        if browser == "Opera":
            profile(root, browser, "Chromium")
        for folder in dirs(root, browser):
            if folder.name == "Default" or folder.name.startswith("Profile "):
                profile(folder, browser, "Chromium")
    for folder in dirs(support / "Firefox/Profiles", "Firefox"):
        profile(folder, "Firefox", "Firefox")
    if include_history:
        safari = home / "Library/Safari"
        if not safari.is_symlink():
            profile(safari, "Safari", "Safari")
            for folder in dirs(safari / "Profiles", "Safari"):
                profile(folder, "Safari", "Safari")
        else:
            gaps.add("Safari")
    if live:
        label = "Running now"
        names = {n.casefold(): n for n in apps}
        names.update({"ollama": "Ollama", "llama-server": "llama.cpp", "codex": "Codex",
                      "claude": "Claude", "grok": "Grok", "lmstudio": "LM Studio"})
        try:
            for name in executables():
                if name.casefold() in names:
                    hits.add((label, names[name.casefold()]))
            checks.add(label)
        except (OSError, AttributeError):
            gaps.add(label)
    return {"signals": [{"source": s, "tool": n} for s, n in sorted(hits)],
            "checked": sorted(checks), "incomplete": sorted(gaps), "history_days": days if include_history else None}
