"""Local Mac inventory. Inspect app metadata only. Never launch the inspected apps."""
import os
import plistlib
import re
import subprocess
import unicodedata
from xml.parsers.expat import ExpatError
from pathlib import Path

from . import _safe
from .mac import metadata, site

IDS = {"ai.x.grok": "Grok", "com.xai.grok": "Grok", "com.openai.chat": "ChatGPT",
       "com.anthropic.claudefordesktop": "Claude", "com.todesktop.230313mzl4w4u92": "Cursor"}
BRANDS = ("Grok", "ChatGPT", "Claude", "Gemini", "Copilot", "Perplexity", "DeepSeek",
          "Ollama", "LM Studio", "Codex", "Mistral", "Chatbox", "GPT4All", "Windsurf",
          "Midjourney", "ChatWise", "ElevenLabs", "Grammarly", "QuillBot", "Whisper",
          "Hugging Face", "OpenAI", "AnythingLLM", "ChatGPT Atlas", "NotebookLM", "BoltAI",
          "Open WebUI", "Jan AI", "Poe AI", "MacWhisper", "DiffusionBee", "Replit",
          "Stable Diffusion", "Otter.ai", "Granola", "ChatSonic", "ChatHub", "Flowise")
AI_PATTERN = re.compile(r"(?<![a-z0-9])(?:AI|GPT|LLM|GenAI|chatbot|AI assistant|text to image)(?![a-z0-9])", re.I)
MULTIPURPOSE = {"x", "twitter", "microsoft word", "microsoft excel", "microsoft powerpoint",
                "microsoft teams", "notion", "slack", "visual studio code", "microsoft edge",
                "google chrome", "opera", "brave browser", "firefox", "zoom.us", "canva"}


def clean(text):
    text = "".join(c if c.isprintable() else " " for c in text)
    if "://" in text or "?" in text or "@" in text:
        return "[private name]"
    return _safe(text)[:110]


def identify(name, catalog):
    text = unicodedata.normalize("NFKC", name).strip().casefold()
    if text in catalog:
        return catalog[text]
    for brand in BRANDS:
        if re.search(r"(?<![a-z0-9])" + re.escape(brand.casefold()) + r"(?![a-z0-9])", text):
            return brand


def indexed(home):
    cmd = ["/usr/bin/mdfind", "-0", "-onlyin", str(home), "-onlyin", "/Applications",
           "-onlyin", "/System/Applications", 'kMDItemContentType == "com.apple.application-bundle"']
    data = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=15, check=True)
    return [Path(os.fsdecode(p)) for p in data.stdout.split(b"\0") if p]


def plist_files(app):
    yield app / "Contents/Info.plist"
    yield app / "Info.plist"
    wrapper = app / "Wrapper"
    if wrapper.is_dir() and not wrapper.is_symlink():
        yield from wrapper.glob("*.app/Info.plist")


def classify(app, catalog):
    fields = [(app.stem, "app name")]
    urls = []
    read = False
    for file in plist_files(app):
        try:
            if any(p.is_symlink() for p in (file.parent, file.parent.parent)):
                continue
            info = metadata(file, plistlib.loads)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError, plistlib.InvalidFileException, ExpatError):
            continue
        read = True
        for key in ("CFBundleDisplayName", "CFBundleName", "CFBundleExecutable", "CFBundleIdentifier"):
            field = info.get(key)
            if isinstance(field, str) and len(field) < 512:
                fields.append((field, key))
        for data in (info, info.get("Manifest"), info.get("WebAppManifest")):
            if isinstance(data, dict):
                urls.extend(data.get(k) for k in ("start_url", "scope", "CrAppModeShortcutURL",
                                                 "WebAppStartURL", "URL", "WKAppBoundDomain"))
    for url in urls:
        if label := site(url):
            return label, "web app destination", read
    for text, key in fields:
        if key == "CFBundleIdentifier" and text.casefold() in IDS:
            return IDS[text.casefold()], key, read
    for text, key in fields:
        if name := identify(text, catalog):
            return name, key, read
    if any(AI_PATTERN.search(t) for t, _ in fields):
        return None, "possible AI, review name", read
    if app.stem.casefold() in MULTIPURPOSE:
        return None, "AI features possible, use unverified", read
    return None, "unclassified", read


def inventory(home, apps_dir, apps, live, running, extras, notes):
    catalog = {a.casefold(): a for a in apps}
    candidates = set(extras) | set(running)
    roots = [home / "Applications"]
    if apps_dir:
        roots.append(apps_dir)
    if live:
        roots.append(Path("/System/Applications"))
        try:
            for p in indexed(home):
                if any(p.is_relative_to(root) for root in roots + [home]) and ".." not in p.parts:
                    candidates.add(p)
        except (OSError, subprocess.SubprocessError):
            notes.add("Spotlight index unavailable. Folder and process checks still ran.")
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            continue
        def missed(_):
            notes.add("Some application folders were unreadable")
        for base, dirs, _ in os.walk(root, onerror=missed):
            for name in dirs.copy():
                if name.lower().endswith(".app"):
                    candidates.add(Path(base) / name)
                    dirs.remove(name)
                elif name.startswith(".") or len(Path(base).parts) - len(root.parts) >= 12:
                    dirs.remove(name)
    rows = []
    for p in sorted(candidates):
        if p.suffix.casefold() != ".app" or p.is_symlink() or not p.is_dir():
            continue
        if any(parent.suffix.casefold() == ".app" for parent in p.parents):
            continue
        label, why, read = classify(p, catalog)
        rows.append((p, {"app": clean(p.stem), "match": label, "reason": why,
                         "metadata": read, "running": p in running}))
    return rows
