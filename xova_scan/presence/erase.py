"""Say whether a shell command would erase work or turn a protection off, in any folder. Nothing here runs a command.

commands.py names what it knows to be harmless and leaves the rest to a person. This one is the opposite: it names what is
known to erase, because everything else goes on without a question. So it cannot see what a script, a program of the
person's own or a connected tool does inside. When a deletion is seen but its place is not clear, it counts as erasing.
"""

import base64
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from .commands import _DATABASES, _ERASE_SQL, _ERASE_WORD, _REMOTE, patched

UNKNOWN = "\0"  # Stands for a part of a word that only the shell knows.
SPLIT, LEFT, RIGHT = "\1", "\2", "\3"  # Where the shell splits a value, and the edges of {a,b}.
SECONDS = 4  # An input that takes longer is judged by its words alone.
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "su", "runuser"}
KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "}", "done", "fi", "esac", "coproc"}
# Folders and files that a project's own tools make again.
MADE_AGAIN = {"node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".turbo", ".parcel-cache", "htmlcov", ".ds_store"}
MADE_AGAIN_NAMES = MADE_AGAIN | {"*.pyc", "*.pyo", ".coverage", ".eslintcache", "npm-debug.log", "yarn-error.log", "nohup.out", "a.out"}
# Options of these programs that take a separate value, before the command that they start.
WRAPPERS = {"command": "", "builtin": "", "exec": "a", "nohup": "", "caffeinate": "tw", "stdbuf": "ioe", "nice": "n", "env": "uCSP", "timeout": "sk",
            "gtimeout": "sk", "sudo": "ugpCThDR", "doas": "uC", "xargs": "InPLEJRsad", "parallel": "jNnIaS", "ionice": "cnp", "arch": "", "script": "tT",
            "time": "of", "watch": "n", "flock": "wE", "setsid": "", "chronic": ""}
LONG = {"--signal", "--kill-after", "--user", "--group", "--max-args", "--max-procs", "--max-lines", "--delimiter", "--arg-file", "--adjustment",
        "--unset", "--chdir", "--jobs", "--interval", "--format", "--output", "--package", "--host", "--prompt", "--class", "--classdata"}
FIRST = {"timeout", "gtimeout", "script", "flock"}  # Their first plain word is not the command.
# Programs that start another one, and the word before it.
RUNNERS = {"npx": (), "bunx": (), "pnpx": (), "uvx": (), "npm": ("exec", "x"), "pnpm": ("exec", "dlx"), "yarn": ("exec", "dlx"), "bun": ("x",),
           "uv": ("run",), "poetry": ("run",), "pipenv": ("run",), "bundle": ("exec",), "pdm": ("run",), "hatch": ("run",)}
REMOVERS = {"rm", "rimraf", "unlink", "shred", "srm", "del-cli", "truncate"}
# Folders that a project builds again. They count only when the project's own .gitignore names them.
BUILT = {"dist", "build", "out", "target", "coverage", ".venv", "venv", ".cache", ".nuxt", ".svelte-kit", ".output", ".gradle", "deriveddata"}
CACHES = ("Library/Caches", "Library/Developer/Xcode/DerivedData", ".cache")
SETTINGS = re.compile(r"(?:^|/)(?:\.claude/(?:settings(?:\.local)?\.json|rules/xova\.md)|\.codex/(?:hooks\.json|config\.toml)|\.cursor/(?:hooks\.json|rules/xova\.mdc)"
                      r"|claudecode/managed-settings[^/]*)$", re.I)
GIT_HOOK = re.compile(r"(?:^|/)(?:\.git/hooks|\.husky)(?:/|$)", re.I)
SERVICE = re.compile(r"launchagents/[^/]*xova[^/]*$", re.I)


def temporary():
    named = ("/tmp", "/var/folders", "/var/tmp", tempfile.gettempdir()) if os.name != "nt" else (tempfile.gettempdir(),)
    return {Path(place).resolve() for place in named}


class TooLong(Exception):
    pass


class Command:
    def __init__(self):
        self.words, self.writes, self.fed, self.nested, self.piped = [], [], [], [], None
        self.sure = self.joined = False  # Whether it certainly runs, and whether "&&" links it to what follows.
        self.link, self.perhaps = "", False  # What follows it, and whether the rest of its own chain may run without it.


class Reader:
    """Enough of the shell's own grammar to find every simple command: quotes, comments, here-documents and substitutions."""

    def __init__(self, text, known, until=None):
        self.text, self.at, self.known, self.stop = text, 0, known, until or time.monotonic() + SECONDS
        self.commands, self.now, self.waiting, self.simple = [], Command(), [], True

    def end(self, link=""):
        now, self.now = self.now, Command()
        words = now.words
        while words and (words[0] in KEYWORDS or words[0] == "function"):
            self.simple = False
            del words[:2 if words[0] == "function" else 1]
        if words[:1] == ["for"] and len(words) > 1:
            self.simple = False
            self.known[words[1]] = _either(words[3:] if words[2:3] == ["in"] else [])
        elif words[:1] in (["case"], ["select"]):
            self.simple = False
        names = [re.fullmatch(r"([A-Za-z_]\w*)(\+?)=(.*)", word, re.S) for word in words]
        start = next((n for n, found in enumerate(names) if not found), len(words))
        if words[start:start + 1] in (["read"], ["mapfile"], ["readarray"], ["unset"]):
            self.known.update((word, UNKNOWN) for word in words[start + 1:])
        if words and words[0] in ("export", "local", "declare", "readonly", "typeset"):
            names = [found for found, word in zip(names[1:], words[1:]) if not word.startswith("-")]
        for found in filter(None, names if all(names) else []):
            # A name that gets two values could hold either one.
            self.known[found[1]] = UNKNOWN if found[2] or self.known.get(found[1], found[3]) != found[3] and not (
                found[1] in ("TMPDIR", "HOME") and self.simple) else found[3]
        before = self.commands[-1].link if self.commands else ""
        now.sure, now.joined, now.link = self.simple and before not in ("&&", "||", "|") and link not in ("|", "&"), link in ("&&", "|"), link
        now.perhaps = before == "||" or link == "&"
        if words or now.writes or now.nested:
            self.commands.append(now)
        if link == "|":
            self.now.piped = now
        return now

    def until(self, close, documents=True):
        """The text up to the matching bracket, or None. Quotes, comments and here-documents inside it are skipped as a whole."""
        text, start, depth, quote, marks = self.text, self.at, 1, "", []
        opening = {")": "(", "}": "{"}[close]
        while self.at < len(text):
            if time.monotonic() > self.stop:
                raise TooLong
            char = text[self.at]
            if char == "\\" and quote != "'":
                self.at += 1
            elif quote:
                if char == quote[-1]:
                    quote = ""
                elif quote == '"' and text.startswith("$(", self.at):
                    self.at += 2
                    if self.until(")") is None:
                        return None
                    continue
            elif char in "'\"":
                quote = "$'" if char == "'" and text[self.at - 1] == "$" else char
            elif documents and char == "#" and text[self.at - 1] in " \t\n;(":
                self.at = _line(text, self.at)
                continue
            elif documents and (found := HERE.match(text, self.at)) and text[self.at - 1] != "<":
                marks.append((found[2] or found[3] or found[4], bool(found[1])))
                self.at = found.end()
                continue
            elif char == "\n" and marks:
                self.at += 1
                for mark, tabs in marks:
                    self.lines(mark, tabs)
                marks = []
                continue
            elif char == opening:
                depth += 1
            elif char == close:
                depth -= 1
                if not depth:
                    self.at += 1
                    return text[start:self.at - 1]
            self.at += 1
        self.at = start  # It never closes, so what follows is read as commands.
        return None

    def lines(self, mark, tabs):
        found = []
        while self.at < len(self.text):
            end = _line(self.text, self.at)
            line, self.at = self.text[self.at:end], end + 1
            if (line.lstrip("\t") if tabs else line) == mark:
                break
            found.append(line)
        return "\n".join(found)

    def dollar(self):
        """What follows a dollar sign: a name with a value that is known, or something that only the shell knows."""
        text = self.text
        if text.startswith("((", self.at):
            self.at += 1
            self.until(")", False)
            return UNKNOWN
        if text.startswith("(", self.at):
            self.at += 1
            return self.inner(self.until(")"))
        if text.startswith("{", self.at):
            self.at += 1
            found = re.fullmatch(r"(\w+)(?::?[?-].*)?", self.until("}") or "", re.S)
            name = found[1] if found else ""
        else:
            found = NAME.match(text, self.at)
            if not found:
                return "$"
            name = found[0]
            self.at += len(name)
        return "0" if name in ("$", "RANDOM", "SECONDS", "UID") else self.known.get(name, UNKNOWN)

    def inner(self, text):
        """The value of $(...). Only a new temporary file has a place that is known."""
        if text is None:
            return UNKNOWN
        self.now.nested.append(text)
        text = re.sub(r"2>\s*/dev/null|['\"]", " ", re.sub(r"\$\{TMPDIR(?::?-/tmp)?\}|\$TMPDIR", "/tmp", text)).replace("/tmp//", "/tmp/")
        if ".." in text or not all(re.fullmatch(r"\s*mktemp(?:\s+-[dqu]+|\s+-t\s+[\w.-]+|\s+/tmp/[\w.-]+)*\s*", part) for part in text.split("||")):
            return UNKNOWN
        return str(sorted(temporary())[0] / "made-by-mktemp")

    def word(self):
        """One word as the program receives it, or None when there is none."""
        made, started, text = [], False, self.text
        while self.at < len(text):
            char = text[self.at]
            if char in " \t\n;&|()<>":
                break
            started = True
            if char == "{" and (found := BRACES.match(text, self.at)):
                made.append(LEFT + ("1" if ".." in found[1] and "," not in found[1] else found[1]) + RIGHT)
                self.at = found.end()
                continue
            self.at += 1
            if char == "\\":
                if text[self.at:self.at + 1] != "\n":
                    made.append(text[self.at:self.at + 1])
                self.at += 1
            elif char == "'":
                close = text.find("'", self.at)
                if close < 0:
                    continue  # It never closes, so what follows is read as commands.
                made.append(text[self.at:close])
                self.at = close + 1
            elif char == '"':
                while self.at < len(text) and text[self.at] != '"':
                    char = text[self.at]
                    self.at += 1
                    if char == "\\" and text[self.at:self.at + 1] in ('"', "\\", "$", "`", "\n"):
                        made.append(text[self.at])
                        self.at += 1
                    elif char == "$":
                        made.append(self.dollar())
                    elif char == "`":
                        made.append(self.tick())
                    else:
                        made.append(char)
                self.at += 1
            elif char == "$":
                if text.startswith('"', self.at):
                    pass
                elif found := ESCAPED.match(text, self.at):
                    made.append(UNKNOWN if "\\" in found[1] else found[1])
                    self.at = found.end()
                else:
                    made.append(re.sub(r"\s+", SPLIT, self.dollar()))
            elif char == "`":
                made.append(self.tick())
            elif char == "~" and (not made or len(made) < 40 and re.fullmatch(r"[A-Za-z_]\w*\+?=", "".join(made))) and text[self.at:self.at + 1] in ("", "/", " ", "\t", "\n", ";", "&", "|", ")"):
                made.append(str(Path.home()))
            else:
                made.append(char)
        return "".join(made) if started else None

    def tick(self):
        close = self.text.find("`", self.at)
        close = len(self.text) if close < 0 else close
        inner, self.at = self.text[self.at:close], close + 1
        return self.inner(inner)

    def bodies(self):
        """The lines of here-documents are input, not commands, unless a shell reads them."""
        for command, mark, tabs in self.waiting:
            command.fed.append(self.lines(mark, tabs))
        self.waiting = []

    def read(self):
        text = self.text
        while self.at < len(text):
            if time.monotonic() > self.stop:
                raise TooLong
            char = text[self.at]
            if char in " \t":
                self.at += 1
            elif char == "(" and text.startswith("((", self.at) and (not self.now.words or self.now.words == ["for"]):
                start, self.at = self.at, self.at + 1
                self.until(")", False)
                if self.at == start + 1 or text[self.at - 2:self.at] != "))":  # Two subshells, not a sum.
                    self.at = start + 1
                    self.simple = False
            elif char == "\\" and text[self.at:self.at + 2] == "\\\n":
                self.at += 2
            elif char == "#":
                self.at = _line(text, self.at)
            elif char == "\n":
                self.at += 1
                self.end()
                self.bodies()
            elif char in ";()":
                self.simple = self.simple and char == ";"
                self.at += 1
                self.end()
            elif char == "|":
                self.at += 1
                double = text[self.at:self.at + 1] == "|"
                self.at += double or text[self.at:self.at + 1] == "&"
                self.end("||" if double else "|")
            elif char == "&":
                self.at += 1
                if text[self.at:self.at + 1] == ">":
                    continue
                double = text[self.at:self.at + 1] == "&"
                self.at += double
                self.end("&&" if double else "&")
            elif char in "<>":
                sign = ARROW.match(text, self.at)[0]
                self.at += len(sign)
                if sign in "<>" and text[self.at:self.at + 1] == "(":
                    self.at += 1
                    self.now.nested.append(self.until(")") or "")
                    self.now.words.append(UNKNOWN)
                    continue
                if self.now.words and self.now.words[-1] in ("1", "2") and text[self.at - len(sign) - 1] in "12":
                    self.now.words.pop()  # The number belongs to the arrow.
                while text[self.at:self.at + 1] in (" ", "\t"):
                    self.at += 1
                target = self.word()
                if target is None:
                    continue
                if sign in ("<<", "<<-"):
                    self.waiting.append((self.now, target, sign == "<<-"))
                elif sign == "<<<":
                    self.now.fed.append(target)
                elif ">" in sign and sign != ">&":
                    self.now.writes.append(target)
            else:
                before = self.at
                word = self.word()
                if self.at == before:
                    self.at += 1
                elif word is not None:
                    self.now.words += _expand(word)
        self.end()
        return self.commands


ARROW = re.compile(r"<<<|<<-?|<>|>>|>\||[<>]&|[<>]")
HERE = re.compile(r"<<(?!<)(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([\w.-]+))")
ESCAPED = re.compile(r"'((?:\\.|[^'\\])*)'", re.S)
NAME = re.compile(r"[A-Za-z_]\w*|[0-9@*#?$!-]")
BRACES = re.compile(r"\{([^{}\s'\"$`\\;|&()<>]{0,300}(?:,|\.\.)[^{}\s'\"$`\\;|&()<>]{0,300})\}")


def _line(text, at):
    end = text.find("\n", at)
    return len(text) if end < 0 else end


def _expand(word):
    """The words that the shell makes of one: {a,b} becomes two, and an unquoted value splits at its spaces."""
    found = [word]
    while LEFT in found[0]:
        if len(found) > 200:
            return [UNKNOWN]
        found = [w[:w.index(LEFT)] + part + w[w.index(RIGHT) + 1:] for w in found for part in w[w.index(LEFT) + 1:w.index(RIGHT)].split(",")]
    return [part for w in found for part in w.split(SPLIT) if part or SPLIT not in w]


def _either(items):
    """A value that stands for each of these. Where it is used, all of them are judged."""
    if not items or len(items) > 200 or any("," in item for item in items):
        return UNKNOWN
    return LEFT + ",".join(items) + RIGHT


def _whole(value):
    """A path from the top, also as Windows writes it."""
    return value.startswith("/") or re.match(r"[A-Za-z]:[\\/]", value) is not None


def _name(word):
    return re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe")


def _split(args, taking="", joined=""):
    """The options, their letters and the plain names. Everything after "--" is a name.

    A letter in "taking" has a value, in the same word or the next. One in "joined" has it only in the same word."""
    options, letters, names, at = [], "", [], 0
    while at < len(args):
        arg = args[at]
        at += 1
        if arg == "--":
            names += args[at:]
            break
        if arg.startswith("--"):
            options.append(arg)
        elif arg.startswith("-") and len(arg) > 1:
            options.append(arg)
            for n, letter in enumerate(arg[1:], 2):
                letters += letter
                if letter in taking and n == len(arg):
                    at += 1
                if letter in taking or letter in joined:
                    break
        else:
            names.append(arg)
    return options, letters, names


class Judge:
    def __init__(self, cwd, state, until=None):
        self.heres, self.before = [Path(cwd)], []  # Every folder this could be in now, and those that count again after an "&&" chain.
        self.state, self.placed, self.until = Path(state), [], until or time.monotonic() + SECONDS  # "placed" is what was linked or moved.
        self.known = {name: os.environ[name] for name in ("HOME", "TMPDIR") if os.environ.get(name)}

    def command(self, text, depth=0, apart=True):
        """Whether any part erases. "apart" is a shell of its own, so its folder and names end with it."""
        if depth > 6:
            return True
        kept = self.heres, self.before, dict(self.known)
        start, link = self.heres, ""
        try:
            for each in Reader(text, self.known, self.until).read():
                if link not in ("&&", "||", "|"):
                    start = self.heres
                link = each.link
                if time.monotonic() > self.until:
                    raise TooLong
                if any(self.command(inner, depth + 1) for inner in each.nested):
                    return True
                if any(self.guarded(target) for target in set(each.writes)):
                    return True
                if each.piped:
                    each.fed += each.piped.fed + ([" ".join(each.piped.words[1:])] if each.piped.words[:1] in (["echo"], ["printf"]) else [])
                if each.words and self.one(each.words, each, depth):
                    return True
                if link == "&":  # The whole chain ran on its own, so the shell never left the folder where it started.
                    self.before += start
                if not each.joined and self.before:
                    self.heres, self.before = list(dict.fromkeys(self.heres + self.before)), []
            return False
        finally:
            if apart:
                self.heres, self.before, self.known = kept

    # ---- Places

    def places(self, value):
        """The real paths that a word could mean, or None when only the shell knows. The last name is not followed, unless a slash follows it."""
        if UNKNOWN in value or len(value) > 4096 or None in self.heres and not _whole(value):
            return None
        if time.monotonic() > self.until:
            raise TooLong
        found = []
        try:
            for here in self.heres[:1] if _whole(value) else self.heres:
                path = Path(value) if here is None else here / value
                follow = value.endswith(("/", "/.")) or path.name in ("", "..")
                found.append(path.resolve() if follow else path.parent.resolve() / path.name)
        except (OSError, RuntimeError, ValueError):
            return None
        return found

    def guarded(self, value, whole=False):
        """The settings that hold XOVA's checks, and XOVA itself. With "whole", also a folder that contains them."""
        places = self.places(value)
        if places is None:
            return SETTINGS.search(value.replace(UNKNOWN, "/")) is not None
        try:
            home, own = Path.home().resolve(), self.state.resolve()
            paths = {*places, *(place.resolve() for place in places)}
        except (OSError, RuntimeError):
            return True
        kept = [Path(str(path).lower()) for path in (own, *self.program(), home / ".claude/settings.json", home / ".codex/hooks.json", home / ".cursor/hooks.json")]
        inside = [Path(str(path).lower()) for path in (own, *self.program())]  # Upper and lower case name the same file on a Mac and on Windows.
        return any(SETTINGS.search(path.as_posix()) or SERVICE.search(path.as_posix()) or any(Path(str(path).lower()).is_relative_to(k) for k in inside)
                   or whole and any(k.is_relative_to(Path(str(path).lower())) for k in kept) for path in paths)

    def program(self):
        """The app or the separate environment that runs this check. Never a Python that the whole computer shares."""
        prefix = Path(sys.prefix).resolve()
        app = next((place for place in (prefix, *prefix.parents) if place.suffix == ".app"), None)
        return [app] if app else [prefix] if (prefix / "pyvenv.cfg").is_file() else []

    def spare(self, value):
        """A temporary file, or something that a project's own tools make again."""
        parts = Path(value).parts
        if UNKNOWN in value or ".." in parts or not parts or "{" in value or value.endswith(("/", "/.")) and re.search(r"[*?\[]", value):
            return False  # With a slash at the end, "*/" would follow links.
        if (parts[-1].lower() in MADE_AGAIN_NAMES or parts[-1].endswith((".pyc", ".pyo", ".tsbuildinfo"))) and not (value.endswith("/") and self.links(value)):
            return True  # In any folder, this name is a cache.
        if any(re.search(r"[*?\[]", part) for part in parts[:-1]):
            return False
        places = self.places(value)
        if not places or any(place.is_relative_to(put) or put.is_relative_to(place) for place in places for put in self.placed or []) or self.placed is None:
            return False
        if value.endswith(".git/index.lock"):
            return True
        for n, part in enumerate(parts):
            if part.lower() in MADE_AGAIN:
                caches = self.places(str(Path(*parts[:n + 1])))
                return bool(caches) and all(any(cache.resolve() in place.parents for cache in caches) for place in places)
        home = Path.home().resolve()
        roots = temporary() | {home / cache for cache in CACHES}
        return all(any(root in place.parents for root in roots) or any(
            path.name.lower() in BUILT and self.ignored(path) for path in (place, *place.parents)) for place in places)

    def links(self, value):
        return any(place.name != Path(value).name for place in self.places(value) or [None] if place) or self.places(value) is None

    def ignored(self, place):
        """Whether the project's own .gitignore names this folder, so that it was built and not written."""
        for folder in place.parents:
            try:
                lines = (folder / ".gitignore").read_text("utf-8", "ignore").splitlines()
            except OSError:
                lines = []
            inside = place.relative_to(folder).as_posix()
            if any(line.strip().strip("/").removeprefix("**/") in (place.name, inside) and not line.startswith(("!", "#")) for line in lines):
                return True
            if (folder / ".git").exists():
                return False
        return False

    def gone(self, names):
        return not names or any(self.guarded(n, whole=True) or not self.spare(n) for n in names)

    # ---- One program

    def one(self, words, each, depth):
        words = list(words)
        if depth > 60:
            return True
        while words and re.match(r"[A-Za-z_]\w*\+?=", words[0]):
            if re.match(r"(?:HUSKY=0|HUSKY_SKIP_HOOKS=|SKIP=|GIT_CONFIG_)", words[0]) and "git" in map(_name, words[1:]):
                return True
            words.pop(0)
        if not words or words[0] in ("for", "case", "select", "function", "[", "[[", "test", "echo", "printf", "read"):
            return False
        program, args = _name(words[0]), words[1:]
        if program in WRAPPERS:
            return self.wrapped(program, args, each, depth)
        if program in SHELLS:
            return self.shell(args, each, depth)
        if program in ("cmd", "powershell", "pwsh"):
            return self.windows(program, args, each, depth)
        if program in ("eval", "trap"):
            return self.command(" ".join(args) if program == "eval" else args[0] if args else "", depth + 1, program == "trap")
        if program in ("cd", "pushd", "popd", "chdir"):
            names = _split(args)[2]
            self.move(names or [str(Path.home()) if program != "popd" else UNKNOWN], each)
            return False
        if program in ("fd", "fdfind"):
            start = next((n for n, a in enumerate(args) if a in ("-x", "-X", "--exec", "--exec-batch")), None)
            return start is not None and self.inside([*args[start + 1:], UNKNOWN], each, depth)
        if program in RUNNERS and (rest := self.runs(program, args)):
            return self.one(rest, each, depth + 1)
        check = getattr(self, "_" + re.sub(r"\W", "_", program), None)
        if check and check(args, each, depth):
            return True
        if program in REMOVERS:
            options, _, names = _split(args, taking="s" if program == "truncate" else "")
            return not (options and not names and {"--help", "--version"} & set(options)) and self.gone(names)
        if program.startswith("mkfs") or program in ("shutdown", "reboot", "halt"):
            return True
        if program in ("mv", "ln", "cp", "install", "mkdir", "tee", "touch", "chmod", "chown", "chflags", "sed", "perl", "ditto"):
            return self.changed(program, args)
        if program in ("apply_patch", "applypatch"):
            found = [patched(text) for text in [*args, *each.fed]]
            return any(removes or any(self.guarded(file) for file in files) for files, removes, _ in found)
        if program in _DATABASES | {"dropdb", "dropuser"}:
            return program.startswith("drop") or any(_ERASE_SQL.search(a) or ERASE_DATA.search(a) for a in [*args, *each.fed])
        if program in ("prisma", "rails", "rake", "supabase", "heroku", "firebase", "knex", "sequelize", "sequelize-cli", "artisan", "php", "python", "python3", "mix"):
            words = " ".join(a for a in args)
            if re.search(r"\bmigrate(?:\s|:)+reset\b|--force-reset|\bdb(?:\s|:)+(?:reset|drop|purge|wipe)|:(?:delete|destroy|reset|drop)\b", words) and (
                    program not in ("php", "python", "python3", "mix")) or re.match(
                    r"artisan (?:migrate:(?:fresh|reset|refresh)|db:wipe)|\S*manage\.py (?:flush|reset_db|sqlflush)|ecto\.(?:drop|reset)", words):
                return True
        if program in _REMOTE | {"docker", "podman", "npm", "pnpm", "yarn", "rclone"}:
            return self.remote(program, args, each, depth)
        if program in ("claude", "codex", "cursor-agent", "agent", "gemini"):
            return any(re.match(r"--dangerously-|--yolo$|--no-hooks$", a) or "bypassPermissions" in a or "disableAllHooks" in a for a in args)
        if program == "xova-presence" or "xova_scan.presence.cli" in args:
            return any(a in ("disconnect", "retire") for a in args)
        if any(a.endswith("this_computer.py") for a in (program, *args)):
            return any(a in ("remove", "start-over") for a in args)  # The XOVA app's own steps. A person takes them in its window.
        return False

    def move(self, targets, each):
        """After "cd". Unless it certainly works, what follows an "&&" chain could still run in the folder before."""
        found = [None if target == "-" else self.places(target) for target in targets]
        places = None if None in found else [place for several in found for place in several]
        if not (places and each.sure and each.piped is None and all(place.is_dir() or place.name == "made-by-mktemp" for place in places)):
            self.before += self.heres
        self.heres = list(dict.fromkeys([*(places or [None]), *(self.heres if each.perhaps else [])]))

    def inside(self, words, each, depth):
        """A command that another one starts, with names in place of {} that nobody can see here."""
        return bool(words) and self.one([re.sub(r"\{[./]*\}|%", UNKNOWN, word) for word in words], each, depth + 1)

    def runs(self, program, args):
        """What npx and its relatives start, without the version in its name."""
        rest = list(args)
        if RUNNERS[program]:
            verbs = RUNNERS[program] + (() if program == "npm" else ("rimraf", "del-cli", "prisma"))
            at = next((n for n, a in enumerate(args[:5]) if a in verbs), None)
            if at is None or at and not args[0].startswith("-") and args[0] != "workspace":
                return []
            rest = args[at + (args[at] in RUNNERS[program]):]
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            if option in ("-p", "--package", "-C", "--dir", "--filter", "--with", "--python", "--group", "--extra", "--env-file") and rest:
                rest.pop(0)
            elif option in ("-c", "--call") and rest:
                return ["sh", "-c", rest[0]]
        return [re.sub(r"(?<=.)@[^/]*$", "", rest[0]), *rest[1:]] if rest else []

    def wrapped(self, program, args, each, depth):
        rest, taking = list(args), WRAPPERS[program]
        while rest and (rest[0].startswith("-") or re.match(r"[A-Za-z_]\w*=", rest[0])):
            option = rest.pop(0)
            if option == "--":
                break
            if program == "env" and option.startswith(("-C", "--chdir")):
                kept, self.heres = self.heres, [None]
                try:
                    return self.wrapped("env", rest if option not in ("-C", "--chdir") else rest[1:], each, depth + 1)
                finally:
                    self.heres = kept
            if program == "env" and option.startswith(("-S", "--split-string")):
                text = option.partition("=")[2] if option.startswith("--") else option[2:]
                return self.command(" ".join([text, *rest]), depth + 1)
            if program == "script" and option == "-c" and rest:
                return self.command(rest[0], depth + 1)
            letter = next((n for n, a in enumerate(option) if n and a in taking), None) if option[:2] != "--" and option[:1] == "-" else None
            if (letter == len(option) - 1 or option in LONG) and rest:
                rest.pop(0)
        if program in FIRST and rest:
            rest.pop(0)
        if not rest:
            return False
        if program not in ("xargs", "parallel"):
            return self.one(rest, each, depth + 1)
        given = each.piped
        if given and given.words and _name(given.words[0]) == "find" and self.harmless(given.words[1:]) and not {"-delete", "-exec", "-printf", "-fprintf"} & set(given.words):
            rest = [part for part in rest if part not in ("{}", "%")]  # Each name it gets may go.
            if _name(rest[0]) in REMOVERS and not _split(rest[1:])[2]:
                return False
        return self.inside([*rest, UNKNOWN], each, depth)

    def shell(self, args, each, depth):
        flag = next((n for n, a in enumerate(args) if re.fullmatch(r"-[a-z]*c[a-z]*", a)), None)
        if flag is not None:
            return any(self.command(text, depth + 1) for text in args[flag + 1:flag + 2])
        script = next((a for a in args if not a.startswith("-")), None)
        if script and re.search(r"xova[^/]*(?:/[^/]*)?(?:off|undo|disable|remove)[^/]*$", script, re.I):
            return True
        return (script is None or "-s" in args) and any(self.command(text, depth + 1) for text in each.fed)

    def windows(self, program, args, each, depth):
        """What cmd and PowerShell are told to do. An encoded command is read. One that cannot be read counts as hidden."""
        texts, low = [], [a.lower() for a in args]
        for n, option in enumerate(low):
            if program == "cmd":
                if found := re.match(r"/{1,2}[a-z:/]*?[ckr](?=$|\W)", option):
                    texts.append(" ".join([args[n][found.end():], *args[n + 1:]]))
                    break
                continue
            name = option.lstrip("-/") if option.startswith(("-", "/")) else None
            if name and ("encodedcommand".startswith(name) or name == "ec"):
                try:
                    texts.append(base64.b64decode(args[n + 1], validate=True).decode("utf-16-le"))
                except (IndexError, ValueError):
                    return True
                break
            if name and "command".startswith(name) or name is None and (n == 0 or low[n - 1] not in _VALUED):
                texts.append(" ".join(args[n + (name is not None):]))
                break
            if name and "file".startswith(name):
                return False
        texts = [text for text in texts if text.strip() != "-"] or each.fed
        return any(powershell(text) or self.command(re.sub(r",\s*", " ", text), depth + 1) for text in texts)

    def changed(self, program, args):
        """Programs that write over, move or link files. Only the settings of the checks matter here."""
        options, letters, names = _split(args)
        if program == "chmod":
            args = [a for a in args if not re.match(r"-[^x]*$", a) or a.startswith("--")]
            if any(re.fullmatch(r"(?:[ugoa]*[-=][rwX]*|-[rw]*x|0?[0-6][0246][0246]|[ugoa]*-[rwx]*x[rwx]*)", a) for a in args[:1]) and any(GIT_HOOK.search(a) for a in args[1:]):
                return True
        if program in ("mv", "ln"):
            found = any(self.guarded(n, whole=True) for n in names[:-1] if program == "mv") or any(self.guarded(n) for n in names[-1:]) or any(
                self.guarded(names[-1].rstrip("/") + "/" + Path(n).name) for n in names[:-1])
            found = found or program == "mv" and any(GIT_HOOK.search(n) for n in names[:-1]) and not GIT_HOOK.search(names[-1])
            if any(o.startswith(("-t", "--target")) for o in options):
                self.placed = None
            elif program == "ln" and len(names) == 1:
                self.placed = [*(self.placed or []), *(self.places(Path(names[0]).name) or [])] if self.placed is not None else None
            elif program == "ln" or not all(self.spare(n) for n in names[:-1]):
                put = self.places(names[-1]) if names else None
                self.placed = None if put is None or self.placed is None else [*self.placed, *put]
            return found
        if program in ("cp", "install", "ditto"):
            return bool(names) and (self.guarded(names[-1]) or any(self.guarded(names[-1].rstrip("/") + "/" + Path(n).name) for n in names[:-1]))
        if program in ("sed", "perl") and "i" not in letters and not any(o.startswith("--in-place") for o in options):
            return False
        return any(self.guarded(n) for n in names)

    def harmless(self, args):
        """Whether find names only caches or temporary files."""
        starts = []
        for arg in args:
            if arg.startswith(("-", "(", "!")):
                break
            starts.append(arg)
        names = [args[n + 1] for n, a in enumerate(args[:-1]) if a in ("-name", "-iname")]
        if names and all(n.lower() in MADE_AGAIN_NAMES for n in names) and not {"-not", "!"} & set(args) and (
                len(names) == 1 and "-o" not in args or args.count("-o") == len(names) - 1):
            return True
        inside = names or "-mindepth" in args
        roots = temporary()
        return bool(starts) and "-L" not in args and all(self.spare(s) or inside and not self.placed and self.placed is not None and all(
            place and (place in roots or roots & set(place.parents)) for place in self.places(s) or [None]) for s in starts)

    def _find(self, args, each, depth):
        plain = self.harmless(args)
        if "-delete" in args:
            return not plain
        for n, arg in enumerate(args):
            if arg in ("-exec", "-execdir", "-ok", "-okdir"):
                inner = []
                for part in args[n + 1:]:
                    if part in (";", "+"):
                        break
                    inner.append(part)
                if plain and inner and _name(inner[0]) in REMOVERS and all(a.startswith("-") or a == "{}" for a in inner[1:]):
                    continue
                if self.inside(inner, each, depth):
                    return True
        return False

    def _tar(self, args, each, depth):
        return "--remove-files" in args

    _gtar = _tar

    def _dd(self, args, each, depth):
        return any(a.startswith("of=") and a != "of=/dev/null" and not self.spare(a[3:]) for a in args)

    def _diskutil(self, args, each, depth):
        return bool(re.search(r"erase|partition|reformat|zerodisk|randomdisk|delete", " ".join(args[:2]), re.I))

    def _tmutil(self, args, each, depth):
        return bool(args) and re.match(r"delete|disable", args[0]) is not None

    def _csrutil(self, args, each, depth):
        return args[:1] == ["disable"]

    _fdesetup = _csrutil

    def _spctl(self, args, each, depth):
        return any("disable" in a for a in args)

    def _crontab(self, args, each, depth):
        return "-r" in args

    def _launchctl(self, args, each, depth):
        return args[:1] and args[0] in ("bootout", "unload", "remove", "disable", "kill", "stop") and any("xova" in a.lower() for a in args[1:])

    def _rsync(self, args, each, depth):
        options, letters, names = _split(args, taking="e")
        if not any(o.startswith(("--del", "--remove-source-files")) for o in options) or "n" in letters or "--dry-run" in options:
            return False
        return not names or not self.spare(names[-1])

    def remote(self, program, args, each, depth):
        if program == "ssh":
            names = _split(args, taking="bcDEeFIiJLlmOopQRSWw")[2]
            far = Judge("/nowhere", self.state, self.until)
            return far.command(" ".join(names[1:]), depth + 1) or len(names) == 1 and any(far.command(text, depth + 1) for text in each.fed) or (
                len(names) > 1 and _name(names[1]) in SHELLS | {"sudo"} and any(far.command(text, depth + 1) for text in each.fed))
        if any(re.fullmatch(r"(?:-X|--request=?|--method=?)?DELETE", a) and (a != "DELETE" or args[n - 1] in ("-X", "--request", "--method"))
               for n, a in enumerate(args)):
            places = [a for a in args if re.match(r"https?://", a)]
            return not places or not all(re.match(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)", a) for a in places)
        names = [a for a in args if not a.startswith("-")]
        if program in ("curl", "wget", "scp", "sftp", "ftp", "nc", "rsync"):
            return False
        if program in ("npm", "pnpm", "yarn"):
            return names[:1] == ["unpublish"]
        if program in ("docker", "podman"):
            if names[:1] == ["compose"] and "down" in names or names[:1] == ["system"] and "prune" in names:
                return any(a in ("-v", "--volumes") for a in args)
            for start in ("exec", "run"):
                if start in names[:4]:
                    return self.contained(args[args.index(start) + 1:], each, depth)
            return names[:1] == ["volume"] and names[1:2] in (["rm"], ["prune"])
        if program == "aws" and "sync" in names[:3] and "--delete" in args or program == "gsutil" and "rsync" in names[:2] and "-d" in args:
            return "--dryrun" not in args
        if program == "rclone":
            return names[:1] and names[0] in ("sync", "purge", "delete", "deletefile", "cleanup", "rmdirs", "move") and "--dry-run" not in args
        if program in ("terraform", "tofu") and names[:1] == ["apply"] and {"-destroy", "--destroy"} & set(args):
            return True
        return any(_ERASE_WORD.fullmatch(a) for a in names[:6 if program in ("gcloud", "az") else 4])

    def contained(self, args, each, depth):
        """The command inside a container. Its folders may be the person's own, so only its temporary files are spared."""
        rest = list(args)
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            single = option.startswith("--") and "=" not in option and option not in (
                "--rm", "--init", "--privileged", "--interactive", "--tty", "--detach", "--read-only", "--no-deps", "--build", "--quiet", "--no-TTY", "--service-ports")
            if (single or option[:2] != "--" and option[-1] in "vewuplhm") and rest:
                rest.pop(0)
        return len(rest) > 1 and Judge("/nowhere", self.state, self.until).one(rest[1:], each, depth + 1)

    def _git(self, args, each, depth):
        args, here = list(args), self.heres[0] if len(self.heres) == 1 else None
        while args and args[0].startswith("-"):
            option = args.pop(0)
            value = args.pop(0) if option in ("-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env") and args else option
            if re.match(r"core\.hookspath", value, re.I) and self.unhooks(value.partition("=")[2], here):
                return True
            if option == "-C":
                here = (self.places(value) or [None])[0]
        if not args:
            return False
        sub, rest = args[0], args[1:]
        options, letters, names = _split(rest, taking={"commit": "mFCct", "push": "o", "checkout": "bB", "tag": "mFu", "clean": "e"}.get(sub, ""), joined="uS" if sub == "commit" else "")
        has = {o.partition("=")[0] for o in options}
        dry = "--dry-run" in has or "n" in letters
        if sub in ("commit", "push", "merge", "rebase", "am", "cherry-pick", "pull") and "--no-verify" in has or sub == "commit" and "n" in letters:
            return True
        if sub == "config":
            if {"--get", "--get-all", "--list"} & has or "l" in letters or names[:1] in (["get"], ["list"]):
                return False
            at = next((n for n, name in enumerate(names) if re.fullmatch(r"core\.hookspath", name, re.I)), None)
            if at is None:
                return False
            return bool({"--unset", "--unset-all"} & has) or "unset" in names[:at] or len(names) > at + 1 and self.unhooks(names[at + 1], here)
        if sub == "push":
            return not dry and bool({"--force", "--force-with-lease", "--mirror", "--delete", "--prune"} & has or set("fd") & set(letters) or any(
                n.startswith(("+", ":")) for n in names[1:]))
        if sub == "reset":
            return bool({"--hard", "--merge", "--keep"} & has)
        if sub == "clean":
            return not dry and ("f" in letters or "--force" in has)
        if sub in ("checkout", "switch"):
            if "f" in letters or {"--force", "--discard-changes"} & has:
                return True
            if sub == "switch" or set("bBt") & set(letters) or {"--track", "--orphan", "--detach"} & has:
                return False
            if "--" in rest or len(names) > 1 or names == ["."] or names and names[0].endswith("/") or "--pathspec-from-file" in has:
                return "--" not in rest or bool(rest[rest.index("--") + 1:])
            return bool(names) and UNKNOWN not in names[0] and any(place and (place / names[0]).exists() for place in ([here] if here else self.heres))
        if sub == "restore":
            return not ({"--staged"} & has or "S" in letters) or "--worktree" in has or "W" in letters
        if sub == "rm":
            return "--cached" not in has and not dry
        if sub == "branch":
            return "D" in letters or ("--force" in has or "f" in letters) and bool({"--delete"} & has or "d" in letters)
        if sub == "submodule" and names[:1] == ["foreach"]:
            return self.command(" ".join(a for a in rest[rest.index("foreach") + 1:] if a != "--recursive"), depth + 1)
        if sub == "rebase":
            return any(self.command(a.partition("=")[2] if a.startswith("--exec=") else rest[n + 1] if n + 1 < len(rest) else "", depth + 1)
                       for n, a in enumerate(rest) if a in ("-x", "--exec") or a.startswith("--exec="))
        if sub == "bisect" and names[:1] == ["run"]:
            return self.one(rest[1:], each, depth + 1) if rest[1:] else False
        if sub == "tag":
            return "d" in letters or "--delete" in has
        if sub == "stash":
            return names[:1] in (["drop"], ["clear"])
        if sub == "worktree":
            return names[:1] == ["remove"] and ("f" in letters or "--force" in has)
        if sub == "update-ref":
            return "d" in letters
        if sub == "reflog":
            return names[:1] in (["expire"], ["delete"])
        if sub == "gc":
            return any(o.startswith("--prune=") for o in options)
        return sub in ("filter-branch", "filter-repo", "prune")


    def unhooks(self, value, here):
        """Another folder for the project's checks is fine when it is really there."""
        return UNKNOWN in value or value.startswith("/dev/") or not (value.startswith((".husky", ".githooks")) or value and here is not None and (here / value).is_dir())


ERASE_DATA = re.compile(r"\bflush(?:all|db)\b|\bdropDatabase\b|\.drop\(|\.deleteMany\(\s*(?:\{\s*\}\s*)?\)", re.I)
POWERSHELL = re.compile(r"(?:^|[\n;|&({])\s*(?:Remove-Item|ri|rd|rmdir|del|erase|rm|Clear-Content|clc|Format-Volume|Clear-Disk|format)(?![-\w])([^\n;|&)}]*)", re.I)
_DELETE_CALL = re.compile(r"\[(?:System\.)?(?:IO\.)(?:File|Directory)\]::Delete\(|\.Delete\(\s*(?:\$true\s*)?\)|(?:^|[\n;|&({\s])(?:iex|Invoke-Expression)\s+[\"'(]*\s*"
                          r"(?:Remove-Item|ri|rd|rmdir|del|erase|rm|Clear-Content|clc)\s", re.I)
_VALUED = {"-executionpolicy", "-ep", "-ex", "-version", "-windowstyle", "-w", "-outputformat", "-inputformat", "-configurationname", "-workingdirectory", "-wd"}
# For a command that this reader could not follow to its end.
WORDS = re.compile(r"(?:^|[\s;&|(/`])(?:rm|rimraf|unlink|shred)\s|\s-delete\b|push\s[^\n;|&]*(?:-f\b|--force)|reset\s+--hard|clean\s+-\w*f", re.I)


def powershell(command):
    """Whether a command in the words of PowerShell or cmd erases something."""
    if _DELETE_CALL.search(command):
        return True
    for found in POWERSHELL.finditer(command):
        names = [n.strip("'\"") for n in re.split(r"[\s,]+", found[1]) if n and not n.startswith(("-", "/"))]
        if not names or any(Path(n.replace("\\", "/")).name.lower() not in MADE_AGAIN_NAMES for n in names):
            return True
    return False


def erases(command, cwd, state, in_powershell=False):
    if in_powershell:
        if powershell(command):
            return True
        command = re.sub(r",\s*", " ", command)
    try:
        return bool(Judge(cwd, state).command(command))
    except Exception:  # Too long, too deep or broken. A fault in this reader must not let a deletion through.
        return WORDS.search(command) is not None
