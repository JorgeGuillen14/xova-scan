"""Say what an AI coding tool's command is about to do. Nothing here runs a command.

This is a reader, not a sandbox. It names a command as harmless only when it recognizes every part of it.
Anything else is "other", so a person decides. A project's own tests and scripts can do whatever the project says.
"""

import posixpath
import os
import re
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

from .options import understood

RESTRICTED = re.compile(r"(?:^|[._ -])(?:secrets?|keys?|token|credential[s]?|passwords?|private|id_rsa|auth)(?:$|[._ -])", re.I)
# The registry's kinds of work, with the actions each may be. Both programs must agree on this table.
KINDS = {
    "write": ("create", "edit"), "look": ("execute", "read"), "check": ("execute",), "save": ("execute",),
    "install": ("execute",), "send": ("execute",), "web": ("external",), "helper": ("delegate",),
    "tool": ("unknown",), "danger": ("execute",), "other": ("execute", "unknown"),
    "finish": ("execute",), "proved": ("execute",),  # The end of a piece of work, without or with passing tests.
}
ANSWERS = ("allow", "ask", "approval", "deny")
NEVER_AUTOMATIC = ("install", "send", "tool", "other")
FIXED = {"danger": ("deny",), "finish": ("allow", "deny"), "proved": ("allow",)}
DONE = "xova-tests-passed"
MAX_COMMAND = 32 * 1024

_QUIET = re.compile(r"(?:2>&1|[12&]?>\s*/dev/null)(?=[\s;|&)]|$)")
# A quoted message that coding tools often pass this way. The shell uses its text exactly as written.
_MESSAGE = re.compile(r""""\$\(cat <<'(\w+)'\n(?:(?!\1(?:\n|$))[^\n]*\n)*\1\n\s*\)\"""")
_INNER = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd"}
_RUNNERS = {"python", "python3", "node", "perl", "ruby", "php", "osascript"} | _SHELLS
_WRAPPERS = {"command", "env", "exec", "nice", "nohup", "time", "builtin", "caffeinate", "timeout", "xargs", "stdbuf"}
_READERS = {"ls", "pwd", "cat", "head", "tail", "wc", "nl", "stat", "du", "basename", "dirname", "which", "echo", "true"}
_ERASERS = {"shred", "srm", "mkfs", "dd", "diskutil", "fdisk", "format", "shutdown", "reboot", "halt", "killall",
            "sudo", "doas", "su", "csrutil", "spctl", "truncate"}
_PROTECTED = re.compile(r"\.claude/settings|\.claude/rules/xova|\.codex/(?:hooks|config|rules)|\.cursor/hooks|"
                        r"\.cursor/rules/xova|\.git/hooks|core\.hookspath|/ClaudeCode/managed-settings", re.I)
_HIDDEN = (".claude", ".codex", ".cursor", ".git")  # Where the tools and Git keep their settings.
_LEFT_OUT = {"--ignore", "--ignore-glob", "--exclude", "--extend-exclude", "--ignore-pattern", "--testPathIgnorePatterns"}  # Skips what it names.
_OFF = re.compile(r"--dangerously-|--yolo\b|bypassPermissions|disableAllHooks|--no-verify\b|^(?:HUSKY=0|HUSKY_SKIP_HOOKS=|SKIP=)")
_ERASE_SQL = re.compile(r"\b(?:drop\s+(?:table|database|schema)|truncate\s+(?:table\s+)?\w|delete\s+from)\b", re.I)
_DATABASES = {"psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "sqlcmd", "duckdb"}
_REMOTE = {"curl", "wget", "ssh", "scp", "sftp", "rsync", "ftp", "nc", "gh", "glab", "vercel", "netlify", "firebase", "aws",
           "gcloud", "gsutil", "az", "kubectl", "helm", "terraform", "tofu", "pulumi", "heroku", "fly", "flyctl", "wrangler",
           "docker", "podman", "twine", "railway", "supabase", "mail", "sendmail"}
_ERASE_WORD = re.compile(r"(?:delete|destroy|purge|prune|unpublish|terminate|rm|rb|uninstall)(?:-[a-z-]+)?")
_PACKAGES = {"npm", "pnpm", "yarn", "bun"}
_SCRIPTS = {"test", "tests", "lint", "build", "typecheck", "type-check", "check", "format", "unit", "coverage"}
_CHECKS = {"pytest", "mypy", "pyright", "ruff", "flake8", "black", "tsc", "eslint", "prettier", "jest", "vitest", "tox", "nox", "rspec"}
_TESTS = {"pytest", "jest", "vitest", "tox", "nox", "rspec"}
_PROJECT = re.compile(r"(?:\./)?(?:\.?venv/bin|node_modules/\.bin)/[A-Za-z0-9_.-]+")
_NOT_RUN = {"--version", "-V", "--help", "-h", "--collect-only", "--co", "--no-run", "--list", "--listTests", "--if-present",
            "--passWithNoTests", "--pass-with-no-tests", "--dry-run", "--just-print", "--fixtures", "--setup-plan",
            "--collectonly", "--fixtures-per-test", "--markers", "--setup-only", "--cache-show", "--showConfig", "--clearCache", "--init",
            "--list-tests", "--listenvs", "--listenvs-all", "--list-sessions", "--showconfig", "--notest", "--fail-never", "-fn", "--ignore-errors",
            "--keep-going", "--no-fail"}
_NOT_RUN_SHORT = {"go": {"-c", "-n", "-list"}, "tox": {"-l", "-n", "-a"}, "nox": {"-l"}, "dotnet": {"-t"}}
_SHELL_ITSELF = {"exit", "return", "exec", "logout", "alias", "unalias", "set", "unset", "export", "source", ".", "eval", "trap", "hash", "enable",
                 "shopt", "setopt", "unsetopt", "function", "typeset", "declare", "local", "readonly", "builtin", "command"}
_KEEPS_FILES = {"mypy", "pyright", "flake8", "ruff", "eslint"} | _READERS
_SUBCHECKS = {"go": {"test", "vet", "build", "fmt"}, "cargo": {"test", "check", "build", "clippy", "fmt"},
              "dotnet": {"test", "build", "format"}, "swift": {"test", "build"}, "mvn": {"test", "verify", "compile"},
              "make": {"test", "tests", "check", "lint", "build"}, "gradle": {"test", "check", "build"},
              "gradlew": {"test", "check", "build"}}
_INSTALLS = {"pip": {"install", "download"}, "pip3": {"install", "download"}, "uv": {"add", "sync", "pip", "tool"},
             "poetry": {"add", "install"}, "brew": {"install", "upgrade", "tap"}, "cargo": {"install", "add"},
             "go": {"get", "install"}, "gem": {"install"}, "bundle": {"install"}, "apt": {"install"}, "apt-get": {"install"},
             "dotnet": {"add", "tool"}, "composer": {"require", "install"}, "choco": {"install"}, "winget": {"install"},
             **{name: {"install", "i", "add", "ci", "update", "upgrade", "link"} for name in _PACKAGES}}
# Options that make a checking tool run or load something else, and words for work that goes beyond checking.
_LOADS = re.compile(r"-{1,2}(?:exec|toolexec|vettool|rulesdir|override-ini|eval|init-script|globalSetup|to-command)(?:=.*)?|--config=?.*\w=.*", re.I)
_BEYOND = {"deploy", "publish", "release", "upload", "push", "install", "clean", "prod", "production", "uninstall", "destroy", "bootrun",
           "uploadarchives", "publishtomavenlocal", "run", "exec", "start", "migrate", "seed", "reset"}
_BY_NAME = {"make", "gradle", "gradlew", "mvn", "mvnw"}  # Every plain word after these is one more piece of work.
_GIT_LOOK = {"status", "log", "diff", "show", "ls-files", "rev-parse", "blame", "shortlog", "describe"}
_GIT_FLAGS = re.compile(r"-(?:\d+|n|n\d+|s|sb|p|b|w|a|v|vv)|--(?:stat|short|branch|porcelain|oneline|graph|all|cached|staged|check|"
                        r"name-only|name-status|numstat|shortstat|patch|decorate|show-toplevel|abbrev-ref|no-color|list|"
                        r"merged|no-merged|show-current|others|exclude-standard|max-count=\d+|since=[\w .-]+)")


def read(text):
    """Split a command line into its programs. The second value is False when any part was not fully understood."""
    parts, words, word, clear, i = [], [], None, True, 0

    def finish(connector=None):
        nonlocal words, word
        if word is not None:
            words.append(word)
            word = None
        if connector is not None:
            if words:
                parts.append((words, connector))
            words = []

    while i < len(text):
        c = text[i]
        if word is None:
            quiet = _QUIET.match(text, i)
            if quiet:
                i = quiet.end()
                continue
        if c == "\\":
            if i + 1 >= len(text):
                return parts + ([(words, "")] if words else []), False
            if text[i + 1] != "\n":
                word = (word or "") + text[i + 1]
            i += 2
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                clear, end = False, len(text)
            word = (word or "") + text[i + 1:end]
            i = end + 1
            continue
        message = _MESSAGE.match(text, i) if c == '"' else None
        if message:
            word, i = (word or "") + "message", message.end()
            continue
        if c == '"':
            word, i = word or "", i + 1
            while i < len(text) and text[i] != '"':
                if text[i] == "\\" and i + 1 < len(text) and text[i + 1] in '"\\$`\n':
                    i += 1
                elif text[i] in "$`":
                    clear = False
                word += text[i]
                i += 1
            clear &= i < len(text)
            i += 1
            continue
        if c in " \t\r":
            finish()
        elif c in ";\n":
            finish(";")
        elif c in "&|":
            double = text[i:i + 2] == c * 2
            clear &= double or c == "|"
            finish(c * (1 + double) if double or c == "|" else ";")
            i += double
        elif c in "$`<>(){}#!" and not (c in "{}!#" and word is not None):
            # Substitution, redirection and grouping. Keep reading, so a dangerous part is still found inside.
            clear = False
            finish(";" if c in "`()" else None)
        else:
            word = (word or "") + c
        i += 1
    finish("")
    return parts, clear


def _name(word):
    return re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe")


def _protected(arg):
    """Whether an option or file names one of the settings XOVA protects, however the path is written."""
    for value in {arg, arg.partition("=")[2], re.sub(r"^-[A-Za-z]", "", arg)} - {""}:
        path = posixpath.normpath(value.replace("\\", "/"))
        if _PROTECTED.search(value) or _PROTECTED.search(path):
            return True
    return False


def _letters(flag, taking=""):
    """The options inside a joined group such as -am, up to the first one that takes a value."""
    found = ""
    for letter in flag[1:]:
        found += letter
        if letter in taking:
            break
    return found


def inside(value, cwd, root):
    """A plain path in the work folder that is neither hidden nor likely to hold a secret."""
    if value in (".", "./"):
        return True
    path = PurePosixPath(value)
    if path.is_absolute():
        try:
            path = path.relative_to(root)
        except ValueError:
            return False
    pieces = [piece for part in path.parts for piece in part.split(":")]
    if (not re.fullmatch(r"[A-Za-z0-9_./@^~{}: +,=-]+", value) or value.startswith("~")
            or any(piece == ".." or piece.startswith(".") or RESTRICTED.search(piece) for piece in pieces if piece)):
        return False
    try:
        # A link may lead outside the folder, or give hidden settings or a secret an ordinary name.
        parts = (Path(cwd) / value).resolve().relative_to(Path(root).resolve()).parts
        # pnpm links each package to node_modules/.pnpm/<package>, which is no more hidden than node_modules.
        return not any((piece.startswith(".") or RESTRICTED.search(piece))
                       and not (piece == ".pnpm" and parts[max(at - 1, 0)] == "node_modules")
                       and not (parts[max(at - 2, 0):at] == ("node_modules", ".pnpm") and "@" in piece and piece[0] != ".")
                       for at, piece in enumerate(parts))
    except (OSError, RuntimeError, ValueError):
        return False


def _checking(program, args, cwd, root):
    """A checking tool that stays in the work folder and does nothing but check, as far as its command line says."""
    values = [a for a in args if not a.startswith("-")]
    if not understood(program, args):
        return False
    # The shell can fill in a pattern such as .cl*/settings*.
    if any(re.search(r"[*?\[{]", piece) and piece.startswith(".") and any(fnmatch(name, piece.lower()) for name in _HIDDEN)
           for value in values for piece in value.split("/")):
        return False
    for before, arg in zip(["", *args], args):
        left_out = (arg.partition("=")[0] if arg.startswith("-") else before) in _LEFT_OUT
        value = arg.partition("=")[2] if arg.startswith("-") and "=" in arg else re.sub(r"^-[A-Za-z](?=[/~.])", "", arg)
        if _LOADS.fullmatch(arg) or value.startswith("~") or ".." in re.split(r"[\\/]", value):
            return False
        if value == "/dev/null":
            continue
        try:
            # Outside the folder this fails. A link can also give protected settings, or their folder, an ordinary name.
            named = value.split("::")[0]
            for place in {named, re.split(r"[^/]*[*?\[{]", named)[0]}:  # The second is the folder a pattern starts in.
                reached = (Path(cwd) / place).resolve().relative_to(Path(root).resolve())
                if _protected(str(reached)) or not left_out and any(piece.lower() in _HIDDEN for piece in reached.parts):
                    return False
        except (OSError, RuntimeError, ValueError):
            return False
    if program == "vitest" and {"list", "init", "bench", "dev", "watch", "related"} & set(values):
        return False
    if program == "swift" and "list" in values or program == "tox" and values[:1] and values[0] not in ("run", "r", "p", "run-parallel") and (
            args[0] == values[0]):
        return False
    if program in _BY_NAME:
        known = _SUBCHECKS.get({"mvnw": "mvn"}.get(program, program))
        return all("=" not in v and v.split(":")[-1] in known for v in values)
    if program in ("tox", "nox"):
        return not _BEYOND & {piece for a in args for piece in re.split(r"[^a-z]+", a.lower())}
    return True


def _further(words):
    """What a make target, a build goal or a project script does beyond checking, as far as its name says."""
    pieces = {piece for word in words for piece in re.split(r"[^a-z]+", word.lower())}
    if pieces & {"deploy", "publish", "release", "upload", "push", "uploadarchives"}:
        return "send"
    return "install" if "install" in pieces else "other"


def _script_named(args):
    """The project script a package tool is asked to run."""
    words, skip = [], False
    for arg in args:
        if not skip and not arg.startswith("-"):
            words.append(arg)
        skip = not skip and arg in ("--filter", "--workspace", "-w", "--prefix")
    return (words[1] if words[:1] == ["run"] and words[1:] else words[0]) if words else ""


def _script(name):
    """A project script whose name says that it only checks or builds."""
    pieces = re.split(r"[:_.-]", name.lower())
    return (name.split(":")[0] in _SCRIPTS) and not _BEYOND & set(pieces)


_GIT_DANGER = {"push": ("--force", "--force-with-lease", "--mirror", "--delete", "--prune", "--no-verify"), "commit": ("--no-verify",),
               "reset": ("--hard", "--merge", "--keep"), "restore": ("--worktree",), "switch": ("--force", "--discard-changes"),
               "checkout": ("--force",), "branch": ("--delete", "--force"), "tag": ("--delete", "--force"), "gc": ("--prune",)}
# For saving work: letters that stand alone, letters that take a value, and long options. Any other option goes to a person.
_GIT_SAVE = {"commit": ("asvqe", "mS", """message all allow-empty allow-empty-message signoff quiet verbose author date trailer gpg-sign no-gpg-sign
                         fixup squash no-edit"""),
             "add": ("AupvNn", "", "all update patch verbose intent-to-add dry-run"), "restore": ("Sq", "s", "staged quiet source"),
             "switch": ("qtd", "c", "create track no-track detach quiet guess no-guess"), "checkout": ("qt", "b", "track no-track quiet")}


def _whole(sub, flag):
    """Git accepts a shortened option. Read one as the dangerous option it could stand for."""
    name = flag.partition("=")[0]
    if not name.startswith("--") or len(name) < 3 or name[2:] in _GIT_SAVE.get(sub, ("", "", ""))[2].split():
        return flag
    return next((full for full in _GIT_DANGER.get(sub, ()) if full.startswith(name)), flag)


def _saves(sub, flags):
    alone, taking, names = _GIT_SAVE[sub]
    return all(f.partition("=")[0][2:] in names.split() if f.startswith("--") else not set(_letters(f, taking)) - set(alone + taking) for f in flags)


def _git(args, cwd, root):
    plain = True
    while args and args[0].startswith("-"):
        # Options before the subcommand can load other settings, so the command is never "just looking".
        plain = args[0] == "--no-pager" and plain
        args = args[2 if args[0] in ("-c", "-C") else 1:]
    if not args:
        return "other"
    sub, rest = args[0], [_whole(args[0], a) for a in args[1:]]
    flags = [a for a in rest if a.startswith("-") and a != "--"]
    values = [a for a in rest if not a.startswith("-")]
    joined = "".join(_letters(f, "mFCct") for f in flags if not f.startswith("--"))
    if sub == "push":
        lost = any(f.startswith(("--force", "--mirror", "--delete", "--prune")) for f in flags)
        return "danger" if lost or set("fd") & set(joined) or any(v[:1] in "+:" for v in values) else "send"
    if sub == "commit":
        if "n" in joined or "--no-verify" in flags:
            return "danger"
        # A message read from a file could carry that file's contents out with the next push, so that option is not on the list.
        return "save" if plain and _saves(sub, flags) else "other"
    if (sub in ("clean", "filter-branch", "filter-repo", "update-ref") or sub == "reset" and {"--hard", "--merge", "--keep"} & set(flags)
            or sub in ("branch", "tag") and (set("dDfM") & set(joined) or {"--delete", "--force"} & set(flags))
            or sub in ("stash", "reflog", "worktree", "remote") and values[:1] and values[0] in ("drop", "clear", "expire", "delete", "remove", "rm")
            or sub == "gc" and any(f.startswith("--prune") for f in flags)
            or sub == "restore" and (not ("S" in joined or "--staged" in flags) or "W" in joined or "--worktree" in flags)
            or sub == "checkout" and ("--" in rest or "." in values or "f" in joined or "--force" in flags)
            or sub == "switch" and ("f" in joined or {"--force", "--discard-changes"} & set(flags))):
        return "danger"
    if not plain:
        return "other"
    if sub == "add" or sub == "restore" or sub == "switch" or sub == "checkout" and "b" in joined:
        return "save" if _saves(sub, flags) else "other"
    looking = sub in _GIT_LOOK or sub == "branch" and not values or sub in ("stash", "worktree") and values == ["list"]
    if looking and all(_GIT_FLAGS.fullmatch(f) for f in flags) and all(inside(v, cwd, root) for v in values if v != "list"):
        return "look"
    return "other"


def _look(program, args, cwd, root):
    """Reading ordinary work files, with only simple options."""
    if program in ("echo", "true", "pwd"):
        return True
    flags = [a for a in args if a.startswith("-") and len(a) > 1]
    values = [a for a in args if not a.startswith("-")]
    if program == "sed":
        return (flags == ["-n"] and len(values) == 2 and bool(re.fullmatch(r"\d+(?:,(?:\d+|\$))?p", values[0]))
                and inside(values[1], cwd, root))
    if program in ("grep", "rg"):
        allowed = r"-[ivnlcwEFoqhH]+|-[ABCm]\d*|--(?:files|count|ignore-case|line-number|fixed-strings|glob=[\w*./-]+|type=\w+)"
        if not all(re.fullmatch(allowed, f) for f in flags):
            return False
        numbers = sum(bool(re.fullmatch(r"-[ABCm]", f)) for f in flags)
        values = [v for v in values if not (numbers and v.isdecimal())]
        return all(inside(v, cwd, root) for v in values[0 if "--files" in flags else 1:])
    if program in ("head", "tail"):
        values = [v for v in values if not v.isdecimal()]
    return (all(re.fullmatch(r"-[A-Za-z0-9]{1,6}", f) for f in flags) and all(inside(v, cwd, root) for v in values))


def _own_environment(path, cwd, root):
    try:
        found = (Path(cwd) / path).resolve()
        return bool(re.fullmatch(r"\.?venv/bin/activate", "/".join(found.parts[-3:]))) and found.is_relative_to(Path(root).resolve())
    except (OSError, RuntimeError, ValueError):
        return False


def _one(words, cwd, root, depth):
    """Every kind of work that one program and its options amount to."""
    kinds = set()
    if any(_OFF.search(w) for w in words):
        kinds.add("danger")
    while words and _ASSIGN.match(words[0]):
        kinds.add("other")  # A setting can change what the program does.
        words = words[1:]
    if not words:
        return kinds or {"other"}
    program, args = _name(words[0]), words[1:]
    if "/" in words[0] and not _PROJECT.fullmatch(words[0]) and not re.fullmatch(r"\./(?:gradlew|mvnw)|/(?:usr/)?bin/[a-z0-9]+", words[0]):
        kinds.add("other")  # A program from an unusual place may only share the name.
    if program in _WRAPPERS:
        rest = list(args)
        while rest and (rest[0].startswith("-") or _ASSIGN.match(rest[0]) or rest[0][:1].isdigit()):
            rest.pop(0)
        return kinds | {"other"} | (_one(rest, cwd, root, depth) if rest else set())
    if program in ("uv", "poetry", "pdm", "pipenv", "hatch") and args[:1] == ["run"] and args[1:] and not args[1].startswith("-"):
        return kinds | _one(args[1:], cwd, root, depth)
    if program in ("source", ".") and len(args) == 1 and _own_environment(args[0], cwd, root):
        return kinds | {"check"}  # The same trust as running the project's own .venv/bin/python.
    if program == "eval":
        return kinds | {"other"} | (kinds_of(" ".join(args), cwd, root, depth + 1) if depth < 3 else set())
    if program in _SHELLS:
        kinds.add("other")
        flag = next((n for n, a in enumerate(args) if re.fullmatch(r"-[a-z]*c|/c|-Command", a)), None)
        if flag is not None and depth < 3:
            kinds |= kinds_of(" ".join(args[flag + 1:flag + 2]), cwd, root, depth + 1)
        return kinds
    searching = program in _READERS | {"grep", "rg", "jq", "diff"} or program == "sed" and args[:1] == ["-n"]
    if program != "git" and not searching and any(map(_protected, args)):
        kinds.add("danger")
    if program == "git":
        if args[:1] == ["config"] and any(map(_protected, args)):
            return kinds | {"danger"}
        return kinds | {_git(args, cwd, root)}
    if program == "rm":
        letters = "".join(_letters(a) for a in args if a.startswith("-") and not a.startswith("--"))
        hard = set("rRf") & set(letters) or {"--recursive", "--force"} & set(args)
        return kinds | {"danger" if hard or any(not inside(a, cwd, root) for a in args if not a.startswith("-")) else "other"}
    if program in _ERASERS or program.startswith("mkfs"):
        return kinds | {"danger"}
    if program in ("chmod", "chown") and any(a.startswith("-") and "R" in a or a in ("777", "a+rwx") for a in args):
        return kinds | {"danger"}
    if program == "crontab" and "-r" in args or program == "find" and "-delete" in args:
        return kinds | {"danger"}
    if program == "find":
        run = next((n for n, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir")), None)
        return kinds | {"other"} | (_one(args[run + 1:], cwd, root, depth) if run is not None and args[run + 1:] else set())
    if program in _DATABASES:
        return kinds | {"danger" if any(_ERASE_SQL.search(a) for a in args) else "other"}
    if program in ("xova-presence", "xova-file-tools"):
        return kinds | {"look" if args in (["status"], ["privacy"]) else "danger"}
    first = next((a for a in args if not a.startswith("-")), "")
    if program in _REMOTE or program in _PACKAGES and first in ("publish", "unpublish", "deprecate", "login"):
        return kinds | {"danger" if any(_ERASE_WORD.fullmatch(a) for a in args) else "send"}
    if program in ("npx", "bunx", "uvx") or program in _PACKAGES and first in ("dlx", "exec", "create", "x"):
        return kinds | {"install"}  # These fetch a program and run it.
    if first in _INSTALLS.get(program, ()):
        return kinds | {"install"}
    if program in ("python", "python3") and args[:1] == ["-m"] and len(args) > 1:
        if args[1] in ("pip", "ensurepip"):
            return kinds | {"install"}
        if args[1] in ("pytest", "unittest", "mypy", "ruff", "compileall", "black"):
            return kinds | {"check" if _checking(args[1], args[2:], cwd, root) else "other"}
    if program in _PACKAGES:
        script = _script_named(args)
        return kinds | {"check" if _script(script) and _checking(program, args, cwd, root) else _further([script])}
    if program in _CHECKS or first in _SUBCHECKS.get({"mvnw": "mvn"}.get(program, program), ()) or program in _BY_NAME and first:
        by_name = program in _BY_NAME | {"tox", "nox"}
        return kinds | {"check" if _checking(program, args, cwd, root) else _further(args) if by_name else "other"}
    if program == "cd":
        return kinds | {"look" if words[0] == "cd" and _goes(words, cwd, root) else "other"}
    if program in _READERS | {"grep", "rg", "sed"} and _look(program, args, cwd, root):
        return kinds | {"look"}
    return kinds | {"other"}


def _goes(words, cwd, root):
    """The folder that a plain "cd" leads to, or None. "cd -" goes back to a folder nobody can see from here."""
    if len(words) != 2 or words[1].startswith("-") or os.environ.get("CDPATH") and not words[1].startswith(("/", "./")):
        return None  # With CDPATH set, a bare name can lead to another folder.
    return Path(cwd) / words[1] if inside(words[1], cwd, root) else None


def kinds_of(command, cwd, root, depth=0):
    """Every kind of work in a command line. The caller applies the strictest answer among them."""
    if type(command) is not str or not command.strip() or len(command) > MAX_COMMAND or "\x00" in command:
        return {"other"}
    parts, clear = read(command)
    kinds = set() if clear and parts else {"other"}
    try:
        if any(piece.startswith(".") for piece in Path(cwd).resolve().relative_to(Path(root).resolve()).parts):
            kinds.add("other")  # Short names here could be the settings of a tool or of Git.
    except (OSError, RuntimeError, ValueError):
        kinds.add("other")
    if not clear and _PROTECTED.search(command):
        kinds.add("danger")  # Redirection can write over XOVA's own checks without naming a writing program.
    if not clear and depth < 3:
        for inner in _INNER.findall(command):
            kinds |= kinds_of("".join(inner), cwd, root, depth + 1) & {"danger"}
    # Whether a "cd" works is known only when it runs. So every part is judged from the first folder and from the one
    # it leads to. A second "cd" goes to a person, and so does anything inside "sh -c", where only danger still matters.
    moves = [words for words, _ in parts if words[0] == "cd"] if depth == 0 else []
    places = [cwd, *filter(None, [_goes(moves[0], cwd, root) if moves else None])]
    if len(moves) > 1:
        kinds.add("other")
    elif len(places) == 2 and parts[0] == (moves[0], "&&") and {connector for _, connector in parts} <= {"&&", "|", ""}:
        places = places[1:]  # "cd here && ..." runs the rest only after the move has worked.
    fetched = False
    for words, connector in parts:
        for place in places:
            kinds |= _one(words, place, root, depth) if words[0] != "cd" or depth else _one(words, cwd, root, depth)
        program = _name(words[0])
        # Running whatever a web address returns, before anyone can read it.
        if fetched and program in _RUNNERS | {"sudo"}:
            kinds.add("danger")
        fetched = connector == "|" and (fetched or program in ("curl", "wget"))
    return kinds


def _tested(words, root, cwd=None):
    program, args = _name(words[0]), words[1:]
    if not understood(args[1] if args[:1] == ["-m"] and args[1:] else program, args[2:] if args[:1] == ["-m"] else args) and (
            program not in ("uv", "poetry", "pdm", "pipenv", "hatch")):
        return False
    if program in ("uv", "poetry", "pdm", "pipenv", "hatch") and args[:1] == ["run"] and args[1:]:
        return _tested(args[1:], root, cwd)
    module = args[:1] == ["-m"] and args[1:]
    if root and not _checking(args[1] if module else program, args[2:] if module else args, cwd or root, root):
        return False
    if any(re.match(r"-D(?:skipTests|maven\.test\.(?:skip|failure))", a) for a in args) or program in ("gradle", "gradlew") and (
            {"-x", "--exclude-task", "--continue", "-m"} & set(args)):
        return False
    if (_NOT_RUN | _NOT_RUN_SHORT.get(program, set())) & {a.partition("=")[0] for a in args}:
        return False
    if program == "make" and any(a.startswith("-") and not re.fullmatch(r"-(?:j\d*|s)|--(?:silent|jobs(?:=\d+)?)", a) for a in args):
        return False  # Many of its options, and their shortened forms, skip or ignore failures.
    first = next((a for a in args if not a.startswith("-")), "")
    if program in ("python", "python3"):
        return args[:1] == ["-m"] and args[1:2] in (["pytest"], ["unittest"])
    if program in _PACKAGES:
        script = _script_named(args)
        return script.split(":")[0] in ("test", "tests", "unit", "coverage")
    return program in _TESTS or first in {"test", "tests", "verify"} & _SUBCHECKS.get({"mvnw": "mvn"}.get(program, program), set())


def _after(words):
    """Work that cannot change a project file, so it may follow the tests."""
    program, args = _name(words[0]), words[1:]
    if program == "git":
        return args[:1] in (["add"], ["commit"], ["status"], ["diff"], ["log"])
    return (program in _READERS or program in _KEEPS_FILES and understood(program, args)) and not (
        any(a.startswith(("--fix", "--unsafe-fix")) for a in args) or "format" in args)


def _built(args):
    """What a dotnet command builds or tests: its project, configuration and framework. None if other settings may change that."""
    if not understood("dotnet", args) or any(a.startswith(("-p:", "-property:", "--property", "/")) for a in args):
        return None
    short, found, name = {"-c": "--configuration", "-f": "--framework"}, [], ""
    for arg in args:
        if arg.startswith("-"):
            name, _, value = arg.partition("=")
            name = short.get(name, name)
            if value and name in short.values():
                found.append((name, value))
            name = "" if value or name in ("--no-build", "--no-restore", "--nologo") else name
        else:
            if name in ("", *short.values(), "--project"):
                found.append((name if name in short.values() else "", arg))
            name = ""
    return sorted(found)


def tested(command, marked=False, root=None):
    """Whether success of the whole command means that the project's tests passed. A pipe or ";" can hide a failure.

    With the work folder given, tests that run somewhere else do not count."""
    if type(command) is not str or len(command) > MAX_COMMAND:
        return False
    parts, clear = read(command)
    if not clear or not parts or any(connector not in ("&&", "") for _, connector in parts):
        return False
    here, folders = Path(root or "."), []
    for words, _ in parts:
        if root and _name(words[0]) in ("cd", "pushd", "popd"):
            here = _goes(words, here, root) if words[0] == "cd" else None
            if here is None:
                return False
        folders.append(here)
    mark = parts[-1][0] == ["echo", DONE]
    work = [words for words, _ in (parts[:-1] if mark else parts)]
    if any(words[0] in _SHELL_ITSELF and not (words[0] in ("source", ".") and len(words) == 2 and _own_environment(words[1], here, root or "."))
           or _ASSIGN.match(words[0]) for words, here in zip(work, folders)):
        return False  # These can end the command early or change what a program's name means.
    built = []
    for words, here in zip(work, folders):
        if _name(words[0]) == "dotnet":
            made = _built(words[2:])
            if "--no-build" in words and (made is None or [here, made] not in built):
                return False  # This tests whatever was built last, not the files as they are now.
            if words[1:2] == ["build"]:
                built.append([here, made])
            elif words[1:2] != ["test"]:
                built = []
        elif not _name(words[0]) in _READERS | {"cd"}:
            built = []  # This may have changed the files since the build.
    if marked:
        # The mark must come only from the end of this command. Nothing before it may print something else's text.
        if not mark or command.count(DONE) != 1 or any(DONE in word for words in work for word in words):
            return False
        if any(_name(words[0]) in _READERS | {"grep", "rg", "sed", "git", "printf"} for words in work):
            return False
    ran = [_tested(words, root, here) for words, here in zip(work, folders)]
    return any(ran) and all(done or _after(words) for words, done in zip(work[ran.index(True):], ran[ran.index(True):]))


def sends_commits(command):
    """Whether a command may push commits. A permission for that has to name exactly what goes out."""
    return bool(re.search(r"\bgit\b.*\bpush\b|\b(?:gh|glab)\b", command, re.S))


def only_sends(command):
    """A push from the current folder's own repository, with nothing beside it that could add commits or go elsewhere."""
    parts, clear = read(command)
    return clear and bool(parts) and all(
        words[:2] == ["git", "push"] or words[0] in ("gh", "glab") or _name(words[0]) in _READERS | {"grep", "jq"}
        or _name(words[0]) == "rg" and not any(a.startswith(("--pre", "--hostname-bin")) for a in words)  # These run a program.
        or words[0] == "git" and words[1:2] in (["status"], ["log"], ["diff"]) or _tested(words, None) for words, _ in parts)


def strictest(kinds, coding):
    """The one kind whose answer decides. Among equal answers, the more serious kind is reported."""
    order = ("danger", "finish", "proved", "send", "install", "other", "tool", "web", "write", "save", "check", "helper", "look")
    return max(kinds, key=lambda kind: (ANSWERS.index(coding[kind]), -order.index(kind)))


PATCH = re.compile(r"^\*\*\* (Add File|Update File|Delete File|Move to): (.+?)\s*$", re.M)


def patched(text):
    """The files named in a Codex patch, and whether it deletes any."""
    found = PATCH.findall(text) if type(text) is str else []
    return [name for _, name in found], any(what == "Delete File" for what, _ in found), all(what == "Add File" for what, _ in found)
