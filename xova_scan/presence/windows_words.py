"""Read a command as PowerShell or cmd does, and say it again in the words of a POSIX shell, which erase.py judges.

Only what can erase, move or start something is translated. Quoted text stays text, so a commit message about "rm" is no
deletion. What only the shell knows becomes an unknown value, which erase.py never takes for a harmless name.
One pass over the text, so a long command costs no more than its length.
"""

import re
import shlex
import tempfile

UNSEEN = '"$XOVA_UNSEEN"'  # A name that no shell has, so erase.py reads it as unknown.
DEPTH = 5


class TooDeep(Exception):
    pass


class Word:
    """One word: its text, whether quotes were in it or began it, and whether the shell fills in values."""
    __slots__ = ("text", "quoted", "began", "live")

    def __init__(self, text, quoted=False, began=False, live=True):
        self.text, self.quoted, self.began, self.live = text, quoted, began, live

    @property
    def low(self):
        return self.text.lower()


def _said(word, cmd, path=False):
    """The word for a POSIX shell. Its variables become unknown, except the folders that everybody has."""
    text = word.text.replace("\\", "/") if path else word.text
    if not word.live:
        return shlex.quote(text)
    if path and text.startswith("~"):
        text = ("%USERPROFILE%" if cmd else "$HOME") + text[1:]
    out, at = [], 0
    for found in (_CMD_VALUE if cmd else _VALUE).finditer(text):
        if found.start() > at:
            out.append(shlex.quote(text[at:found.start()]))
        name = re.sub(r"^\$(?:env:)?|[%!{}]", "", found[0].lower().replace("${env:", "${"))
        out.append(shlex.quote(tempfile.gettempdir()) if name in ("temp", "tmp") and not found.start() else '"$HOME"' if name in ("home", "userprofile") and not found.start() else UNSEEN)
        at = found.end()
    if at < len(text) or not out:
        out.append(shlex.quote(text[at:]))
    return "".join(out)


_VALUE = re.compile(r"\$\{[^{}]{0,200}\}|\$env:\w+|\$[\w:]+(?:\.\w+)*", re.I)
_CMD_VALUE = re.compile(r"%[\w()]{2,60}%|![\w()]{1,60}!|%%?~?[a-z]{0,5}(?![\w%])", re.I)
_DELETED = re.compile(r"\s*(?:\$true\s*)?\)", re.I)
_REMOVE = {"remove-item", "ri", "rd", "rmdir", "del", "erase", "rm", "clear-content", "clc"}
_DISK = {"format-volume", "clear-disk", "format", "initialize-disk", "stop-computer", "restart-computer"}
_WRITE = {"set-content", "sc", "add-content", "ac", "out-file", "new-item", "ni"}
_COPY = {"copy-item": "cp", "cpi": "cp", "copy": "cp", "cp": "cp", "xcopy": "cp", "move-item": "mv", "mi": "mv", "move": "mv", "mv": "mv", "ren": "mv", "rename-item": "mv", "rni": "mv"}
_GO = {"cd", "chdir", "set-location", "sl", "pushd", "push-location"}
# Options with a separate value that is no file to delete.
_VALUED = ("erroraction", "warningaction", "informationaction", "progressaction", "errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer",
           "pipelinevariable", "filter", "include", "exclude", "credential", "stream", "value", "encoding", "itemtype", "type", "delimiter")
_SHORT = {"ea", "wa", "ev", "wv", "ov", "ob", "pv", "infa", "iv", "proga"}
_BLOCKS = {"if", "else", "elseif", "for", "foreach", "while", "do", "switch", "try", "catch", "finally", "function", "filter", "param", "until", "in", "begin", "process", "end",
           "class", "enum", "trap", "data", "@", "@echo"}


def _read(text, cmd, depth):
    """[(what stands before it, words, texts inside it, files that it writes)] for each command."""
    if depth > DEPTH:
        raise TooDeep
    found, words, inner, writes = [], [], [], []
    link, now, quoted, began, live, called, target, groups = "", [], False, False, True, False, False, 0
    at, size = 0, len(text)

    def word():
        nonlocal now, quoted, began, live, target
        if now or quoted:
            made = Word("".join(now), quoted, began, live)
            if target:
                writes.append(made)
            else:
                words.append(made)
            target = False
        now, quoted, began, live = [], False, False, True

    def end(new):
        nonlocal words, inner, writes, link, called, target
        word()
        if words or inner or writes:
            found.append((link, called, words, inner, writes))
            link = ""
        words, inner, writes, called, target = [], [], [], False, False
        link = new if new in ("|", "&&", "||") else "" if link == "" else link if not found else ""

    while at < size:
        c = text[at]
        if c in " \t\r\f\v\u00a0" or c == "," and not cmd:
            word()
            at += 1
        elif c == "\n":
            end("\n")
            at += 1
        elif c == ("^" if cmd else "`"):
            after = text[at + 1:at + 2]
            if after == "\n" or text[at + 1:at + 3] == "\r\n":
                at += 2 if after == "\n" else 3
                continue
            now.append(after)
            at += 2
        elif not cmd and c == "@" and not now and (opened := re.compile(r"@(['\"])[ \t]{0,99}\r?\n").match(text, at)):
            mark = opened[1]
            stop = text.find("\n" + mark + "@", opened.end() - 1)
            body = text[opened.end():stop if stop >= 0 else size]
            now, began, quoted, live = [body], True, True, mark == '"'
            if live:
                _parts(body, inner)
            at = stop + 3 if stop >= 0 else size
        elif c == '"' or c == "'" and not cmd:
            began, quoted, at = began or not now, True, at + 1
            if c == "'":
                live = False if not now else live
            while at < size:
                if text[at] == c:
                    if text[at + 1:at + 2] == c and not cmd:
                        now.append(c)
                        at += 2
                        continue
                    break
                if c == '"' and not cmd and text[at] == "`":
                    now.append(text[at + 1:at + 2])
                    at += 2
                    continue
                if c == '"' and not cmd and text.startswith("$(", at):
                    close = _close(text, at + 2)
                    inner.append(text[at + 2:close])
                    now.append("$_")
                    at = close + 1
                    continue
                stop = at + 1
                while stop < size and text[stop] not in "\"'`$":
                    stop += 1
                now.append(text[at:stop])
                at = stop
            at += 1
        elif not cmd and c == "#" and not now:
            stop = text.find("\n", at)
            at = size if stop < 0 else stop
        elif not cmd and text.startswith("<#", at):
            stop = text.find("#>", at)
            at = size if stop < 0 else stop + 2
        elif c == ">":
            if "".join(now) in ("*", *"0123456789"):
                now = []
            word()
            at += 2 if text.startswith(">>", at) else 1
            if text[at:at + 1] == "&":
                at += 2
            else:
                target = True
        elif c in "|&;\n" and not (cmd and c == ";"):
            two = text[at:at + 2]
            if c == "&" and not cmd and two != "&&" and not words and not now:
                called = True
                at += 1
                continue
            end(two if two in ("&&", "||") else c)
            at += 2 if two in ("&&", "||") else 1
        elif c in "({" and not cmd:
            before = "".join(now).lower()
            if not quoted and (re.search(r"\[(?:system\.)?io\.(?:file|directory)\]::delete$", before) or before.endswith(".delete") and _DELETED.match(text, at + 1, at + 200)):
                words, now = [Word("remove-item")], []
            end("(")
            at += 1
        elif c in ")}" and not cmd:
            end(")")
            at += 1
        elif cmd and c == "(" and not now and (not words or words[0].low.lstrip("@") in ("if", "for", "do", "else", "call")):
            if words and words[0].low.lstrip("@") == "for" and words[-1].low == "in":
                stop = text.find(")", at)
                at = size if stop < 0 else stop + 1
            else:
                groups += 1
                end("(")
                at += 1
        elif cmd and c == ")" and groups:
            groups -= 1
            end(")")
            at += 1
        else:
            now.append(c)
            at += 1
    end("")
    return found


def _close(text, at):
    level = 1
    for n in range(at, len(text)):
        level += (text[n] == "(") - (text[n] == ")")
        if not level:
            return n
    return len(text)


def _parts(body, inner):
    at = body.find("$(")
    while at >= 0:
        close = _close(body, at + 2)
        inner.append(body[at + 2:close])
        at = body.find("$(", close)


def _names(words, cmd):
    """The files in these words, or None when the command only says what it would do."""
    names, skip = [], False
    for word in words:
        if skip:
            skip = False
        elif not word.began and word.text.startswith("-") and len(word.text) > 1 and not cmd:
            name, glued, value = word.low[1:].partition(":")
            if len(name) > 1 and "whatif".startswith(name) or name == "wi":
                if value not in ("$false", "0"):
                    return None
            skip = not glued and (name in _SHORT or len(name) > 2 and any(full.startswith(name) for full in _VALUED))
        elif not word.began and (word.text.startswith("/") if cmd else re.fullmatch(r"/[a-z](?::\S*)?", word.low)):
            continue
        else:
            names.append(word)
    return names


def _bare(words):
    """What cmd runs after its own words: if exist a, for ... do, else, call, @."""
    while words:
        first = words[0]
        low = first.low
        if low.startswith("@") and not first.began:
            words = [Word(first.text[1:]), *words[1:]] if len(low) > 1 else words[1:]
        elif first.began or low not in ("if", "for", "do", "else", "call"):
            return words
        elif low == "for":
            at = next((n for n, w in enumerate(words) if w.low == "do"), None)
            words = words[at + 1:] if at is not None else []
        elif low == "if":
            words = words[1:]
            while words and words[0].low in ("not", "/i"):
                words = words[1:]
            if words and words[0].low in ("exist", "defined", "errorlevel", "cmdextversion"):
                words = words[2:]
            elif words and "==" in words[0].text and words[0].text != "==" and not words[0].text.endswith("=="):
                words = words[1:]
            else:
                words = words[2 if words and words[0].text.endswith("==") else 3:]
        else:
            words = words[1:]
    return words


def posix(text, cmd=False, depth=0):
    """The same work as a POSIX command line."""
    lines, last = [], None
    for link, called, words, inner, writes in _read(text, cmd, depth):
        lines += [posix(part, cmd, depth + 1) for part in inner]
        said = _one(words, called, last if link == "|" else None, cmd, depth)
        for target in writes:
            said += " > " + ("/dev/null" if target.low in ("$null", "nul") else _said(target, cmd, True))
        if link and lines:
            lines[-1] += f" {link} {said}"
        else:
            lines.append(said)
        last = words
    return "\n".join(lines)


def _one(words, called, before, cmd, depth):
    if cmd:
        words = _bare(words)
    while words and not cmd and not words[0].began and words[0].low in ("return", "throw", "."):
        words, called = words[1:], called or words[0].text == "."
    if words and not cmd and not words[0].quoted and (kept := re.match(r"\$[\w:.]+[-+*/]?=(?!=)", words[0].text)):
        rest = words[0].text[kept.end():]
        words = ([Word(rest)] if rest else []) + words[1:]
    elif len(words) > 1 and not cmd and words[0].text.startswith("$") and re.fullmatch(r"[-+*/]?=", words[1].text):
        words = words[2:]
    if not words:
        return "true"
    first, rest = words[0], words[1:]
    if not cmd and (first.began and not called or first.text[:1] in ("$", "[", "@", "-") and not called):
        return "echo " + " ".join(_said(w, cmd) for w in words)  # A value and no command. It may feed the next one.
    name = re.split(r"[\\/]", first.low)[-1].removesuffix(".exe")
    if cmd and (glued := re.match(r"(del|erase|rd|rmdir|format)/", first.low)):
        name = glued[1]
    if name in _BLOCKS and not called:
        return "true"
    if name in _REMOVE and not (cmd and name in ("rm", "ri", "clc", "remove-item", "clear-content")):
        names = _names(rest, cmd)
        if names is None or cmd and any(w.text == "/?" for w in rest):
            return "true"
        return "rm -- " + (" ".join(_said(w, cmd, True) for w in names) or UNSEEN)
    if name in _DISK:
        return "mkfs x"
    if name == "clear-recyclebin":
        return "rm -- " + UNSEEN
    if name in _GO:
        return "cd " + " ".join(_said(w, cmd, True) for w in (_names(rest, cmd) or [])[:1])
    if name in _COPY and (not cmd or name in ("copy", "move", "ren", "xcopy")):
        return f"{_COPY[name]} -- " + " ".join(_said(w, cmd, True) for w in _names(rest, cmd) or [])
    if cmd:
        if name == "start":  # start "a title" /wait program its words
            rest = rest[1:] if rest and rest[0].began else rest
            while rest and rest[0].text.startswith("/"):
                rest = rest[1:]
            return _plain(rest, cmd)
        return _plain([Word(name, live=False)] + rest, cmd)
    if name in _WRITE:
        return "touch -- " + " ".join(_said(w, cmd, True) for w in (_names(rest, cmd) or [])[:1])
    if name in ("foreach-object", "%", "foreach") and any(w.low == "delete" for w in rest):
        return "rm -- " + UNSEEN
    if name in ("invoke-expression", "iex"):
        parts = [w for w in rest if w.began or not w.text.startswith("-")] or before or []
        return posix(" ".join(w.text for w in parts), cmd, depth + 1)
    if name in ("start-process", "saps", "start"):
        program, skip = [], False
        for w in rest:
            low = w.low
            if skip or not w.began and low.startswith("-"):
                skip = not skip and any(full.startswith(low[1:]) for full in ("windowstyle", "workingdirectory", "verb", "credential", "redirectstandardoutput",
                                                                             "redirectstandarderror", "redirectstandardinput"))
                continue
            program.append(w)
        return _plain([part for n, w in enumerate(program) for part in ([w] if not n else [Word(p, live=w.live) for p in w.text.split()])], cmd)
    return _plain([Word(name, live=False)] + rest, cmd)


def _plain(words, cmd):
    return " ".join(_said(w, cmd) for w in words) or "true"


# ---- What cmd.exe and PowerShell are started with.

_OPTIONS = {"command": "c", "encodedcommand": "e", "file": "f", "noprofile": "", "nologo": "", "noninteractive": "", "noexit": "", "sta": "", "mta": "", "login": "",
            "interactive": "", "help": "", "commandwithargs": "c", "executionpolicy": "v", "windowstyle": "v", "outputformat": "v", "inputformat": "v", "version": "v",
            "configurationname": "v", "configurationfile": "v", "workingdirectory": "v", "settingsfile": "v", "custompipename": "v", "psconsolefile": "v"}
_ALIAS = {"ec": "encodedcommand", "ep": "executionpolicy", "ex": "executionpolicy", "cwa": "commandwithargs", "wd": "workingdirectory", "of": "outputformat", "if": "inputformat"}


def _option(word):
    """The kind of an option of PowerShell, by any beginning of its name. None when the word is none."""
    found = re.fullmatch(r"(?:--?|/)([a-z]+)", word.lower())
    if not found:
        return None
    name = _ALIAS.get(found[1], found[1])
    full = next((option for option in _OPTIONS if option.startswith(name)), None)
    return _OPTIONS[full] if full else "" if word[0] == "-" else None


def started(program, args):
    """(kind, text) of what is started: "text", "encoded", "fed" for what comes through a pipe, or None for a script file."""
    if program == "cmd":
        for n, arg in enumerate(args):
            if found := re.match(r"/{1,2}(?:[a-bd-jl-qs-z](?::\w{0,9})?/)*[ckr](.*)", arg, re.I | re.S):
                rest = args[n + 1:]
                if not found[1] and len(rest) == 1:
                    return "text", rest[0]
                return "text", " ".join([found[1], *(f'"{a}"' if not a or re.search(r"\s", a) and '"' not in a else a for a in rest)])
        return "fed", None
    at = 0
    while at < len(args):
        arg = args[at]
        kind = _option(arg)
        at += 1
        if kind == "v":
            at += 1
        elif kind == "e":
            return "encoded", args[at] if at < len(args) else ""
        elif kind == "f":
            return ("fed", None) if args[at:at + 1] == ["-"] else None
        elif kind == "c" or kind is None:
            rest = args[at:] if kind else args[at - 1:]
            if rest == ["-"]:
                return "fed", None
            if kind is None and arg.lower().endswith(".ps1"):
                return None
            return "text", " ".join(rest)
    return "fed", None
