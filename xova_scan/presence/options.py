"""The options XOVA understands for each checking tool. A command with any other option goes to a person.

Left out on purpose: options that write a report, load a plugin or other settings, fetch something, or hide a failure.
"""

import re

# Each tool: letters that stand alone, letters that take a value, and long options.
_WORDS = {
    "pytest": ("qvxsl", "kmnrWc", """quiet verbose exitfirst maxfail capture showlocals tb durations durations-min lf last-failed ff failed-first
        nf new-first sw stepwise no-header no-summary color cov cov-fail-under cov-branch no-cov dist numprocesses timeout timeout-method
        strict strict-markers strict-config import-mode ignore ignore-glob deselect rootdir maxprocesses max-worker-restart reruns asyncio-mode
        disable-warnings disable-pytest-warnings no-migrations reuse-db create-db ds log-level log-cli-level full-trace doctest-modules"""),
    "unittest": ("vqfbc", "kspt", "verbose quiet failfast buffer catch locals durations start-directory pattern top-level-directory"),
    "mypy": ("v", "pm", """strict ignore-missing-imports config-file show-error-codes pretty no-error-summary python-version exclude
        explicit-package-bases namespace-packages check-untyped-defs disallow-untyped-defs warn-unused-ignores no-incremental follow-imports
        package module show-traceback warn-return-any no-implicit-optional show-column-numbers show-error-context"""),
    "pyright": ("v", "p", "project outputjson pythonversion stats warnings level verbose"),
    "flake8": ("qv", "j", """max-line-length select ignore extend-ignore exclude extend-exclude count statistics show-source config
        max-complexity format jobs"""),
    "ruff": ("qnvs", "", """fix unsafe-fixes no-fix check diff select ignore extend-select extend-ignore line-length target-version quiet verbose
        no-cache exclude extend-exclude output-format preview show-fixes statistics respect-gitignore config"""),
    "black": ("qvS", "lt", "check diff line-length target-version quiet verbose fast safe config exclude extend-exclude include preview color"),
    "tsc": ("bp", "", "noemit build project strict skiplibcheck pretty incremental force verbose"),
    "eslint": ("", "c", """fix ext max-warnings quiet cache no-error-on-unmatched-pattern config ignore-path ignore-pattern no-eslintrc
        report-unused-disable-directives color no-color"""),
    "prettier": ("wclu", "", "write check list-different config ignore-path log-level ignore-unknown single-quote tab-width print-width no-semi"),
    "jest": ("ib", "tw", """runinband coverage ci silent verbose testnamepattern testpathpattern testpathpatterns maxworkers bail no-cache forceexit
        detectopenhandles config selectprojects colors runtestsbypath testtimeout no-coverage"""),
    "vitest": ("", "tc", """run coverage reporter silent config project no-file-parallelism pool bail testtimeout testnamepattern mode environment
        no-watch no-color"""),
    "tox": ("qvrp", "e", "parallel recreate quiet verbose"),
    "nox": ("rR", "sp", "session sessions reuse-existing-virtualenvs python verbose"),
    "rspec": ("fbc", "te", "format color fail-fast tag example order seed backtrace"),
    "go": ("v", "p", "race run count timeout cover covermode coverpkg short parallel tags failfast bench benchmem json trimpath skip v"),
    "cargo": ("vq", "pjFDWA", """all workspace all-features no-default-features features release lib bins bin tests test doc package exclude locked
        offline frozen verbose quiet no-fail-fast exact ignored include-ignored target all-targets manifest-path check nocapture test-threads jobs profile"""),
    "dotnet": ("", "cfv", "configuration no-build no-restore verbosity filter framework nologo project verify-no-changes"),
    "swift": ("v", "c", "filter parallel configuration verbose skip"),
    "mvn": ("qBUoe", "T", "quiet batch-mode offline no-transfer-progress also-make projects"),
    "gradle": ("qis", "", """info stacktrace no-daemon parallel build-cache no-build-cache quiet warning-mode console rerun-tasks max-workers
        offline continue"""),
    "make": ("sk", "j", "silent jobs keep-going"),
    "compileall": ("q", "", ""),
}
_WORDS["gradlew"], _WORDS["mvnw"] = _WORDS["gradle"], _WORDS["mvn"]
_SCRIPT = ("grep silent if-present workspace workspaces filter recursive prefix no-color loglevel", "swr")
_KNOWN = {tool: (alone, taking, set(names.split())) for tool, (alone, taking, names) in _WORDS.items()}
_KNOWN["npm"] = ("sr", "w", set(_SCRIPT[0].split()).union(
    *(_KNOWN[tool][2] for tool in ("jest", "vitest", "eslint", "prettier", "pytest", "ruff", "tsc"))))  # A script passes its options on.
for _name in ("pnpm", "yarn", "bun"):
    _KNOWN[_name] = _KNOWN["npm"]
_AFTER = ("ibvqs", "wtk", _KNOWN["npm"][2])  # After "--", options go to the script. Before it, npm test -v only prints a version.
_SINGLE = {"go", "tsc", "mvn", "mvnw"}  # These also write long options with one dash.
_MAVEN = re.compile(r"-D(?:skipITs|test|it\.test)(?:=.*)?|-(?:pl|am|ntp|fae)")


def understood(program, args):
    """Whether every option is one XOVA knows. The words between options are judged by the caller."""
    alone, taking, names = _KNOWN.get(program, ("", "", set()))
    for place, arg in enumerate(args):
        following = args[place + 1] if place + 1 < len(args) else ""
        if arg == "--" and names is _AFTER[2]:
            alone, taking = _AFTER[:2]
        if not arg.startswith("-") or arg in ("-", "--") or program == "pytest" and arg == "-p" and following.startswith("no:"):
            continue
        name, _, value = arg.lstrip("-").partition("=")
        if "$" in value or value.startswith("{"):
            return False
        if program in ("mvn", "mvnw") and _MAVEN.fullmatch(arg) or program == "pytest" and arg.startswith("-pno:"):
            continue
        # Coverage under its usual name, not one that could be a work file. Watching only when it is turned off.
        if name == "cov-report" and program == "pytest" and re.fullmatch(r"[a-z-]+|term-missing:skip-covered|term:skip-covered", value or following) or (
                name == "coverprofile" and program == "go" and re.fullmatch(r"[\w-]+\.(?:out|cov)", value or following)) or (
                name.lower() in ("watch", "watchall") and (value or following) == "false"):
            continue
        if arg.startswith("--") or program in _SINGLE and len(name) > 1 and name.lower() in names:
            if name.lower() not in names:
                return False
            if program == "ruff" and name == "config" and "=" in value:
                return False
            continue
        for letter in name:
            if letter in taking:
                break
            if letter not in alone:
                return False
        if program == "make" and "$" in arg:
            return False
    return True
