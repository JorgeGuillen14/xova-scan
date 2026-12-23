#!/bin/bash
# Run with bash. The complete function must download before it can execute.
xova_main() (
    set -euo pipefail
    umask 077
    export PATH=/usr/bin:/bin:/usr/sbin:/sbin
    if [[ "$(uname -s)" != Darwin ]]; then
        echo "This launcher requires macOS." >&2
        exit 1
    fi
    if [[ "$EUID" == 0 ]]; then
        echo "Run as your own account without sudo." >&2
        exit 1
    fi
    local work rev
    rev=19f2e6a8ede21c0502ec80182f65ef76c09eeb36
    work=$(mktemp -d "${TMPDIR:-/tmp}/xova.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"
    echo "XOVA 0.7.0 | Preparing a temporary Python runtime and scanner"
    echo "Downloads need internet. Scan results stay on this Mac."
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        "https://codeload.github.com/JorgeGuillen14/xova-scan/tar.gz/$rev" -o src.tgz
    tar -xzf src.tgz
    cd "xova-scan-$rev"
    if [[ -x "$HOME/.xova-env/bin/uv" ]]; then
        runtime="$HOME/.xova-env/bin/uv"
    else
        curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
            https://astral.sh/uv/0.13.15/install.sh -o "$work/uv-install.sh"
        UV_UNMANAGED_INSTALL="$work/bin" /bin/sh "$work/uv-install.sh"
        runtime="$work/bin/uv"
    fi
    if [[ "${1:-}" == --self-test ]]; then
        mkdir -p "$work/demo/Applications/Nested/My Assistant.app/Contents"
        printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CrAppModeShortcutURL</key><string>https://grok.com/</string></dict></plist>' > "$work/demo/Applications/Nested/My Assistant.app/Contents/Info.plist"
        report="$work/test.txt"
        args=(--home "$work/demo" --apps "$work/demo" --mac-discovery --no-activity)
    else
        echo "Checking local AI apps, activity, browser history and extensions."
        echo "macOS may request Automation access to read open tab addresses, including private windows."
        echo "Decline to skip that browser. No tab addresses are printed."
        echo "A private report with app names and paths will open in TextEdit."
        report="$HOME/XOVA-Scan-$(date +%Y%m%d-%H%M%S)-$$.txt"
        args=(--mac-discovery --open-tabs --days 30)
    fi
    export UV_PYTHON_INSTALL_DIR="$work/python" UV_CACHE_DIR="$work/cache"
    "$runtime" run --no-project --no-config --managed-python --python 3.12 \
        python -E -s -B -m xova_scan.cli "${args[@]}" --mac-report "$report"
    if [[ "${1:-}" == --self-test ]]; then
        grep -Fq "My Assistant  |  present  |  Grok via web app destination" "$report"
    else
        /usr/bin/open -a TextEdit "$report" || echo "Open the report above with TextEdit."
    fi
)
xova_main "$@"
