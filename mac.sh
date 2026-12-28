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
    rev=2eb3bd55a5f5d6c5781c768de727cad762f47f56
    work=$(mktemp -d "${TMPDIR:-/tmp}/xova.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"
    echo "XOVA 0.6.0 | Preparing a temporary Python runtime and scanner"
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
        mkdir "$work/demo"
        args=(--home "$work/demo" --apps "$work/demo" --mac-discovery --no-activity)
    else
        echo "Checking local AI apps, activity, browser history and extensions."
        echo "macOS may request Automation access to read open tab addresses, including private windows."
        echo "Decline to skip that browser. No tab addresses are printed."
        args=(--mac-discovery --open-tabs --days 30)
    fi
    export UV_PYTHON_INSTALL_DIR="$work/python" UV_CACHE_DIR="$work/cache"
    "$runtime" run --no-project --no-config --managed-python --python 3.12 \
        python -E -s -B -m xova_scan.cli "${args[@]}"
)
xova_main "$@"
