#!/bin/sh
# Install claudes from this checkout: link it into ~/.local/bin, then run `claudes setup`.
# The link follows the checkout, so `git pull` here is the upgrade.
set -eu

here=$(cd "$(dirname "$0")" && pwd -P)
bin="$HOME/.local/bin"

if ! python3 -c 'import sys; sys.exit(not (sys.version_info >= (3, 9) and sys.platform.startswith(("linux", "darwin"))))' 2>/dev/null; then
    echo "claudes needs Linux (WSL included) or macOS, and python3 3.9 or newer" >&2
    if [ "$(uname -s)" = Darwin ]; then
        echo "on macOS, \`xcode-select --install\` gets you python3" >&2
    fi
    exit 1
fi
if [ -e "$bin/claudes" ] && [ ! -L "$bin/claudes" ]; then
    echo "$bin/claudes exists and is not a link from this installer (uv or pipx?); uninstall it first" >&2
    exit 1
fi
command -v claude >/dev/null 2>&1 || [ -x "$bin/claude" ] ||
    echo "note: Claude Code (claude) is not installed yet; claudes runs it" >&2

mkdir -p "$bin"
chmod +x "$here/src/claudes.py"
ln -sfn "$here/src/claudes.py" "$bin/claudes"
"$bin/claudes" setup

case ":$PATH:" in
    *":$bin:"*) ;;
    *) echo "add $bin to your PATH to run claudes" >&2 ;;
esac
