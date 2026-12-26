#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 13))' || { echo "Python 3.13+ required"; exit 1; }
for tool in ip ping; do command -v "$tool" >/dev/null || { echo "Missing: $tool. Fedora: sudo dnf install iproute iputils | Debian/Ubuntu: sudo apt install iproute2 iputils-ping python3-venv | Arch: sudo pacman -S iproute2 iputils"; exit 1; }; done
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
mkdir -p "$HOME/.local/bin"
ln -sfn "$PWD/.venv/bin/routerscope" "$HOME/.local/bin/routerscope"
echo "Done. Run: routerscope"
