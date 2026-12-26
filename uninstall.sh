#!/usr/bin/env bash
set -eu
rm -f "$HOME/.local/bin/routerscope"
rm -rf "$(dirname "$(readlink -f "$0")")/.venv"
echo "Removed. Reports in ~/routerscope-reports were kept."
