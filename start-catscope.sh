#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
if command -v python3 >/dev/null 2>&1; then
  exec python3 app.py "$@"
fi
printf '%s\n' 'CatScope requires Python 3.9 or newer (python3 was not found).' >&2
exit 1
