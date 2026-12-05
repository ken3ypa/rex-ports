#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

ran_lua=0
for lua_bin in lua5.1 luajit lua; do
  if command -v "$lua_bin" >/dev/null 2>&1; then
    echo "Running unit tests with $lua_bin..."
    (cd "$REPO_ROOT" && "$lua_bin" tests/unit.lua)
    ran_lua=1
    break
  fi
done

if [ "$ran_lua" -ne 1 ]; then
  echo "ERROR: No Lua interpreter found (tried lua5.1, luajit, lua)." >&2
  exit 1
fi

python3 "$SCRIPT_DIR/verify_rex_ports.py"
