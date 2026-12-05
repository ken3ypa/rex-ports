#!/usr/bin/env python3
"""Verify rex-ports against real Rex binary (`rex config check` + live scan check if server reachable)."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REX_PATHS = [
    os.environ.get("REX_BIN"),
    shutil.which("rex"),
    "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
]


def find_rex() -> str | None:
    for candidate in DEFAULT_REX_PATHS:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def preamble() -> str:
    lua_dir = str(REPO_ROOT / "lua")
    return f"package.path = {json.dumps(lua_dir + '/?.lua;' + lua_dir + '/?/init.lua;')} .. package.path\n"


def run_config_check(rex_bin: str, lua_source: str) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False) as tf:
        tf.write(lua_source)
        path = tf.name
    try:
        proc = subprocess.run(
            [rex_bin, "config", "check", path, "--json"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"rex config check failed (exit {proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return json.loads(proc.stdout)
    finally:
        os.unlink(path)


def test_action_registration(rex_bin: str) -> None:
    src = preamble() + """
require("rex-ports").setup({
  include_external = true,
  include_remote_servers = true,
  keybindings = {
    ports_list = "ctrl+b>p>l",
    ports_kill = "ctrl+b>p>k",
    ports_open = "ctrl+b>p>o",
    ports_jump = "ctrl+b>p>j",
  },
})
"""
    report = run_config_check(rex_bin, src)
    assert report["diagnostics"] == [], f"Unexpected diagnostics: {report['diagnostics']}"
    actions = {a["name"] for a in report["actions"]}
    expected = {
        "ports_list",
        "ports_kill",
        "ports_kill_multi",
        "ports_open",
        "ports_jump",
        "ports_current",
        "ports_tunnels",
    }
    assert expected.issubset(actions), f"Missing actions: {expected - actions}"
    assert report["bindings"] == 4, f"Expected 4 bindings, got {report['bindings']}"
    print("[PASS] all 7 rex-ports actions + keybindings verified via `rex config check` (0 diagnostics)")


def test_live_scan_if_available(rex_bin: str) -> None:
    if os.environ.get("REX_PORTS_LIVE_TEST") != "1":
        return

    lua_script = preamble() + """
local config = require("rex-ports.config")
local rex_ports = require("rex-ports")
local scanner = require("rex-ports.scanner")
local opts = config.normalize({ include_remote_servers = false })
local entries, hidden, tunnels = scanner.scan_all(nil, opts, { show_all = false })
local preview = {}
for i = 1, math.min(#entries, 10) do
  local item = rex_ports.format_picker_item(entries[i], "p:" .. i)
  preview[#preview + 1] = {
    title = item.title,
    subtitle = item.subtitle,
    detail = item.detail,
    icon = item.icon,
  }
end
print("LIVE_SCAN_JSON=" .. rex.json.encode({
  entries = #entries,
  hidden = hidden,
  tunnels = #tunnels,
  preview = preview,
}))
"""
    with tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False) as tf:
        tf.write(lua_script)
        path = tf.name
    try:
        proc = subprocess.run(
            [rex_bin, "do", path],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"Live rex do scan failed (exit {proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        combined = proc.stdout + "\n" + proc.stderr
        marker = "LIVE_SCAN_JSON="
        idx = combined.find(marker)
        assert idx != -1, f"Missing {marker} in output:\n{combined}"
        payload = json.loads(combined[idx + len(marker) :].splitlines()[0])
        print(
            f"[PASS] live Rex server scan succeeded: "
            f"{payload['entries']} visible, {payload['hidden']} hidden, {payload['tunnels']} tunnels"
        )
        for row in payload.get("preview", []):
            print(f"  [{row['detail']}] {row['title']}  |  {row['subtitle']}")
    finally:
        os.unlink(path)


def main() -> None:
    rex_bin = find_rex()
    if not rex_bin:
        print("[SKIP] `rex` binary not found; skipping `rex config check` integration test.")
        return
    test_action_registration(rex_bin)
    test_live_scan_if_available(rex_bin)


if __name__ == "__main__":
    main()
