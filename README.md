# rex-ports

[![CI](https://img.shields.io/github/actions/workflow/status/ken3ypa/rex-ports/ci.yml?branch=main&label=CI)](https://github.com/ken3ypa/rex-ports/actions/workflows/ci.yml)
[![Lua 5.1](https://img.shields.io/badge/Lua-5.1-2C2D72)](https://www.superlogical.com/rex/docs/reference/lua)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Dev server and listening TCP port manager for the [Rex](https://www.superlogical.com/rex) terminal workspace.

Combines Rex's native port and tunnel APIs (for local and remote Rex hosts) with local OS listener discovery (`lsof` / `ss`) in pure Lua 5.1 with no external dependencies. Matches listening TCP ports to their Rex session, tab, pane, inferred service name, project directory, and Git branch, collapsing dual-stack IPv4/IPv6 listeners and flagging port conflicts.

![rex-ports demo](assets/demo.gif)

## Actions

Every action registers under the Ports category in Rex's Command Palette (Cmd+Shift+P). Press Esc in submenus to go back one level.

| Action | ID | Description |
| --- | --- | --- |
| Ports: List Listening Ports… | `ports_list` | Ranked list of listening TCP ports (current pane, project, session, other Rex panes, remote hosts, external). Jump to a pane, open in a browser, forward a remote port, copy the URL or Markdown with recent logs and a `rex capture` command, open the working directory in a split, send Ctrl+C / SIGTERM / SIGKILL, or toggle hidden OS daemons. |
| Ports: Kill Port… | `ports_kill` | Pick a port or enter a port number directly. Refuses to kill Rex itself and prompts for SIGKILL if SIGTERM does not stop the process. |
| Ports: Kill Multiple Ports… | `ports_kill_multi` | Select multiple ports (Cmd+Return) and stop them in one batch. |
| Ports: Open Port in Browser… | `ports_open` | Opens `http(s)://localhost:<port>` via Rex's native URL opener, or runs `rex forward open` for remote hosts. |
| Ports: Jump to Server Pane… | `ports_jump` | Lists servers running inside Rex panes and focuses the matching session, tab, and pane. |
| Ports: Current Project / Session Ports… | `ports_current` | Filters the list to ports belonging to the focused pane, project directory, or current session. |
| Ports: Active Forwards & Tunnels… | `ports_tunnels` | Lists active tunnels (including detached `rex forward` tunnels) with connection counts, browser open, and close actions. |

### CLI usage

```sh
rex do ports_list json=true             # JSON snapshot of all listening ports
rex do ports_kill port=3000             # SIGTERM whatever holds :3000
rex do ports_kill port=3000 force=true  # SIGKILL -9 immediately
rex do ports_open port=3000             # Open :3000 in browser (or forward remote)
rex do ports_jump port=3000             # Focus the Rex pane hosting :3000
```

## Install

### With [Amber](https://github.com/rawnly/amber)

```lua
-- ~/.config/rex/init.lua
amber.setup({
  plugins = {
    { "ken3ypa/rex-ports", opts = {} },
  },
})
```

```sh
amber install ken3ypa/rex-ports
```

### With [lazy.rex](https://github.com/TaterDoge/lazy.rex)

```lua
return {
  { "ken3ypa/rex-ports", opts = {} },
}
```

### Manual

```sh
git clone https://github.com/ken3ypa/rex-ports ~/.config/rex/plugins/rex-ports
```

```lua
-- ~/.config/rex/init.lua
local dir = assert(package.path:match("^(.-)%?%.lua;"))
package.path = dir .. "plugins/rex-ports/lua/?.lua;"
  .. dir .. "plugins/rex-ports/lua/?/init.lua;"
  .. package.path

require("rex-ports").setup({})
```

Check the config and reload Rex:

```sh
rex config check
rex config reload
```

## Configuration

Defaults are shown below. Pass only the fields you want to change (in `opts` for Amber/lazy.rex or in `setup(...)` for manual installs).

```lua
require("rex-ports").setup({
  -- Also scan local OS listeners outside Rex panes via lsof / ss.
  include_external = true,

  -- Scan configured remote Rex hosts (rex.servers()) in addition to the active server.
  include_remote_servers = true,

  -- Show background OS daemons (ControlCenter, rapportd, Spotify, etc.) by default.
  include_system = false,

  -- Extra process names to hide (set Name = false to unhide a default ignored process).
  ignore_processes = {},

  -- Port numbers to hide unless showing all ports.
  ignore_ports = {},

  -- Override URL schemes for specific ports (443, 8443, and 4443 default to https).
  schemes = {
    -- [3000] = "https",
  },

  -- Hostname used when opening or copying wildcard or loopback ports.
  localhost = "localhost",

  -- Split orientation for rex forward open and CWD splits: "horizontal" or "vertical".
  split_direction = "horizontal",

  -- Optional path to rex CLI binary (auto-detected from PATH or Rex.app on macOS).
  rex_bin = nil,

  -- Optional keybindings map: { [action_id] = "<rex key sequence>" }
  keybindings = {
    -- ports_list = "ctrl+b>p>l",
    -- ports_kill = "ctrl+b>p>k",
    -- ports_kill_multi = "ctrl+b>p>K",
    -- ports_open = "ctrl+b>p>o",
    -- ports_jump = "ctrl+b>p>j",
    -- ports_current = "ctrl+b>p>c",
    -- ports_tunnels = "ctrl+b>p>t",
  },
})
```

## Development

```sh
# Lua 5.1 unit tests + rex config check --json validation
./tests/run.sh

# Read-only live scan against your running Rex server
REX_PORTS_LIVE_TEST=1 python3 tests/verify_rex_ports.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md). An agent skill for installation and troubleshooting is included at [skills/rex-ports/SKILL.md](skills/rex-ports/SKILL.md).

## License

MIT. See [LICENSE](LICENSE).
