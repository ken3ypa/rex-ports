<div align="center">

# rex-ports

Dev server and listening TCP port manager for the [Rex](https://www.superlogical.com/rex) terminal workspace.

[![CI](https://img.shields.io/github/actions/workflow/status/ken3ypa/rex-ports/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/ken3ypa/rex-ports/actions/workflows/ci.yml)
[![Lua 5.1](https://img.shields.io/badge/Lua-5.1-2C2D72?style=for-the-badge&logo=lua&logoColor=white)](https://www.superlogical.com/rex/docs/reference/lua)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

<p>
  <a href="#why">Why</a> ·
  <a href="#actions">Actions</a> ·
  <a href="#install">Install</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#development-and-testing">Development</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<img src="assets/demo.gif" alt="rex-ports demo showing port conflict detection, port inspection, Markdown log copy, jumping to a Rex pane, and killing a lingering process" width="900" />

<sub><i>Listing ports with conflict detection, copying logs as Markdown for a coding agent, jumping to a server pane, and killing a lingering port.</i></sub>

</div>

## Why

When you run several Git worktrees and coding agents (Claude Code, Codex, Antigravity) in Rex at the same time, you run into the same problems:

- `EADDRINUSE: address already in use :::3000`, and no quick way to tell which tab, worktree, or leftover process holds it.
- Hunting through sessions and panes to find the Next.js, Vite, or Rails server logs.
- Copying a server's URL, process details, and recent output so a coding agent can debug it.
- Checking what is listening on a remote SSH or Tailscale Rex host and forwarding it locally.

`rex-ports` is a pure Lua 5.1 plugin with no external dependencies. It combines Rex's native `com.superlogical.terminal.ports` and `com.superlogical.tunnel.info` APIs (for both local and remote Rex hosts) with local OS listener discovery (`lsof` or `ss`).

Each listening TCP port is matched to its Rex session, tab, and pane, along with an inferred service name (Next.js, Vite, Rails/Puma, Django, PostgreSQL, Redis, Docker, and others), project directory, Git branch, and uptime. Dual-stack IPv4/IPv6 sockets collapse into one row, and port conflicts get a `CONFLICT` badge.

If you have remote hosts configured in `rex.servers()`, `rex-ports` scans them automatically and opens remote ports through `rex forward open` in a split pane. Processes listening outside Rex show up as `[EXT]`, while noisy OS daemons (`ControlCenter`, `rapportd`, `Spotify`, and similar) stay hidden until you toggle them on inside the picker.

You can also copy a port summary, absolute project path, the last 35 lines of server pane output, and a `rex capture` command as Markdown for a coding agent.

## Actions

Every action registers under the `Ports` category in Rex's Command Palette (`Cmd+Shift+P`). In submenus, press `Esc` to go back one level.

| Action | Name | Description |
| --- | --- | --- |
| **Ports: List Listening Ports…** | `ports_list` | Ranked list of listening TCP ports (current pane, project, session, other Rex panes, remote hosts, external). From a selected port you can jump to its pane, open it in a browser, forward a remote port, copy the URL, copy Markdown with recent logs and a `rex capture` command, open its working directory in a split, send `Ctrl+C`, kill with `SIGTERM` (prompting for `SIGKILL` if it stays alive), or toggle hidden OS daemons. |
| **Ports: Kill Port…** | `ports_kill` | Pick a port from the list or type a port number directly (for example `3000` + Enter). Refuses to kill Rex itself and prompts for `SIGKILL` if `SIGTERM` does not stop the process. |
| **Ports: Kill Multiple Ports…** | `ports_kill_multi` | Select multiple ports (`Cmd+Return`) and stop them in one batch. |
| **Ports: Open Port in Browser…** | `ports_open` | Opens `http(s)://localhost:<port>` using Rex's native `client.url.open`, or runs `rex forward open` for ports on a remote host. |
| **Ports: Jump to Server Pane…** | `ports_jump` | Shows only servers running inside Rex panes and focuses the matching session, tab, and pane. |
| **Ports: Current Project / Session Ports…** | `ports_current` | Filters the list to ports belonging to the focused pane, project directory, or current session. |
| **Ports: Active Forwards & Tunnels…** | `ports_tunnels` | Lists active `com.superlogical.tunnel` blocks (including detached `rex forward` tunnels) with connection counts, browser open, and close actions. |

### CLI usage (`rex do`)

Scripts and coding agents can invoke the primary actions without opening the UI:

```sh
rex do ports_list json=true             # JSON snapshot of all listening ports
rex do ports_kill port=3000             # SIGTERM whatever holds :3000
rex do ports_kill port=3000 force=true  # SIGKILL -9 immediately
rex do ports_open port=3000             # Open :3000 in browser (or forward remote)
rex do ports_jump port=3000             # Focus the Rex pane hosting :3000
```

## Install

### With a coding agent (Claude Code, Codex, Antigravity)

Paste this prompt into your agent:

```text
Install ken3ypa/rex-ports in my Rex config (~/.config/rex/init.lua).
Follow https://raw.githubusercontent.com/ken3ypa/rex-ports/main/skills/rex-ports/SKILL.md,
run `rex config check`, and ask before reloading Rex.
```

### With [Amber](https://github.com/rawnly/amber)

```lua
-- ~/.config/rex/init.lua
amber.setup({
  plugins = {
    {
      "ken3ypa/rex-ports",
      opts = {
        keybindings = {
          ports_list = "ctrl+b>p>l",
          ports_kill = "ctrl+b>p>k",
          ports_kill_multi = "ctrl+b>p>K",
          ports_open = "ctrl+b>p>o",
          ports_jump = "ctrl+b>p>j",
          ports_current = "ctrl+b>p>c",
          ports_tunnels = "ctrl+b>p>t",
        },
      },
    },
  },
})
```

Install the plugin:

```sh
amber install ken3ypa/rex-ports
```

### With [lazy.rex](https://github.com/TaterDoge/lazy.rex)

```lua
return {
  {
    "ken3ypa/rex-ports",
    opts = {
      keybindings = {
        ports_list = "ctrl+b>p>l",
        ports_kill = "ctrl+b>p>k",
        ports_kill_multi = "ctrl+b>p>K",
        ports_open = "ctrl+b>p>o",
        ports_jump = "ctrl+b>p>j",
        ports_current = "ctrl+b>p>c",
        ports_tunnels = "ctrl+b>p>t",
      },
    },
  },
}
```

### Manual (`~/.config/rex/init.lua`)

```sh
git clone https://github.com/ken3ypa/rex-ports ~/.config/rex/plugins/rex-ports
```

```lua
-- ~/.config/rex/init.lua
local dir = assert(package.path:match("^(.-)%?%.lua;"))
package.path = dir .. "plugins/rex-ports/lua/?.lua;"
  .. dir .. "plugins/rex-ports/lua/?/init.lua;"
  .. package.path

require("rex-ports").setup({
  keybindings = {
    ports_list = "ctrl+b>p>l",
    ports_kill = "ctrl+b>p>k",
    ports_kill_multi = "ctrl+b>p>K",
    ports_open = "ctrl+b>p>o",
    ports_jump = "ctrl+b>p>j",
    ports_current = "ctrl+b>p>c",
    ports_tunnels = "ctrl+b>p>t",
  },
})
```

Check the config and reload Rex:

```sh
rex config check
rex config reload
```

## Configuration

Defaults are shown below. Pass only the fields you want to change.

```lua
require("rex-ports").setup({
  -- Also scan local OS listeners outside Rex panes via `lsof` / `ss`.
  include_external = true,

  -- Scan configured remote Rex hosts (`rex.servers()`) in addition to the active server.
  include_remote_servers = true,

  -- Show background OS daemons (ControlCenter, rapportd, Spotify, etc.) by default.
  include_system = false,

  -- Extra process names to hide (set `Name = false` to unhide a default ignored process).
  ignore_processes = {},

  -- Port numbers to hide unless showing all ports.
  ignore_ports = {},

  -- Override URL schemes for specific ports (443, 8443, and 4443 default to https).
  schemes = {
    -- [3000] = "https",
  },

  -- Hostname used when opening or copying wildcard or loopback ports.
  localhost = "localhost",

  -- Split orientation for `rex forward open` and CWD splits: "horizontal" or "vertical".
  split_direction = "horizontal",

  -- Optional path to `rex` CLI binary (auto-detected from PATH or Rex.app on macOS).
  rex_bin = nil,

  -- Optional keybindings map: { [action_name] = "<rex key sequence>" }
  keybindings = {},
})
```

## Development and testing

```sh
# Standalone Lua 5.1 unit tests + real `rex config check --json` validation
./tests/run.sh

# Read-only live scan against your running Rex server
REX_PORTS_LIVE_TEST=1 python3 tests/verify_rex_ports.py
```

An agent skill for installing and troubleshooting `rex-ports` is included at [`skills/rex-ports/SKILL.md`](skills/rex-ports/SKILL.md).

## Contributing and security

- Pull requests and issues are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- Report security issues privately using the instructions in [SECURITY.md](SECURITY.md).

## License

MIT
