<div align="center">

# rex-ports

**Dev server & listening TCP port manager for the [Rex](https://www.superlogical.com/rex) terminal workspace.**

*Zero dependencies · Pure Lua 5.1 · Native Rex `terminal.ports` + Remote hosts + Local OS listeners*

[![CI](https://img.shields.io/github/actions/workflow/status/ken3ypa/rex-ports/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/ken3ypa/rex-ports/actions/workflows/ci.yml)
[![Lua 5.1](https://img.shields.io/badge/Lua-5.1-2C2D72?style=for-the-badge&logo=lua&logoColor=white)](https://www.superlogical.com/rex/docs/reference/lua)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

<p>
  <strong>English</strong> | <a href="README.ja.md">日本語</a>
</p>

<p>
  <a href="#why-rex-ports">Why</a> ·
  <a href="#actions">Actions</a> ·
  <a href="#install">Install</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#development--testing">Development</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<img src="assets/demo.gif" alt="rex-ports workflow demo: Listening TCP Ports with conflict detection, Port Inspector, AI Agent Markdown copy, Jump to Server Pane, and zombie port kill" width="900" />

<sub><i>Demo: Ranked listening ports &amp; conflict detection → Port Inspector &amp; Markdown copy for AI agents → Jump to Rex Pane → Kill 2d4h zombie port</i></sub>

</div>

---

## Why `rex-ports`?

When running multiple Git worktrees and AI coding agents (Claude Code, Codex, Antigravity, etc.) side by side in Rex, you constantly hit the same friction:

- `EADDRINUSE: address already in use :::3000` — which tab, worktree, or zombie process is holding `:3000`?
- Which pane is running the Next.js / Vite / Rails server so I can check its logs?
- How do I quickly copy a running server's URL, metadata, and last 35 lines of logs to hand back to a coding agent?
- How do I inspect and forward a port running on a remote SSH/Tailscale Rex host?

`rex-ports` combines Rex's native `com.superlogical.terminal.ports` & `com.superlogical.tunnel.info` APIs (across local **and** remote Rex hosts) with local OS listener discovery (`lsof` / `ss`) in one fast Command Palette workflow:

- **Pane-aware port list**: maps every listening TCP port to its **Rex session / tab / pane**, **service name** (Next.js, Vite, Rails/Puma, Django, PostgreSQL, Redis, Docker, etc.), **project directory & Git branch**, **dual-stack addresses** (deduped), and **port conflict warnings**.
- **Works across remote Rex hosts**: scans configured `rex.servers()` automatically and opens remote ports via `rex forward open` in a split pane.
- **Catches external zombies too**: merges processes listening outside Rex (`[EXT]`) while hiding noisy macOS/OS daemons (`ControlCenter`, `rapportd`, `Spotify`, etc.) until you toggle them on.
- **Agent-friendly Markdown export**: copies port metadata + the last 35 lines of server pane output straight to your clipboard for AI coding agents.

---

## Actions

Every action registers under the **`Ports`** category in Rex's Command Palette (`Cmd+Shift+P`):

| Action | Name | What it does |
| --- | --- | --- |
| **Ports: List Listening Ports…** | `ports_list` | Main hub: ranked list of all listening TCP ports (with uptime, project, branch, conflict badge) → Jump to Pane, Open in Browser, Forward Remote Port, Copy URL, Copy Markdown + Logs + `rex capture` ref for AI Agent, Open CWD Split, Stop (`Ctrl+C`), Kill (`SIGTERM` → `SIGKILL` prompt), or toggle hidden system daemons |
| **Ports: Kill Port…** | `ports_kill` | One-step killer: pick a port from the list **or type a port number directly** (e.g. `3000` + Enter). Protects Rex processes and offers a `SIGKILL` follow-up if `SIGTERM` is ignored |
| **Ports: Kill Multiple Ports…** | `ports_kill_multi` | Multi-select picker (`Cmd+Return`) to terminate several dev servers across worktrees in one batch |
| **Ports: Open Port in Browser…** | `ports_open` | One-step launcher: opens `http(s)://localhost:<port>` via Rex's native `client.url.open` (or auto-runs `rex forward open` for remote host ports) |
| **Ports: Jump to Server Pane…** | `ports_jump` | Lists only Rex-hosted servers and focuses the exact session, tab, and pane in one step |
| **Ports: Current Project / Session Ports…** | `ports_current` | Scoped view showing only ports tied to the focused pane, project directory, or current session |
| **Ports: Active Forwards & Tunnels…** | `ports_tunnels` | Lists active `com.superlogical.tunnel` blocks (including detached `rex forward` tunnels) with connection counts, browser open, and one-key close |

### Non-Interactive CLI Usage (`rex do`)

Every primary action also works directly from scripts or coding agents via `rex do`:

```sh
rex do ports_list json=true             # JSON snapshot of all listening ports
rex do ports_kill port=3000             # SIGTERM whatever holds :3000
rex do ports_kill port=3000 force=true  # SIGKILL -9 immediately
rex do ports_open port=3000             # Open :3000 in browser (or forward remote)
rex do ports_jump port=3000             # Focus the Rex pane hosting :3000
```

### Workflow at a Glance

```text
Focused Rex pane (even inside Claude Code / Codex)
   │
   ├─► Cmd+Shift+P → "Ports: List Listening Ports…"  (or ctrl+b > p > l)
   │     ├─ Ranked: HERE > Current Project > Current Session > Other Rex > Remote > External
   │     ├─ Dual-stack IPv4/IPv6 deduped · Port conflict badge · Zero-boot Git branch
   │     └─ Pick a port:
   │           ├─ Jump to Rex Pane (session.focus_block + session.select)
   │           ├─ Open in Browser (native client.url.open, or `rex forward open` for remote)
   │           ├─ Copy URL
   │           ├─ Copy Markdown Summary + Recent Logs for AI Agent
   │           ├─ Copy Recent Pane Output (last 50 lines)
   │           ├─ Open Working Directory in Split
   │           ├─ Stop Gracefully (Send Ctrl+C to Rex pane)
   │           └─ Kill Process (SIGTERM) / Force Kill (SIGKILL -9)
   │
   ├─► "Ports: Kill Port…"  (or ctrl+b > p > k)
   │     └─ Pick a row OR type `3000` directly → instant SIGTERM
   │
   ├─► "Ports: Open Port in Browser…"  (or ctrl+b > p > o)
   ├─► "Ports: Jump to Server Pane…"   (or ctrl+b > p > j)
   ├─► "Ports: Current Project / Session Ports…" (or ctrl+b > p > c)
   └─► "Ports: Active Forwards & Tunnels…"       (or ctrl+b > p > t)
```

---

## Install

### With a Coding Agent (Claude Code / Codex / Antigravity)

Paste this into your agent:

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

Then install and reload:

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
    ports_open = "ctrl+b>p>o",
    ports_jump = "ctrl+b>p>j",
    ports_current = "ctrl+b>p>c",
    ports_tunnels = "ctrl+b>p>t",
  },
})
```

Validate and reload Rex:

```sh
rex config check
rex config reload
```

---

## Configuration

All options are optional:

```lua
require("rex-ports").setup({
  -- Also scan local OS listeners outside Rex panes via `lsof` / `ss`.
  include_external = true,

  -- Scan configured remote Rex hosts (`rex.servers()`) in addition to the active server.
  include_remote_servers = true,

  -- Show background OS daemons (ControlCenter, rapportd, Spotify, etc.) by default.
  include_system = false,

  -- Extra process names to hide (or set `Name = false` to unhide a default ignored process).
  ignore_processes = {},

  -- Port numbers to hide unless showing all ports.
  ignore_ports = {},

  -- Override URL schemes for specific ports (ports 443, 8443, 4443 default to https).
  schemes = {
    -- [3000] = "https",
  },

  -- Hostname used when opening/copying wildcard or loopback ports.
  localhost = "localhost",

  -- Split orientation for `rex forward open` and CWD splits: "horizontal" or "vertical".
  split_direction = "horizontal",

  -- Optional path to `rex` CLI binary (auto-detected from PATH or Rex.app on macOS).
  rex_bin = nil,

  -- Optional keybindings map: { [action_name] = "<rex key sequence>" }
  keybindings = {},
})
```

---

## Development & Testing

```sh
# Runs standalone Lua unit tests + real `rex config check --json` verification
./tests/run.sh

# Also run a live read-only scan against your running Rex server:
REX_PORTS_LIVE_TEST=1 python3 tests/verify_rex_ports.py
```

An agent skill for automated installation and troubleshooting is bundled at [`skills/rex-ports/SKILL.md`](skills/rex-ports/SKILL.md).

## Contributing & Security

- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- To report a security issue privately, see [SECURITY.md](SECURITY.md).

## License

MIT
