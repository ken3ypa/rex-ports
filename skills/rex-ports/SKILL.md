---
name: rex-ports
description: Install, configure, and troubleshoot the rex-ports plugin for the Rex terminal workspace. Use when setting up dev server and listening TCP port management in ~/.config/rex/init.lua or debugging port scanning/forwarding actions.
---

# rex-ports

Install and configure `ken3ypa/rex-ports` in Rex (`~/.config/rex/init.lua`).

## Install

Prefer the plugin manager the user already uses in `~/.config/rex/init.lua`:

- **Amber**: add `{ "ken3ypa/rex-ports", opts = { keybindings = { ... } } }` inside `amber.setup({ plugins = { ... } })`, then run `amber install ken3ypa/rex-ports`.
- **lazy.rex**: add `{ "ken3ypa/rex-ports", opts = { keybindings = { ... } } }` to the plugin spec table.
- **Manual**: clone to `~/.config/rex/plugins/rex-ports`, prepend its `lua/?.lua` and `lua/?/init.lua` to `package.path`, and call `require("rex-ports").setup({ ... })`.

## Verify

After editing `~/.config/rex/init.lua`, always run:

```sh
rex config check
rex config reload
```

## Troubleshooting

- **Missing external processes on Linux**: ensure `lsof` or `ss` (`iproute2`) is installed in `PATH`.
- **Missing system daemons**: by default `include_system = false` hides macOS/OS daemons (`ControlCenter`, `rapportd`, `Spotify`, etc.). Use the "Show hidden system/ignored ports…" item at the bottom of `Ports: List Listening Ports…` or set `include_system = true`.
- **Remote port forwarding fails**: set `rex_bin = "/path/to/rex"` if `rex` is not in the login shell's `PATH`.
