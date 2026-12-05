# Changelog

All notable changes to `rex-ports` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-06

### Added
- Native Rex port discovery across all sessions, windows, panes, and configured remote hosts (`com.superlogical.terminal.ports` with truncated `blob_read` pagination).
- Local OS listening TCP port discovery (`lsof` / `/usr/sbin/lsof` on macOS/Linux, `ss -tlnpH` fallback on Linux) with batched `ps` (`user`, `etime`, `args`) and `cwd` enrichment.
- Dual-stack IPv4/IPv6 deduplication, port conflict badges, zero-boot Git branch & worktree detection, framework/DB service inference, uptime labels, and macOS/OS daemon noise filtering.
- Seven Command Palette actions under `Ports`: `ports_list`, `ports_kill` (with direct port number entry, `Rex` process protection, and `SIGTERM` → `SIGKILL` follow-up prompt), `ports_kill_multi`, `ports_open`, `ports_jump`, `ports_current`, and `ports_tunnels`.
- Non-interactive `rex do` CLI arguments and JSON return values (`ports_list json=true`, `ports_kill port=3000 [force=true]`, `ports_open port=...`, `ports_jump port=...`).
- Escape-to-go-back submenu navigation across port and tunnel inspectors.
- Agent-friendly Markdown export with absolute paths, dynamic backtick fences, recent pane logs, and live `rex capture` commands, plus UTF-8-safe macOS `pbcopy`.
- Bundled agent skill at `skills/rex-ports/SKILL.md`.
