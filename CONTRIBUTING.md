# Contributing to `rex-ports`

Contributions are welcome!

## Local Setup

1. Clone the repository and make your edits under `lua/rex-ports/`.
2. Keep all runtime code compatible with **Lua 5.1** (Rex's embedded Lua runtime):
   - Avoid Lua 5.2+ syntax (`goto`, `//`, bitwise operators).
   - Never call `rex.ui.pick` or `rex.ui.input` inside `pcall`/`xpcall`.
   - Use `rex.exec` instead of `io.popen` or `os.execute`.
3. Run the test suite:

```sh
./tests/run.sh
```

4. Optionally verify a read-only live scan against your running Rex server:

```sh
REX_PORTS_LIVE_TEST=1 python3 tests/verify_rex_ports.py
```

## Pull Requests

- Add unit tests in `tests/unit.lua` for new parsers, filters, or actions.
- Keep pull requests focused and include a short summary of what changed and how it was tested.
