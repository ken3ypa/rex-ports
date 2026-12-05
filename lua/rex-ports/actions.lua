local parsers = require("rex-ports.parsers")

local M = {}

local TERMINAL_CREATOR = "com.superlogical.terminal"
local DEFAULT_MACOS_REX_BIN = "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex"
local cached_rex_bin = nil

function M._reset_caches()
  cached_rex_bin = nil
end

local function shell_quote(s)
  return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

M.shell_quote = shell_quote

local function file_exists(path)
  local f = io.open(path, "r")
  if f then
    f:close()
    return true
  end
  return false
end

local function server_handle_for(entry)
  if entry and entry.is_active_server then
    return rex
  end
  if entry and entry.is_remote and entry.server_label and type(rex.server) == "function" then
    local ok, handle = pcall(rex.server, entry.server_label)
    if ok and type(handle) == "table" then
      return handle
    end
  end
  return rex
end

local function build_shell_argv(shell, cmd, opts)
  local argv = { shell }
  local sargs = (opts and type(opts.shell_args) == "table" and #opts.shell_args > 0) and opts.shell_args or { "-lc" }
  for i = 1, #sargs do
    argv[#argv + 1] = sargs[i]
  end
  argv[#argv + 1] = cmd
  return argv
end

---Resolve the `rex` CLI executable for `rex forward open` splits (cached).
---@param opts? table
---@return string
function M.resolve_rex_bin(opts)
  if opts and type(opts.rex_bin) == "string" and opts.rex_bin ~= "" then
    return opts.rex_bin
  end
  if cached_rex_bin then
    return cached_rex_bin
  end
  local res = rex.exec({ "which", "rex" }, { timeout = 2 })
  if res and res.ok and type(res.stdout) == "string" then
    local found = parsers.trim(res.stdout)
    if found ~= "" then
      cached_rex_bin = found
      return found
    end
  end
  if file_exists(DEFAULT_MACOS_REX_BIN) then
    cached_rex_bin = DEFAULT_MACOS_REX_BIN
    return DEFAULT_MACOS_REX_BIN
  end
  cached_rex_bin = "rex"
  return "rex"
end

---Copy text to system clipboard (macOS / Wayland / X11).
---On macOS, forces UTF-8 locale env so `pbcopy` under minimal `launchd` does not drop non-ASCII UTF-8 bytes.
---@param text string
---@return boolean ok
---@return string? tool
function M.copy_to_clipboard(text)
  local pbcopy_env = {
    LC_ALL = false,
    LC_CTYPE = "UTF-8",
    LANG = "en_US.UTF-8",
  }
  local candidates = {
    { argv = { "/usr/bin/pbcopy" }, env = pbcopy_env, label = "pbcopy" },
    { argv = { "pbcopy" }, env = pbcopy_env, label = "pbcopy" },
    { argv = { "wl-copy" }, label = "wl-copy" },
    { argv = { "xclip", "-selection", "clipboard" }, label = "xclip" },
    { argv = { "xsel", "--clipboard", "--input" }, label = "xsel" },
  }
  for i = 1, #candidates do
    local c = candidates[i]
    local res, err = rex.exec(c.argv, {
      stdin = text,
      env = c.env,
      stdout = false,
      stderr = false,
      timeout = 3,
    })
    if res and res.ok and not err then
      return true, c.label
    end
  end
  return false, nil
end

---Focus the Rex pane hosting a listening server (switches session/window if needed).
---@param entry table
---@return boolean ok
---@return string? err
function M.jump_to_pane(entry)
  if not entry or entry.source ~= "rex" or not entry.session_id or not entry.block_id then
    return false, "Entry is not attached to a Rex pane."
  end

  local api = server_handle_for(entry)
  local _, err = api.call("session.focus_block", {
    session_id = entry.session_id,
    block_id = entry.block_id,
  })
  if err then
    return false, tostring(err)
  end

  if type(rex.client) == "table" and type(rex.client.queue) == "function" then
    local select_args = { session_id = entry.session_id }
    if entry.window_id then
      select_args.window_id = entry.window_id
    end
    pcall(rex.client.queue, "session.select", select_args)
  end

  return true, nil
end

---Open a new Rex split running a shell command.
---@param ctx? table
---@param opts table
---@param extra { cwd?: string, cmd?: string, label?: string, direction?: string, keep_open?: boolean }
function M.open_split(ctx, opts, extra)
  local shell = (opts and opts.shell) or os.getenv("SHELL") or "/bin/zsh"
  local layout_opts = {}
  if extra.cwd and extra.cwd ~= "" then
    layout_opts.cwd = extra.cwd
  end
  if extra.cmd and extra.cmd ~= "" then
    if extra.keep_open then
      layout_opts.command = build_shell_argv(shell, extra.cmd .. "; echo; exec " .. shell_quote(shell) .. " -l", opts)
    else
      layout_opts.command = build_shell_argv(shell, extra.cmd, opts)
    end
  end

  return rex.session.new_split({
    anchor_id = ctx and ctx.block_id or nil,
    direction = extra.direction or (opts and opts.split_direction) or "horizontal",
    side = "after",
    focus = true,
    layout = rex.layout.block({
      flavor = "com.superlogical.terminal.shell",
      label = extra.label,
      options = layout_opts,
    }),
  })
end

---Forward a remote Rex host's port to localhost and open it via `rex forward open`.
---@param ctx? table
---@param entry table
---@param opts table
---@return boolean ok
---@return string? err
function M.forward_remote_port(ctx, entry, opts)
  if not entry or not entry.port then
    return false, "Missing port."
  end

  -- When invoked from a remote session, `rex.session.new_split` creates a split on the remote host
  -- rather than locally; fall back to the native client Forward Port dialog instead.
  if ctx and type(ctx.server) == "string" and ctx.server ~= "" then
    if type(rex.client) == "table" and type(rex.client.queue) == "function" then
      local ok = pcall(rex.client.queue, "client.host.forward_port")
      if ok then
        return true, nil
      end
    end
    return false, "Run `rex -S " .. ctx.server .. " forward open " .. tostring(entry.port) .. "` from a local terminal."
  end

  local rex_bin = M.resolve_rex_bin(opts)
  local parts = { shell_quote(rex_bin) }
  if entry.server_label and entry.server_label ~= "" then
    parts[#parts + 1] = "-S"
    parts[#parts + 1] = shell_quote(entry.server_label)
  end
  parts[#parts + 1] = "forward"
  parts[#parts + 1] = "open"
  parts[#parts + 1] = tostring(entry.port)

  local label = string.format("forward :%d", entry.port)
  if entry.server_label then
    label = label .. " (" .. entry.server_label .. ")"
  end

  local _, err = M.open_split(ctx, opts, {
    cmd = table.concat(parts, " "),
    label = label,
    keep_open = true,
  })
  if err then
    return false, tostring(err)
  end
  return true, nil
end

---Open the entry's URL in the system browser (or forward-and-open for remote servers).
---@param ctx? table
---@param entry table
---@param opts table
---@return boolean ok
---@return string? err
function M.open_in_browser(ctx, entry, opts)
  if not entry or not entry.url then
    return false, "No URL for this port."
  end
  if entry.is_remote then
    return M.forward_remote_port(ctx, entry, opts)
  end

  if type(rex.client) == "table" and type(rex.client.queue) == "function" then
    local ok = pcall(rex.client.queue, "client.url.open", { url = entry.url })
    if ok then
      return true, nil
    end
  end

  local openers = {
    { "open", entry.url },
    { "xdg-open", entry.url },
  }
  for i = 1, #openers do
    local res, err = rex.exec(openers[i], { stdout = false, stderr = false, timeout = 3 })
    if res and res.ok and not err then
      return true, nil
    end
  end
  return false, "Could not open URL: " .. entry.url
end

---Send Ctrl+C (`\003`) to the Rex terminal pane hosting a dev server.
---@param entry table
---@return boolean ok
---@return string? err
function M.send_ctrl_c(entry)
  if not entry or entry.source ~= "rex" or not entry.session_id or not entry.block_id then
    return false, "Entry is not attached to a Rex pane."
  end
  local api = server_handle_for(entry)
  local _, err = api.call(TERMINAL_CREATOR .. ".write", {
    session_id = entry.session_id,
    block_id = entry.block_id,
    args = { data = "\003" },
  })
  if err then
    return false, tostring(err)
  end
  return true, nil
end

---Return true if the entry appears to be the Rex app or Rex server itself.
---@param entry? table
---@return boolean
function M.is_protected_process(entry)
  if type(entry) ~= "table" then
    return false
  end
  local pname = (entry.process_name or ""):lower()
  if pname == "rex" or pname == "rex-server" then
    return true
  end
  local cmd = (entry.cmdline or entry.exec_path or ""):lower()
  if cmd:find("/rex%.app/", 1) or cmd:find("rex server%.rex", 1) then
    return true
  end
  return false
end

---Check whether a local PID is still alive via `kill -0`.
---@param pid integer
---@return boolean
function M.is_pid_alive(pid)
  if type(pid) ~= "number" or pid <= 1 then
    return false
  end
  local res, err = rex.exec({ "kill", "-0", tostring(pid) }, { stdout = false, stderr = false, timeout = 2 })
  return (not err) and res ~= nil and res.ok == true
end

---Send SIGTERM and briefly wait (up to ~1.2s) to detect stubborn processes that ignore SIGTERM.
---@param pid integer
---@return boolean ok
---@return boolean still_alive
---@return string? err
function M.term_and_check(pid)
  local ok, err = M.kill_pid(pid, "TERM")
  if not ok then
    return false, false, err
  end
  for _ = 1, 4 do
    if not M.is_pid_alive(pid) then
      return true, false, nil
    end
    rex.exec({ "sleep", "0.3" }, { stdout = false, stderr = false, timeout = 2 })
  end
  return true, M.is_pid_alive(pid), nil
end

---Send a POSIX signal (`TERM` or `KILL`) to a local process ID.
---@param pid integer
---@param signal? string
---@return boolean ok
---@return string? err
function M.kill_pid(pid, signal)
  if type(pid) ~= "number" or pid <= 1 then
    return false, "Refusing to signal invalid PID: " .. tostring(pid)
  end
  local sig = signal or "TERM"
  if sig ~= "TERM" and sig ~= "KILL" and sig ~= "INT" then
    return false, "Unsupported signal: " .. tostring(sig)
  end
  local res, err = rex.exec({ "kill", "-" .. sig, tostring(pid) }, { timeout = 3 })
  if err then
    return false, tostring(err)
  end
  if not res or not res.ok then
    local msg = res and parsers.trim(res.stderr or "") or ""
    if msg == "" then
      msg = "kill -" .. sig .. " " .. tostring(pid) .. " failed"
    end
    return false, msg
  end
  return true, nil
end

---Read the last `max_lines` non-empty lines from a Rex terminal pane.
---@param entry table
---@param max_lines? integer
---@return string[]? lines
---@return string? err
function M.read_pane_tail(entry, max_lines)
  if not entry or entry.source ~= "rex" or not entry.session_id or not entry.block_id then
    return nil, "Entry is not attached to a Rex pane."
  end
  local api = server_handle_for(entry)
  local res, err = api.call(TERMINAL_CREATOR .. ".format", {
    session_id = entry.session_id,
    block_id = entry.block_id,
    args = {
      format = "text",
      trim = true,
      unwrap = true,
      max_bytes = 65536,
    },
  })
  if not res or err or type(res.content) ~= "string" then
    return nil, tostring(err or "No pane content available")
  end

  local all = {}
  for line in (res.content .. "\n"):gmatch("([^\r\n]*)\r?\n") do
    all[#all + 1] = line
  end
  -- Drop trailing blank lines.
  while #all > 0 and all[#all]:match("^%s*$") do
    all[#all] = nil
  end
  local limit = max_lines or 40
  local start_idx = math.max(1, #all - limit + 1)
  local tail = {}
  for i = start_idx, #all do
    tail[#tail + 1] = all[i]
  end
  return tail, nil
end

local function longest_backtick_run(text)
  local best = 0
  for run in tostring(text):gmatch("`+") do
    if #run > best then
      best = #run
    end
  end
  return best
end

local function md_inline_code(text)
  local s = tostring(text)
  local ticks = string.rep("`", longest_backtick_run(s) + 1)
  if s:sub(1, 1) == "`" or s:sub(-1) == "`" then
    return ticks .. " " .. s .. " " .. ticks
  end
  return ticks .. s .. ticks
end

---Format a clean Markdown summary of a listening port (+ optional pane logs) for AI coding agents.
---@param entry table
---@param tail_lines? string[]
---@return string
function M.format_agent_markdown(entry, tail_lines)
  local lines = {}
  local title = string.format("### Port `:%d` — %s", entry.port, entry.service_label or entry.process_name or "unknown")
  lines[#lines + 1] = title
  lines[#lines + 1] = ""
  lines[#lines + 1] = "- **URL**: " .. (entry.url or ("http://localhost:" .. tostring(entry.port)))

  local addrs = entry.addresses and table.concat(entry.addresses, ", ") or (entry.address or "*")
  lines[#lines + 1] = "- **Bind**: `" .. addrs .. "` (`" .. (entry.protocol or "tcp") .. "`)"

  if entry.pid then
    local proc_str = string.format("PID `%d` (`%s`)", entry.pid, entry.process_name or "unknown")
    if entry.user then
      proc_str = proc_str .. " as `" .. entry.user .. "`"
    end
    local uptime = parsers.format_etime(entry.etime)
    if uptime then
      proc_str = proc_str .. " · up " .. uptime
    end
    lines[#lines + 1] = "- **Process**: " .. proc_str
  end

  if entry.cmdline and entry.cmdline ~= "" then
    lines[#lines + 1] = "- **Command**: " .. md_inline_code(entry.cmdline)
  elseif entry.script and entry.script ~= "" then
    lines[#lines + 1] = "- **Script**: " .. md_inline_code(entry.script)
  end

  if entry.cwd and entry.cwd ~= "" then
    -- Emit the absolute path (not `~`) so coding agent file tools can open it directly.
    local loc = md_inline_code(entry.cwd)
    if entry.git_branch then
      loc = loc .. " (branch " .. md_inline_code(entry.git_branch) .. ")"
    end
    lines[#lines + 1] = "- **Directory**: " .. loc
  end

  if entry.source == "rex" then
    local rex_loc = (entry.session_label or entry.session_id or "") .. " / " .. (entry.window_label or "")
    if entry.block_label and entry.block_label ~= "" then
      rex_loc = rex_loc .. " / " .. entry.block_label
    end
    if entry.is_remote and entry.server_label then
      rex_loc = "[" .. entry.server_label .. "] " .. rex_loc
    end
    lines[#lines + 1] = "- **Rex Pane**: " .. rex_loc .. " (`" .. tostring(entry.block_id) .. "`)"
    if entry.block_id then
      local cap_parts = { "rex" }
      if entry.is_remote and entry.server_label then
        cap_parts[#cap_parts + 1] = "-S " .. shell_quote(entry.server_label)
      end
      cap_parts[#cap_parts + 1] = "capture -s " .. tostring(entry.block_id)
      cap_parts[#cap_parts + 1] = "-b " .. tostring(entry.block_id)
      cap_parts[#cap_parts + 1] = "--trim | tail -n 80"
      lines[#lines + 1] = "- **Live Logs**: " .. md_inline_code(table.concat(cap_parts, " "))
    end
  else
    lines[#lines + 1] = "- **Source**: External local process (outside Rex)"
  end

  if entry.conflict then
    lines[#lines + 1] = "- **Warning**: Multiple local PIDs are listening on port `" .. tostring(entry.port) .. "`"
  end

  if type(tail_lines) == "table" and #tail_lines > 0 then
    local max_ticks = 0
    for i = 1, #tail_lines do
      local n = longest_backtick_run(tail_lines[i])
      if n > max_ticks then
        max_ticks = n
      end
    end
    local fence = string.rep("`", math.max(3, max_ticks + 1))
    lines[#lines + 1] = ""
    lines[#lines + 1] = "#### Recent Pane Output"
    lines[#lines + 1] = fence .. "text"
    for i = 1, #tail_lines do
      lines[#lines + 1] = tail_lines[i]
    end
    lines[#lines + 1] = fence
  end

  return table.concat(lines, "\n") .. "\n"
end

---Close a Rex tunnel block (`com.superlogical.tunnel`).
---@param tunnel table
---@return boolean ok
---@return string? err
function M.close_tunnel(tunnel)
  if not tunnel or not tunnel.session_id or not tunnel.block_id then
    return false, "Invalid tunnel reference."
  end
  local api = server_handle_for(tunnel)
  local _, err = api.call("block.close", {
    session_id = tunnel.session_id,
    block_id = tunnel.block_id,
  })
  if err then
    return false, tostring(err)
  end
  return true, nil
end

return M
