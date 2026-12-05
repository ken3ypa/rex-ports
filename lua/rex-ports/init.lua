local actions = require("rex-ports.actions")
local config = require("rex-ports.config")
local parsers = require("rex-ports.parsers")
local scanner = require("rex-ports.scanner")

local M = {
  config = config,
  parsers = parsers,
  scanner = scanner,
  actions = actions,
}

local MAX_PICK_ITEMS = 2000

local function notify(title, message, icon)
  rex.ui.pick({
    title = title,
    placeholder = "Press Escape or Enter to close",
    items = {
      { id = "ok", title = message, icon = icon or "server" },
    },
  })
end

local function icon_for_entry(entry)
  if entry.category == "database" then
    return "database"
  end
  if entry.is_remote then
    return "globe"
  end
  if entry.is_current_pane then
    return "star"
  end
  if entry.source == "rex" then
    return "server"
  end
  if entry.category == "container" then
    return "package"
  end
  return "gear"
end

local function detail_for_entry(entry)
  local badge = "EXT"
  if entry.is_current_pane then
    badge = "HERE"
  elseif entry.is_current_session then
    badge = "SESSION"
  elseif entry.is_remote then
    badge = "REMOTE"
  elseif entry.source == "rex" then
    badge = "REX"
  end
  if entry.conflict then
    return "CONFLICT · " .. badge
  end
  return badge
end

---Format a single listening port entry as a `rex.ui.pick` row.
---@param entry table
---@param id string
---@return table
function M.format_picker_item(entry, id)
  local title = string.format(":%d  %s", entry.port, entry.service_label or entry.process_name or "unknown")
  if entry.project_name and entry.project_name ~= "" then
    title = title .. "  (" .. entry.project_name .. ")"
  end
  if entry.is_remote and entry.server_label then
    title = title .. "  [" .. entry.server_label .. "]"
  end

  local sub = {}
  if entry.source == "rex" then
    local loc = (entry.session_label or "") .. "/" .. (entry.window_label or "")
    if entry.block_label and entry.block_label ~= "" and entry.block_label ~= entry.window_label then
      loc = loc .. "/" .. entry.block_label
    end
    sub[#sub + 1] = loc
  else
    sub[#sub + 1] = "external"
  end

  if entry.cwd and entry.cwd ~= "" then
    local short = parsers.shorten_path(entry.cwd) or entry.cwd
    if entry.git_branch and entry.git_branch ~= "" then
      short = short .. " (" .. entry.git_branch .. ")"
    end
    sub[#sub + 1] = short
  end

  local addrs = entry.addresses and table.concat(entry.addresses, ",") or (entry.address or "*")
  sub[#sub + 1] = addrs

  if entry.pid then
    sub[#sub + 1] = "pid " .. tostring(entry.pid)
  end

  local uptime = parsers.format_etime(entry.etime)
  if uptime then
    sub[#sub + 1] = uptime
  end

  return {
    id = id,
    title = title,
    subtitle = table.concat(sub, " · "),
    icon = icon_for_entry(entry),
    detail = detail_for_entry(entry),
  }
end

local function inspect_port(ctx, entry, opts)
  while true do
    local items = {}

    if entry.source == "rex" then
      items[#items + 1] = {
        id = "jump",
        title = "Jump to Rex Pane",
        subtitle = (entry.session_label or "") .. " / " .. (entry.window_label or ""),
        icon = "terminal",
        detail = entry.is_remote and entry.server_label or "Focus",
      }
    end

    items[#items + 1] = {
      id = "open",
      title = entry.is_remote and ("Forward & Open " .. entry.url) or ("Open in Browser — " .. entry.url),
      subtitle = entry.is_remote and "Runs `rex forward open` in a split" or "Opens with default browser",
      icon = "globe",
      detail = entry.is_remote and "Forward" or "Open",
    }

    items[#items + 1] = {
      id = "copy_url",
      title = "Copy URL",
      subtitle = entry.url,
      icon = "link",
      detail = "Clipboard",
    }

    items[#items + 1] = {
      id = "copy_md",
      title = "Copy Markdown Summary for AI Agent",
      subtitle = entry.source == "rex" and "Includes port metadata + recent pane output" or "Includes port, PID, command & directory",
      icon = "code",
      detail = "Markdown",
    }

    if entry.source == "rex" then
      items[#items + 1] = {
        id = "copy_logs",
        title = "Copy Recent Pane Output",
        subtitle = "Last 50 lines from the server's terminal pane",
        icon = "document",
        detail = "Logs",
      }
    end

    if entry.cwd and entry.cwd ~= "" and not entry.is_remote then
      items[#items + 1] = {
        id = "open_cwd",
        title = "Open Working Directory in Split",
        subtitle = parsers.shorten_path(entry.cwd) or entry.cwd,
        icon = "folder",
        detail = "Split",
      }
    end

    if entry.source == "rex" then
      items[#items + 1] = {
        id = "ctrl_c",
        title = "Stop Server Gracefully (Send Ctrl+C)",
        subtitle = "Sends SIGINT (\\x03) directly to the Rex pane",
        icon = "clock",
        detail = "SIGINT",
      }
    end

    if not entry.is_remote and entry.pid and not actions.is_protected_process(entry) then
      items[#items + 1] = {
        id = "kill_term",
        title = "Kill Process (SIGTERM)",
        subtitle = string.format("kill -TERM %d (%s)", entry.pid, entry.process_name or "process"),
        icon = "gear",
        detail = "SIGTERM",
      }
      items[#items + 1] = {
        id = "kill_9",
        title = "Force Kill Process (SIGKILL -9)",
        subtitle = string.format("kill -KILL %d (%s)", entry.pid, entry.process_name or "process"),
        icon = "gear",
        detail = "SIGKILL",
      }
    end

    items[#items + 1] = {
      id = "__back__",
      title = "← Back to Listening Ports",
      subtitle = "Or press Escape to go back",
      icon = "server",
      detail = "Esc",
    }

    local header = string.format(":%d — %s", entry.port, entry.service_label or entry.process_name or "unknown")
    local choice, why = rex.ui.pick({
      title = header,
      placeholder = "Choose an action… (Esc to go back)",
      items = items,
    })

    if not choice then
      if why == nil or why == "cancelled" then
        return "back"
      end
      return "done"
    elseif choice == "__back__" then
      return "back"
    elseif choice == "jump" then
      local ok, err = actions.jump_to_pane(entry)
      if not ok then
        notify("Jump Failed", err or "Could not focus pane.")
      end
      return "done"
    elseif choice == "open" then
      local ok, err = actions.open_in_browser(ctx, entry, opts)
      if not ok then
        notify("Open Failed", err or "Could not open URL.")
      end
      return "done"
    elseif choice == "copy_url" then
      local ok = actions.copy_to_clipboard(entry.url)
      if not ok then
        notify("Clipboard Unavailable", "Could not copy URL: " .. entry.url)
      end
      return "done"
    elseif choice == "copy_md" then
      local tail = nil
      if entry.source == "rex" then
        tail = actions.read_pane_tail(entry, 35)
      end
      local md = actions.format_agent_markdown(entry, tail)
      local ok = actions.copy_to_clipboard(md)
      if not ok then
        notify("Clipboard Unavailable", "Could not copy Markdown summary.")
      end
      return "done"
    elseif choice == "copy_logs" then
      local tail, err = actions.read_pane_tail(entry, 50)
      if not tail or #tail == 0 then
        notify("No Output", err or "Pane has no readable output.")
      else
        local ok = actions.copy_to_clipboard(table.concat(tail, "\n") .. "\n")
        if not ok then
          notify("Clipboard Unavailable", "Could not copy pane output.")
        end
        return "done"
      end
    elseif choice == "open_cwd" then
      actions.open_split(ctx, opts, {
        cwd = entry.cwd,
        label = entry.project_name or "shell",
      })
      return "done"
    elseif choice == "ctrl_c" then
      local ok, err = actions.send_ctrl_c(entry)
      if not ok then
        notify("Stop Failed", err or "Could not send Ctrl+C.")
      end
      return "done"
    elseif choice == "kill_term" then
      local ok, alive, err = actions.term_and_check(entry.pid)
      if not ok then
        notify("Kill Failed", err or "Could not terminate process.")
      elseif alive then
        local confirm = rex.ui.pick({
          title = string.format("PID %d (:%d) ignored SIGTERM", entry.pid, entry.port),
          placeholder = "Send SIGKILL (-9) to force stop?",
          items = {
            { id = "sigkill", title = string.format("Force Kill (kill -9 %d)", entry.pid), subtitle = entry.process_name or "process", icon = "gear", detail = "SIGKILL" },
            { id = "cancel", title = "Leave running", icon = "clock" },
          },
        })
        if confirm == "sigkill" then
          local kok, kerr = actions.kill_pid(entry.pid, "KILL")
          if not kok then
            notify("Force Kill Failed", kerr or "Could not kill process.")
          end
        end
      end
      return "done"
    elseif choice == "kill_9" then
      local ok, err = actions.kill_pid(entry.pid, "KILL")
      if not ok then
        notify("Force Kill Failed", err or "Could not kill process.")
      end
      return "done"
    end
  end
end

local function run_ports_list(ctx, opts, scan_opts)
  local show_all = scan_opts and scan_opts.show_all == true
  local current_only = scan_opts and scan_opts.current_only == true

  while true do
    local entries, hidden_count = scanner.scan_all(ctx, opts, {
      show_all = show_all,
      current_only = current_only,
      ports_only = true,
    })

    if #entries == 0 and hidden_count == 0 then
      notify(
        current_only and "Current Project Ports" or "Listening Ports",
        current_only and "No listening TCP ports found in the current project or session."
          or "No listening TCP ports found."
      )
      return
    end

    local items = {}
    local by_id = {}
    local limit = math.min(#entries, MAX_PICK_ITEMS - 2)
    for i = 1, limit do
      local id = "p:" .. tostring(i)
      by_id[id] = entries[i]
      items[#items + 1] = M.format_picker_item(entries[i], id)
    end

    if not current_only and not show_all and hidden_count > 0 then
      items[#items + 1] = {
        id = "__show_all__",
        title = string.format("Show %d hidden system/ignored port%s…", hidden_count, hidden_count == 1 and "" or "s"),
        subtitle = "Include background macOS/OS daemons (ControlCenter, rapportd, etc.)",
        icon = "gear",
        detail = "Filter",
      }
    elseif not current_only and show_all then
      items[#items + 1] = {
        id = "__hide_system__",
        title = "Hide system/ignored ports",
        subtitle = "Return to focused development server view",
        icon = "gear",
        detail = "Filter",
      }
    end

    items[#items + 1] = {
      id = "__refresh__",
      title = "Refresh Listening Ports",
      subtitle = "Rescan Rex sessions and local listeners",
      icon = "clock",
      detail = "Rescan",
    }

    local title = current_only and "Ports: Current Project & Session" or "Listening TCP Ports"
    local choice = rex.ui.pick({
      title = title,
      placeholder = "Filter by port, service, session, project, or branch…",
      items = items,
    })

    if not choice then
      return
    elseif choice == "__show_all__" then
      show_all = true
    elseif choice == "__hide_system__" then
      show_all = false
    elseif choice == "__refresh__" then
      -- loop rescans
    else
      local selected = by_id[choice]
      if selected then
        local nav = inspect_port(ctx, selected, opts)
        if nav ~= "back" then
          return
        end
      end
    end
  end
end

local function stop_entry(entry, force)
  if actions.is_protected_process(entry) then
    return "skipped", "Refusing to terminate Rex process"
  end
  if entry.source == "rex" and entry.is_remote then
    local ok, err = actions.send_ctrl_c(entry)
    if ok then
      return "killed", nil
    end
    return "failed", err or "Could not send Ctrl+C to remote pane."
  end
  if entry.pid then
    if force then
      local ok, err = actions.kill_pid(entry.pid, "KILL")
      return ok and "killed" or "failed", err
    end
    local ok, alive, err = actions.term_and_check(entry.pid)
    if not ok then
      return "failed", err
    end
    if alive then
      return "stubborn", nil
    end
    return "killed", nil
  end
  if entry.source == "rex" then
    local ok, err = actions.send_ctrl_c(entry)
    return ok and "killed" or "failed", err
  end
  return "failed", "No PID or Rex pane associated with this port."
end

local function prompt_force_kill_stubborn(stubborn)
  if #stubborn == 0 then
    return
  end
  local items = {}
  local by_id = {}
  for i = 1, #stubborn do
    local e = stubborn[i]
    local id = "fk:" .. tostring(i)
    by_id[id] = e
    items[#items + 1] = {
      id = id,
      title = string.format("kill -9 %d  (:%d %s)", e.pid, e.port, e.service_label or e.process_name or "process"),
      subtitle = "Still alive after SIGTERM",
      icon = "gear",
      detail = "SIGKILL",
      selected = true,
    }
  end
  local chosen = rex.ui.pick({
    title = string.format("%d process%s ignored SIGTERM — Force Kill?", #stubborn, #stubborn == 1 and "" or "es"),
    placeholder = "Confirm SIGKILL (-9) or press Escape to leave running…",
    multiple = true,
    confirm = "Force Kill (SIGKILL)",
    items = items,
  })
  if type(chosen) ~= "table" then
    return
  end
  for i = 1, #chosen do
    local e = by_id[chosen[i]]
    if e and e.pid then
      actions.kill_pid(e.pid, "KILL")
    end
  end
end

local function kill_entries_interactive(targets, force)
  local stubborn = {}
  local last_err = nil
  local killed = 0
  local skipped = 0
  local seen_pid = {}

  for i = 1, #targets do
    local e = targets[i]
    local dedupe_key = (not e.is_remote and e.pid) and ("pid:" .. tostring(e.pid)) or nil
    if not dedupe_key or not seen_pid[dedupe_key] then
      if dedupe_key then
        seen_pid[dedupe_key] = true
      end
      local status, err = stop_entry(e, force)
      if status == "killed" then
        killed = killed + 1
      elseif status == "stubborn" then
        stubborn[#stubborn + 1] = e
      elseif status == "skipped" then
        skipped = skipped + 1
        last_err = err
      else
        last_err = err
      end
    end
  end

  if #stubborn > 0 then
    prompt_force_kill_stubborn(stubborn)
  elseif killed == 0 and last_err then
    notify(skipped > 0 and "Protected Process" or "Kill Failed", last_err)
  end
end

local function kill_entries_noninteractive(targets, force)
  local result = { killed = {}, stubborn = {}, failed = {}, skipped = {} }
  local seen_pid = {}
  for i = 1, #targets do
    local e = targets[i]
    local dedupe_key = (not e.is_remote and e.pid) and ("pid:" .. tostring(e.pid)) or nil
    if not dedupe_key or not seen_pid[dedupe_key] then
      if dedupe_key then
        seen_pid[dedupe_key] = true
      end
      local status, err = stop_entry(e, force)
      local rec = {
        port = e.port,
        pid = e.pid,
        service = e.service_label or e.process_name,
        source = e.source,
        error = err,
      }
      if status == "killed" then
        result.killed[#result.killed + 1] = rec
      elseif status == "stubborn" then
        result.stubborn[#result.stubborn + 1] = rec
      elseif status == "skipped" then
        result.skipped[#result.skipped + 1] = rec
      else
        result.failed[#result.failed + 1] = rec
      end
    end
  end
  return result
end

local function run_ports_kill(ctx, opts, args)
  local force = args and args.force == true
  if args and (args.port ~= nil or args.pid ~= nil) then
    local all_entries = scanner.scan_all(ctx, opts, { show_all = true, ports_only = true })
    local matches = {}
    for i = 1, #all_entries do
      local e = all_entries[i]
      if not e.is_remote then
        if args.port ~= nil and e.port == args.port then
          matches[#matches + 1] = e
        elseif args.pid ~= nil and e.pid == args.pid then
          matches[#matches + 1] = e
        end
      end
    end
    return kill_entries_noninteractive(matches, force)
  end

  local entries = scanner.scan_all(ctx, opts, { show_all = false, ports_only = true })
  local items = {}
  local by_id = {}
  for i = 1, math.min(#entries, MAX_PICK_ITEMS) do
    local id = "k:" .. tostring(i)
    by_id[id] = entries[i]
    items[#items + 1] = M.format_picker_item(entries[i], id)
  end

  local choice = rex.ui.pick({
    title = "Kill Listening Port",
    placeholder = "Pick a server or type a port number (e.g. 3000) to kill…",
    allow_other = true,
    items = items,
  })

  if not choice then
    return
  end

  if type(choice) == "table" and type(choice.text) == "string" then
    local port_num = tonumber((choice.text:gsub("^:", ""):gsub("%s+", "")))
    if not port_num or port_num < 1 or port_num > 65535 or math.floor(port_num) ~= port_num then
      notify("Invalid Port", "Expected an integer port between 1 and 65535, got: " .. choice.text)
      return
    end
    -- Re-scan including all processes so typing an ignored port still works.
    local all_entries = scanner.scan_all(ctx, opts, { show_all = true, ports_only = true })
    local matches = {}
    for i = 1, #all_entries do
      if all_entries[i].port == port_num and not all_entries[i].is_remote then
        matches[#matches + 1] = all_entries[i]
      end
    end
    if #matches == 0 then
      notify("Port Free", string.format("Nothing is listening locally on port :%d.", port_num))
      return
    end
    kill_entries_interactive(matches, force)
    return
  end

  local selected = by_id[choice]
  if selected then
    kill_entries_interactive({ selected }, force)
  end
end

local function run_ports_kill_multi(ctx, opts, args)
  local force = args and args.force == true
  local entries = scanner.scan_all(ctx, opts, { show_all = false, ports_only = true })
  if #entries == 0 then
    notify("Kill Multiple Ports", "No listening TCP ports found.")
    return
  end

  local items = {}
  local by_id = {}
  for i = 1, math.min(#entries, MAX_PICK_ITEMS) do
    local id = "km:" .. tostring(i)
    by_id[id] = entries[i]
    items[#items + 1] = M.format_picker_item(entries[i], id)
  end

  local chosen = rex.ui.pick({
    title = "Kill Multiple Listening Ports",
    placeholder = "Select ports to stop, then confirm (Cmd+Return)…",
    multiple = true,
    confirm = "Kill Selected",
    items = items,
  })
  if type(chosen) ~= "table" or #chosen == 0 then
    return
  end

  local targets = {}
  for i = 1, #chosen do
    local e = by_id[chosen[i]]
    if e then
      targets[#targets + 1] = e
    end
  end
  if #targets > 0 then
    kill_entries_interactive(targets, force)
  end
end

local function run_ports_open(ctx, opts, args)
  if args and args.port ~= nil then
    local entries = scanner.scan_all(ctx, opts, { show_all = true, ports_only = true })
    for i = 1, #entries do
      if entries[i].port == args.port then
        local ok, err = actions.open_in_browser(ctx, entries[i], opts)
        return { ok = ok, url = entries[i].url, error = err }
      end
    end
    local fallback = { port = args.port, address = "127.0.0.1", is_remote = false }
    fallback.url = parsers.format_url(fallback, opts)
    local ok, err = actions.open_in_browser(ctx, fallback, opts)
    return { ok = ok, url = fallback.url, error = err }
  end

  local entries = scanner.scan_all(ctx, opts, { show_all = false, ports_only = true })
  if #entries == 0 then
    notify("Open Port in Browser", "No listening TCP ports found.")
    return
  end

  local items = {}
  local by_id = {}
  for i = 1, math.min(#entries, MAX_PICK_ITEMS) do
    local id = "o:" .. tostring(i)
    by_id[id] = entries[i]
    items[#items + 1] = M.format_picker_item(entries[i], id)
  end

  local choice = rex.ui.pick({
    title = "Open Port in Browser",
    placeholder = "Pick a port to open in browser (remote ports auto-forward)…",
    items = items,
  })
  if not choice then
    return
  end

  local selected = by_id[choice]
  if selected then
    local ok, err = actions.open_in_browser(ctx, selected, opts)
    if not ok then
      notify("Open Failed", err or "Could not open URL.")
    end
  end
end

local function run_ports_jump(ctx, opts, args)
  local entries = scanner.scan_all(ctx, opts, { rex_only = true, show_all = true, ports_only = true })
  if args and args.port ~= nil then
    for i = 1, #entries do
      if entries[i].port == args.port then
        local ok, err = actions.jump_to_pane(entries[i])
        return { ok = ok, session_id = entries[i].session_id, block_id = entries[i].block_id, error = err }
      end
    end
    return { ok = false, error = string.format("No Rex pane is listening on port :%d", args.port) }
  end

  if #entries == 0 then
    notify("Jump to Server Pane", "No Rex terminal panes are currently listening on TCP ports.")
    return
  end

  local items = {}
  local by_id = {}
  for i = 1, math.min(#entries, MAX_PICK_ITEMS) do
    local id = "j:" .. tostring(i)
    by_id[id] = entries[i]
    items[#items + 1] = M.format_picker_item(entries[i], id)
  end

  local choice = rex.ui.pick({
    title = "Jump to Server Pane",
    placeholder = "Pick a Rex pane running a server…",
    items = items,
  })
  if not choice then
    return
  end

  local selected = by_id[choice]
  if selected then
    local ok, err = actions.jump_to_pane(selected)
    if not ok then
      notify("Jump Failed", err or "Could not focus pane.")
    end
  end
end

local function run_ports_tunnels(ctx, opts)
  while true do
    local _, _, tunnels = scanner.scan_all(ctx, opts, { tunnels_only = true })
    if #tunnels == 0 then
      notify("Active Forwards & Tunnels", "No active Rex tunnel blocks found.")
      return
    end

    local items = {}
    local by_id = {}
    for i = 1, math.min(#tunnels, MAX_PICK_ITEMS) do
      local t = tunnels[i]
      local id = "t:" .. tostring(i)
      by_id[id] = t
      local endpoint = t.target or t.address or t.block_label or t.block_id
      local prefix = t.ssh_agent and "SSH Agent" or ("Tunnel (" .. t.flavor .. ")")
      local title = prefix .. "  " .. tostring(endpoint)
      if t.is_remote and t.server_label then
        title = title .. "  [" .. t.server_label .. "]"
      end
      local sub = {}
      if t.client_address then
        sub[#sub + 1] = "local " .. t.client_address
      end
      if t.client_target then
        sub[#sub + 1] = "-> " .. t.client_target
      end
      sub[#sub + 1] = (t.session_label or "") .. "/" .. (t.window_label or "")
      items[#items + 1] = {
        id = id,
        title = title,
        subtitle = table.concat(sub, " · "),
        icon = "link",
        detail = tostring(t.connections) .. " conn",
      }
    end

    local choice = rex.ui.pick({
      title = "Active Forwards & Tunnels",
      placeholder = "Select a tunnel to inspect or close…",
      items = items,
    })
    if not choice then
      return
    end

    local t = by_id[choice]
    if not t then
      return
    end

    local tunnel_items = {}
    local open_url = nil
    if type(t.client_address) == "string" and t.client_address ~= "" and t.client_address:sub(1, 1) ~= "/" then
      local host, port = parsers.split_host_port(t.client_address)
      if host and port then
        open_url = parsers.format_url({ address = host, port = port }, opts)
        tunnel_items[#tunnel_items + 1] = {
          id = "open",
          title = "Open in Browser — " .. open_url,
          subtitle = "Opens forwarded local address",
          icon = "globe",
          detail = "Open",
        }
      end
    end
    tunnel_items[#tunnel_items + 1] = {
      id = "copy",
      title = "Copy Endpoint",
      subtitle = tostring(t.client_address or t.address or t.target or ""),
      icon = "link",
      detail = "Copy",
    }
    tunnel_items[#tunnel_items + 1] = {
      id = "close",
      title = "Close Forward / Tunnel",
      subtitle = "Calls block.close on " .. t.block_id,
      icon = "gear",
      detail = "Close",
    }
    tunnel_items[#tunnel_items + 1] = {
      id = "__back__",
      title = "← Back to Active Forwards & Tunnels",
      subtitle = "Or press Escape to go back",
      icon = "link",
      detail = "Esc",
    }

    local act, why = rex.ui.pick({
      title = "Tunnel: " .. tostring(t.target or t.address or t.block_id),
      placeholder = "Choose an action… (Esc to go back)",
      items = tunnel_items,
    })
    if not act then
      if why ~= nil and why ~= "cancelled" then
        return
      end
      -- Esc returns to tunnel list
    elseif act == "__back__" then
      -- loop returns to tunnel list
    elseif act == "open" and open_url then
      local ok, err = actions.open_in_browser(ctx, { url = open_url, is_remote = false }, opts)
      if not ok then
        notify("Open Failed", err or "Could not open URL.")
      end
      return
    elseif act == "close" then
      local ok, err = actions.close_tunnel(t)
      if not ok then
        notify("Close Failed", err or "Could not close tunnel.")
      end
      return
    elseif act == "copy" then
      local text = tostring(t.client_address or t.address or t.target or "")
      if text ~= "" then
        actions.copy_to_clipboard(text)
      end
      return
    end
  end
end

---Register all `rex-ports` actions and optional keybindings in Rex.
---@param user_opts? table
function M.setup(user_opts)
  local opts = config.normalize(user_opts)

  rex.action({
    name = "ports_list",
    title = "Ports: List Listening Ports…",
    description = "Browse listening TCP ports across Rex panes, remote hosts, and local processes; jump, open, copy logs, or kill.",
    category = "Ports",
    keywords = "ports port server dev localhost listen kill zombie inspector",
    args = { json = "boolean?", show_all = "boolean?" },
    run = function(ctx, args)
      if args and args.json then
        local entries, hidden = scanner.scan_all(ctx, opts, { show_all = args.show_all == true, ports_only = true })
        return { ports = entries, hidden = hidden }
      end
      run_ports_list(ctx, opts, { show_all = args and args.show_all == true })
    end,
  })

  rex.action({
    name = "ports_kill",
    title = "Ports: Kill Port…",
    description = "Terminate a process holding a listening TCP port (pick from list, type a port number, or pass port= / pid= via `rex do`).",
    category = "Ports",
    keywords = "kill stop free port eaddrinuse zombie terminate",
    args = { port = "integer?", pid = "integer?", force = "boolean?" },
    run = function(ctx, args)
      return run_ports_kill(ctx, opts, args)
    end,
  })

  rex.action({
    name = "ports_kill_multi",
    title = "Ports: Kill Multiple Ports…",
    description = "Multi-select listening TCP ports and terminate them in one batch.",
    category = "Ports",
    keywords = "kill multiple batch stop free ports zombie",
    args = { force = "boolean?" },
    run = function(ctx, args)
      run_ports_kill_multi(ctx, opts, args)
    end,
  })

  rex.action({
    name = "ports_open",
    title = "Ports: Open Port in Browser…",
    description = "Open a listening port in your browser (automatically forwards remote Rex host ports).",
    category = "Ports",
    keywords = "open browser localhost web preview url port",
    args = { port = "integer?" },
    run = function(ctx, args)
      return run_ports_open(ctx, opts, args)
    end,
  })

  rex.action({
    name = "ports_jump",
    title = "Ports: Jump to Server Pane…",
    description = "Focus the Rex session, tab, and pane hosting a listening development server.",
    category = "Ports",
    keywords = "jump focus pane server dev port switch",
    args = { port = "integer?" },
    run = function(ctx, args)
      return run_ports_jump(ctx, opts, args)
    end,
  })

  rex.action({
    name = "ports_current",
    title = "Ports: Current Project / Session Ports…",
    description = "Inspect listening TCP ports scoped to the focused pane, project directory, or session.",
    category = "Ports",
    keywords = "current project session pane local ports",
    run = function(ctx)
      run_ports_list(ctx, opts, { current_only = true })
    end,
  })

  rex.action({
    name = "ports_tunnels",
    title = "Ports: Active Forwards & Tunnels…",
    description = "List and manage active Rex port forwards and tunnel blocks.",
    category = "Ports",
    keywords = "forward tunnel ssh remote port list close",
    run = function(ctx)
      run_ports_tunnels(ctx, opts)
    end,
  })

  if type(opts.keybindings) == "table" then
    for action_name, key_seq in pairs(opts.keybindings) do
      if type(action_name) == "string" and type(key_seq) == "string" and key_seq ~= "" then
        rex.bind(key_seq, action_name)
      end
    end
  end

  return M
end

return M
