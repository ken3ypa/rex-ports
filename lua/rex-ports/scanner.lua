local parsers = require("rex-ports.parsers")

local M = {}

local TERMINAL_CREATOR = "com.superlogical.terminal"
local TUNNEL_CREATOR = "com.superlogical.tunnel"

local function cached_git_branch(cwd, cache)
  if type(cwd) ~= "string" or cwd == "" then
    return nil, nil
  end
  if cache then
    local hit = cache[cwd]
    if hit ~= nil then
      if hit == false then
        return nil, nil
      end
      return hit.branch, hit.root
    end
  end
  local branch, root = parsers.read_git_branch(cwd)
  if cache then
    if branch or root then
      cache[cwd] = { branch = branch, root = root }
    else
      cache[cwd] = false
    end
  end
  return branch, root
end

---Read a truncated `ports` reply via `com.superlogical.terminal.blob_read`.
---@param api table
---@param session_id string
---@param block_id string
---@param blob_id integer
---@return table?
local function read_ports_blob(api, session_id, block_id, blob_id)
  if type(rex.json) ~= "table" or type(rex.json.decode) ~= "function" then
    return nil
  end
  local chunks = {}
  local offset = 0
  for _ = 1, 64 do
    local res, err = api.call(TERMINAL_CREATOR .. ".blob_read", {
      session_id = session_id,
      block_id = block_id,
      args = { id = blob_id, offset = offset },
    })
    if not res or err then
      return nil
    end
    local chunk = res.data or ""
    if chunk ~= "" then
      chunks[#chunks + 1] = chunk
      offset = offset + #chunk
    end
    if res.eof or chunk == "" then
      break
    end
  end
  local full_json = table.concat(chunks)
  if full_json == "" then
    return nil
  end
  local decoded = rex.json.decode(full_json)
  if type(decoded) == "table" then
    return decoded
  end
  return nil
end

---Resolve the focused pane's current working directory (agent-pane aware).
---@return string? cwd
function M.current_pane_cwd()
  local proc = rex.block.call(TERMINAL_CREATOR, "process", {})
  if type(proc) == "table" then
    if type(proc.foreground) == "table" and type(proc.foreground.cwd) == "string" and proc.foreground.cwd ~= "" then
      return proc.foreground.cwd
    end
    if type(proc.child) == "table" and type(proc.child.cwd) == "string" and proc.child.cwd ~= "" then
      return proc.child.cwd
    end
  end
  local res = rex.block.call(TERMINAL_CREATOR, "pwd", {})
  if res then
    local raw = type(res) == "table" and (res.pwd or res.path) or res
    return parsers.normalize_path(raw)
  end
  return nil
end

---Scan one Rex server (local or remote handle) for terminal listening ports and active tunnels.
---@param api table
---@param server_label? string
---@param is_remote boolean
---@param is_active_server boolean
---@param ctx? table
---@param entries table[]
---@param tunnels table[]
---@param scan_opts? table
---@param git_cache? table
local function scan_one_server(api, server_label, is_remote, is_active_server, ctx, entries, tunnels, scan_opts, git_cache)
  if type(api) ~= "table" or type(api.call) ~= "function" then
    return
  end

  local want_ports = not (scan_opts and scan_opts.tunnels_only)
  local want_tunnels = not (scan_opts and scan_opts.ports_only)

  local slist, serr = api.call("session.list", {})
  if not slist or serr or type(slist.sessions) ~= "table" then
    return
  end

  local function collect_tunnel(sid, s_label, wid, w_label, blk)
    local bid = blk.block_id
    if not bid then
      return
    end
    local tinfo = api.call(TUNNEL_CREATOR .. ".info", {
      session_id = sid,
      block_id = bid,
      args = {},
    })
    if type(tinfo) == "table" then
      tunnels[#tunnels + 1] = {
        server_label = server_label,
        is_remote = is_remote,
        is_active_server = is_active_server,
        session_id = sid,
        session_label = s_label,
        window_id = wid,
        window_label = w_label,
        block_id = bid,
        block_label = blk.label or "",
        flavor = tinfo.flavor or "unknown",
        address = tinfo.address,
        target = tinfo.target,
        client_address = tinfo.client_address,
        client_target = tinfo.client_target,
        connections = tinfo.connections or 0,
        ssh_agent = tinfo.ssh_agent == true,
      }
    end
  end

  for si = 1, #slist.sessions do
    local sess = slist.sessions[si]
    local sid = sess.session_id
    local s_label = sess.label or sid
    local is_cur_sess = is_active_server and ctx ~= nil and ctx.session_id == sid
    local seen_blocks = {}

    local view = api.call("session.view", { session_id = sid })
    if type(view) == "table" and type(view.windows) == "table" then
      for wi = 1, #view.windows do
        local win = view.windows[wi]
        local wid = win.window_id
        local w_label = win.label or ("tab " .. tostring(wi))
        if type(win.layers) == "table" then
          for li = 1, #win.layers do
            local layer = win.layers[li]
            if type(layer.blocks) == "table" then
              for bi = 1, #layer.blocks do
                local blk = layer.blocks[bi]
                local bid = blk.block_id
                local creator = blk.creator_name
                if bid then
                  seen_blocks[bid] = true
                end

                if want_ports and creator == TERMINAL_CREATOR and bid then
                  local reply = api.call(TERMINAL_CREATOR .. ".ports", {
                    session_id = sid,
                    block_id = bid,
                    args = {},
                  })
                  if type(reply) == "table" then
                    if reply.truncated and reply.id ~= nil then
                      local full = read_ports_blob(api, sid, bid, reply.id)
                      if full then
                        reply = full
                      end
                    end
                    local proc_by_pid = {}
                    if type(reply.processes) == "table" then
                      for pi = 1, #reply.processes do
                        local p = reply.processes[pi]
                        if p.pid ~= nil then
                          proc_by_pid[p.pid] = p
                        end
                      end
                    end

                    if type(reply.ports) == "table" then
                      for ki = 1, #reply.ports do
                        local pt = reply.ports[ki]
                        if pt.protocol == "tcp" and type(pt.port) == "number" then
                          local pinfo = pt.pid and proc_by_pid[pt.pid] or nil
                          local cwd = pinfo and pinfo.cwd or nil
                          local branch, git_root = nil, nil
                          if not is_remote and cwd then
                            branch, git_root = cached_git_branch(cwd, git_cache)
                          end
                          entries[#entries + 1] = {
                            source = "rex",
                            server_label = server_label,
                            is_remote = is_remote,
                            is_active_server = is_active_server,
                            session_id = sid,
                            session_label = s_label,
                            window_id = wid,
                            window_label = w_label,
                            block_id = bid,
                            block_label = blk.label or "",
                            host_id = blk.host_id,
                            is_current_session = is_cur_sess,
                            is_current_pane = is_cur_sess and ctx ~= nil and ctx.block_id == bid,
                            port = pt.port,
                            address = pt.address or "127.0.0.1",
                            addresses = { pt.address or "127.0.0.1" },
                            protocol = pt.protocol,
                            first_seen_at = pt.first_seen_at,
                            pid = pt.pid,
                            process_name = pinfo and pinfo.name or "",
                            argv0 = pinfo and pinfo.argv0 or nil,
                            script = pinfo and pinfo.script or nil,
                            exec_path = pinfo and pinfo.path or nil,
                            cwd = cwd,
                            project_name = parsers.project_label(cwd, git_root),
                            git_branch = branch,
                            user = pinfo and pinfo.user or nil,
                          }
                        end
                      end
                    end
                  end
                elseif want_tunnels and creator == TUNNEL_CREATOR and bid then
                  collect_tunnel(sid, s_label, wid, w_label, blk)
                end
              end
            end
          end
        end
      end
    end

    -- Tunnels created by `rex forward` are commonly detached blocks not present in `session.view`.
    if want_tunnels then
      local blist = api.call("session.list_blocks", { session_id = sid })
      if type(blist) == "table" and type(blist.blocks) == "table" then
        for bi = 1, #blist.blocks do
          local blk = blist.blocks[bi]
          if blk.creator_name == TUNNEL_CREATOR and blk.block_id and not seen_blocks[blk.block_id] then
            seen_blocks[blk.block_id] = true
            collect_tunnel(sid, s_label, blk.window_id, blk.placement or "detached", blk)
          end
        end
      end
    end
  end
end

---Scan local OS listening TCP ports via `lsof` (macOS/Linux) with `ss` fallback (Linux).
---@param opts table
---@param git_cache? table
---@return table[]
function M.scan_local_os(opts, git_cache)
  if opts and opts.include_external == false then
    return {}
  end

  local raw_entries = nil
  local lsof_bin = nil

  -- Try both `lsof` and `/usr/sbin/lsof` (macOS launchd environments can omit `/usr/sbin` from PATH).
  for _, candidate in ipairs({ "lsof", "/usr/sbin/lsof" }) do
    local res = rex.exec({ candidate, "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcnTu" }, { timeout = 3 })
    if res and res.stdout and res.stdout ~= "" then
      raw_entries = parsers.parse_lsof_listeners(res.stdout)
      lsof_bin = candidate
      break
    end
  end

  if not raw_entries then
    local ss_res = rex.exec({ "ss", "-tlnpH" }, { timeout = 3 })
    if ss_res and ss_res.ok and ss_res.stdout and ss_res.stdout ~= "" then
      raw_entries = parsers.parse_ss_listeners(ss_res.stdout)
    end
  end

  if not raw_entries or #raw_entries == 0 then
    return {}
  end

  -- Collect unique PIDs for batched `ps` and `cwd` enrichment.
  local pid_list = {}
  local pid_seen = {}
  for i = 1, #raw_entries do
    local pid = raw_entries[i].pid
    if pid and not pid_seen[pid] then
      pid_seen[pid] = true
      pid_list[#pid_list + 1] = tostring(pid)
    end
  end

  local ps_by_pid = {}
  local cwd_by_pid = {}
  if #pid_list > 0 then
    local pid_csv = table.concat(pid_list, ",")
    local ps_res = rex.exec({ "ps", "-ww", "-o", "pid=,user=,etime=,args=", "-p", pid_csv }, { timeout = 2 })
    if ps_res and ps_res.ok and ps_res.stdout then
      ps_by_pid = parsers.parse_ps_output(ps_res.stdout)
    end
    if lsof_bin then
      local cwd_res = rex.exec({ lsof_bin, "-a", "-d", "cwd", "-F", "pn", "-p", pid_csv }, { timeout = 2 })
      if cwd_res and cwd_res.stdout and cwd_res.stdout ~= "" then
        cwd_by_pid = parsers.parse_lsof_cwds(cwd_res.stdout)
      end
    end
  end

  local out = {}
  for i = 1, #raw_entries do
    local r = raw_entries[i]
    local pinfo = r.pid and ps_by_pid[r.pid] or nil
    local cwd = r.pid and cwd_by_pid[r.pid] or nil
    local branch, git_root = nil, nil
    if cwd then
      branch, git_root = cached_git_branch(cwd, git_cache)
    end
    local proc_name = (pinfo and pinfo.comm ~= "" and pinfo.comm) or r.process_name or ""
    if r.process_name and #r.process_name > #proc_name and not proc_name:find(" ", 1, true) then
      proc_name = r.process_name
    end
    out[#out + 1] = {
      source = "external",
      is_remote = false,
      port = r.port,
      address = r.address,
      addresses = { r.address },
      protocol = r.protocol or "tcp",
      pid = r.pid,
      process_name = proc_name,
      lsof_name = r.process_name,
      cmdline = pinfo and pinfo.args or nil,
      etime = pinfo and pinfo.etime or nil,
      user = pinfo and pinfo.user or nil,
      cwd = cwd,
      project_name = parsers.project_label(cwd, git_root),
      git_branch = branch,
    }
  end

  return out
end

local function add_address(list, addr)
  if not addr or addr == "" then
    return
  end
  for i = 1, #list do
    if list[i] == addr then
      return
    end
  end
  list[#list + 1] = addr
end

local function is_ignored_external(entry, opts)
  if entry.source ~= "external" then
    return false
  end
  if opts._ignored_ports and opts._ignored_ports[entry.port] then
    return true
  end
  if opts._ignored_procs then
    local pname = (entry.process_name or ""):lower()
    if pname ~= "" and opts._ignored_procs[pname] then
      return true
    end
    local lname = (entry.lsof_name or ""):lower()
    if lname ~= "" and opts._ignored_procs[lname] then
      return true
    end
  end
  if type(entry.cmdline) == "string" then
    if entry.cmdline:sub(1, 16) == "/System/Library/" or entry.cmdline:sub(1, 13) == "/usr/libexec/" then
      return true
    end
  end
  return false
end

local function is_in_project(entry_cwd, active_cwd)
  if type(entry_cwd) ~= "string" or type(active_cwd) ~= "string" then
    return false
  end
  if entry_cwd == "" or active_cwd == "" then
    return false
  end
  local a = active_cwd:gsub("/+$", "")
  local e = entry_cwd:gsub("/+$", "")
  if e == a then
    return true
  end
  if e:sub(1, #a + 1) == a .. "/" then
    return true
  end
  if a:sub(1, #e + 1) == e .. "/" then
    return true
  end
  return false
end

local function compute_rank(entry)
  if entry.is_current_pane then
    return 1
  end
  if entry.source == "rex" and entry.in_current_project then
    return 2
  end
  if entry.is_current_session then
    return 3
  end
  if entry.source == "rex" and not entry.is_remote then
    return 4
  end
  if entry.source == "rex" and entry.is_remote then
    return 5
  end
  if entry.in_current_project then
    return 6
  end
  if entry.category == "web" or entry.category == "proxy" then
    return 7
  end
  if entry.category == "database" or entry.category == "container" then
    return 8
  end
  return 9
end

---Merge Rex-native entries and OS entries, deduplicate dual-stack bindings, detect conflicts, filter, and sort.
---@param rex_entries table[]
---@param os_entries table[]
---@param opts table
---@param active_cwd? string
---@param show_all? boolean
---@param active_server_label? string
---@return table[] visible
---@return integer hidden_count
function M.merge_and_rank(rex_entries, os_entries, opts, active_cwd, show_all, active_server_label)
  local merged = {}
  local by_key = {}
  local local_rex_by_port_pid = {}
  local active_is_remote = type(active_server_label) == "string" and active_server_label ~= ""

  -- 1. Add Rex entries (dedupe dual-stack IPv4/IPv6 for the same block+pid+port).
  for i = 1, #rex_entries do
    local e = rex_entries[i]
    local key = table.concat({
      "rex",
      tostring(e.server_label or "local"),
      tostring(e.block_id or ""),
      tostring(e.pid or "nopid"),
      tostring(e.port),
    }, "|")
    local existing = by_key[key]
    if existing then
      add_address(existing.addresses, e.address)
    else
      local copy = {}
      for k, v in pairs(e) do
        copy[k] = v
      end
      copy.addresses = { e.address }
      by_key[key] = copy
      merged[#merged + 1] = copy
      if not e.is_remote and e.pid then
        local_rex_by_port_pid[tostring(e.port) .. ":" .. tostring(e.pid)] = copy
      end
    end
  end

  -- 2. Merge OS entries into matching local Rex entries, or add as external listeners.
  for i = 1, #os_entries do
    local e = os_entries[i]
    local match = e.pid and local_rex_by_port_pid[tostring(e.port) .. ":" .. tostring(e.pid)] or nil
    if match then
      add_address(match.addresses, e.address)
      if not match.cmdline and e.cmdline then
        match.cmdline = e.cmdline
      end
      if not match.etime and e.etime then
        match.etime = e.etime
      end
      if not match.cwd and e.cwd then
        match.cwd = e.cwd
        match.project_name = e.project_name
        match.git_branch = e.git_branch
      end
    else
      local key = table.concat({
        "ext",
        tostring(e.pid or "nopid"),
        tostring(e.port),
      }, "|")
      local existing = by_key[key]
      if existing then
        add_address(existing.addresses, e.address)
      else
        local copy = {}
        for k, v in pairs(e) do
          copy[k] = v
        end
        copy.addresses = { e.address }
        by_key[key] = copy
        merged[#merged + 1] = copy
      end
    end
  end

  -- 3. Infer service labels, URLs, and detect port conflicts across distinct local PIDs.
  local local_pids_by_port = {}
  for i = 1, #merged do
    local e = merged[i]
    local label, category = parsers.infer_service(e)
    e.service_label = label
    e.category = category
    e.url = parsers.format_url(e, opts)
    local same_machine = (active_is_remote and e.is_remote and e.server_label == active_server_label)
      or ((not active_is_remote) and (not e.is_remote))
    e.in_current_project = same_machine and is_in_project(e.cwd, active_cwd) or false
    if not e.is_remote and e.pid then
      local pset = local_pids_by_port[e.port]
      if not pset then
        pset = {}
        local_pids_by_port[e.port] = pset
      end
      pset[e.pid] = true
    end
  end

  local conflict_ports = {}
  for port, pset in pairs(local_pids_by_port) do
    local count = 0
    for _ in pairs(pset) do
      count = count + 1
    end
    if count > 1 then
      conflict_ports[port] = true
    end
  end

  -- 4. Filter system daemons unless `show_all` or `opts.include_system` is enabled.
  local include_system = show_all == true or (opts and opts.include_system == true)
  local visible = {}
  local hidden_count = 0
  for i = 1, #merged do
    local e = merged[i]
    if not e.is_remote and conflict_ports[e.port] then
      e.conflict = true
    end
    if not include_system and is_ignored_external(e, opts) then
      hidden_count = hidden_count + 1
    else
      e._rank = compute_rank(e)
      visible[#visible + 1] = e
    end
  end

  table.sort(visible, function(a, b)
    if a._rank ~= b._rank then
      return a._rank < b._rank
    end
    if a.port ~= b.port then
      return a.port < b.port
    end
    local sa = (a.server_label or "") .. (a.session_label or "") .. (a.service_label or "")
    local sb = (b.server_label or "") .. (b.session_label or "") .. (b.service_label or "")
    if sa ~= sb then
      return sa < sb
    end
    return (a.pid or 0) < (b.pid or 0)
  end)

  return visible, hidden_count
end

---Run a full scan across active server, configured remote servers, and local OS listeners.
---@param ctx? table
---@param opts table
---@param scan_opts? { show_all?: boolean, rex_only?: boolean, current_only?: boolean, ports_only?: boolean, tunnels_only?: boolean }
---@return table[] entries
---@return integer hidden_count
---@return table[] tunnels
function M.scan_all(ctx, opts, scan_opts)
  scan_opts = scan_opts or {}
  local rex_entries = {}
  local tunnels = {}
  local git_cache = {}

  -- Active server (where this action's session lives).
  -- Per Rex Lua API docs, `ctx.server` is set only when the session lives on a different (remote) server.
  local active_server_label = (ctx and type(ctx.server) == "string" and ctx.server ~= "") and ctx.server or nil
  local active_is_remote = active_server_label ~= nil
  scan_one_server(rex, active_server_label, active_is_remote, true, ctx, rex_entries, tunnels, scan_opts, git_cache)

  -- Remote configured servers, if enabled.
  if opts.include_remote_servers ~= false and type(rex.servers) == "function" and type(rex.server) == "function" then
    local labels = rex.servers()
    if type(labels) == "table" then
      for i = 1, #labels do
        local label = labels[i]
        if label and label ~= active_server_label then
          local ok, handle = pcall(rex.server, label)
          if ok and type(handle) == "table" then
            scan_one_server(handle, label, true, false, ctx, rex_entries, tunnels, scan_opts, git_cache)
          end
        end
      end
    end
  end

  if scan_opts.tunnels_only then
    return {}, 0, tunnels
  end

  local os_entries = {}
  if not scan_opts.rex_only then
    os_entries = M.scan_local_os(opts, git_cache)
  end

  local active_cwd = M.current_pane_cwd()
  local entries, hidden_count = M.merge_and_rank(
    rex_entries,
    os_entries,
    opts,
    active_cwd,
    scan_opts.show_all,
    active_server_label
  )

  if scan_opts.current_only then
    local filtered = {}
    for i = 1, #entries do
      local e = entries[i]
      if e.is_current_pane or e.in_current_project or e.is_current_session then
        filtered[#filtered + 1] = e
      end
    end
    return filtered, 0, tunnels
  end

  return entries, hidden_count, tunnels
end

return M
