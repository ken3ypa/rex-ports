local M = {}

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

M.trim = trim

---Unescape `\xHH` hex sequences that `lsof -F c` emits (e.g. `Control\x20Center`).
---@param s string
---@return string
function M.unescape_lsof(s)
  if type(s) ~= "string" then
    return ""
  end
  return (s:gsub("\\x(%x%x)", function(hex)
    return string.char(tonumber(hex, 16))
  end))
end

---Split an endpoint string like `127.0.0.1:3000`, `[::1]:5173`, `*:8080`, or `::ffff:127.0.0.1:3000`.
---@param raw string
---@return string? address
---@return integer? port
function M.split_host_port(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, nil
  end
  -- Ignore arrows if an established connection slipped through (e.g. `a->b`).
  if raw:find("->", 1, true) then
    return nil, nil
  end
  local host, port_str = raw:match("^(.+):(%d+)$")
  if not host or not port_str then
    return nil, nil
  end
  local port = tonumber(port_str)
  if not port or port < 0 or port > 65535 then
    return nil, nil
  end
  -- Strip IPv6 brackets `[::1]` -> `::1`.
  local unbracketed = host:match("^%[(.*)%]$")
  if unbracketed then
    host = unbracketed
  end
  -- Normalize IPv4-mapped IPv6 `::ffff:127.0.0.1` -> `127.0.0.1`.
  local mapped = host:match("^::[fF][fF][fF][fF]:(%d+%.%d+%.%d+%.%d+)$")
  if mapped then
    host = mapped
  end
  return host, port
end

---Parse `lsof -nP -iTCP -sTCP:LISTEN -F pcnTu` output into listener entries.
---@param text string
---@return table[]
function M.parse_lsof_listeners(text)
  local results = {}
  if type(text) ~= "string" or text == "" then
    return results
  end

  local seen = {}
  local cur_pid = nil
  local cur_cmd = nil
  local cur_uid = nil
  local cur_addr = nil
  local cur_port = nil

  local function flush_socket(is_listen)
    if is_listen and cur_pid and cur_port then
      local addr = cur_addr or "*"
      local key = tostring(cur_pid) .. ":" .. tostring(cur_port) .. ":" .. addr
      if not seen[key] then
        seen[key] = true
        results[#results + 1] = {
          pid = cur_pid,
          process_name = cur_cmd or "",
          uid = cur_uid,
          address = addr,
          port = cur_port,
          protocol = "tcp",
        }
      end
    end
    cur_addr = nil
    cur_port = nil
  end

  for line in (text .. "\n"):gmatch("([^\r\n]*)\r?\n") do
    if line ~= "" then
      local tag = line:sub(1, 1)
      local val = line:sub(2)
      if tag == "p" then
        cur_addr = nil
        cur_port = nil
        cur_pid = tonumber(val)
        cur_cmd = nil
        cur_uid = nil
      elseif tag == "c" then
        cur_cmd = M.unescape_lsof(val)
      elseif tag == "u" then
        cur_uid = tonumber(val)
      elseif tag == "f" then
        cur_addr = nil
        cur_port = nil
      elseif tag == "n" then
        local addr, port = M.split_host_port(val)
        cur_addr = addr
        cur_port = port
      elseif tag == "T" then
        local state = val:match("^ST=(.+)$")
        if state then
          flush_socket(state == "LISTEN")
        end
      end
    end
  end

  return results
end

---Parse `lsof -a -d cwd -F pn -p <pids>` output into `{ [pid] = cwd }`.
---@param text string
---@return table<integer, string>
function M.parse_lsof_cwds(text)
  local cwds = {}
  if type(text) ~= "string" or text == "" then
    return cwds
  end
  local cur_pid = nil
  for line in (text .. "\n"):gmatch("([^\r\n]*)\r?\n") do
    if line ~= "" then
      local tag = line:sub(1, 1)
      local val = line:sub(2)
      if tag == "p" then
        cur_pid = tonumber(val)
      elseif tag == "n" and cur_pid and val ~= "" then
        cwds[cur_pid] = val
      end
    end
  end
  return cwds
end

---Parse `ss -tlnpH` (Linux) output into listener entries.
---@param text string
---@return table[]
function M.parse_ss_listeners(text)
  local results = {}
  if type(text) ~= "string" or text == "" then
    return results
  end
  local seen = {}

  for line in (text .. "\n"):gmatch("([^\r\n]*)\r?\n") do
    local s = trim(line)
    if s ~= "" then
      -- Example: LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:(("node",pid=12345,fd=21))
      local state, local_addr = s:match("^(%S+)%s+%d+%s+%d+%s+(%S+)")
      if state == "LISTEN" and local_addr then
        local addr, port = M.split_host_port(local_addr)
        if addr and port then
          local matched_user = false
          for proc_name, pid_str in s:gmatch('%("([^"]+)",pid=(%d+)') do
            local pid = tonumber(pid_str)
            if pid then
              matched_user = true
              local key = tostring(pid) .. ":" .. tostring(port) .. ":" .. addr
              if not seen[key] then
                seen[key] = true
                results[#results + 1] = {
                  pid = pid,
                  process_name = proc_name,
                  address = addr,
                  port = port,
                  protocol = "tcp",
                }
              end
            end
          end
          if not matched_user then
            local key = "0:" .. tostring(port) .. ":" .. addr
            if not seen[key] then
              seen[key] = true
              results[#results + 1] = {
                pid = nil,
                process_name = "",
                address = addr,
                port = port,
                protocol = "tcp",
              }
            end
          end
        end
      end
    end
  end

  return results
end

---Extract an executable basename from a full `ps` args string, handling macOS `.app/Contents/MacOS/...` paths with spaces.
---@param args string
---@return string
function M.extract_exec_name(args)
  if type(args) ~= "string" or args == "" then
    return ""
  end
  local app_name, after_macos = args:match("([^/]+)%.app/Contents/MacOS/(.+)$")
  if app_name and after_macos and after_macos ~= "" then
    -- If the binary matches the `.app` bundle name (including spaces like `Google Chrome` or `Adobe CEF Helper`),
    -- prefer the exact bundle name so trailing non-flag script args (e.g. `Python server.py`) are not swallowed.
    local boundary = after_macos:sub(#app_name + 1, #app_name + 1)
    if after_macos:sub(1, #app_name) == app_name and (boundary == "" or boundary:match("%s")) then
      return app_name
    end
    local first_bin = after_macos:match("^([^%s/]+)")
    if first_bin and first_bin ~= "" then
      return first_bin
    end
  end
  local first = args:match("^(%S+)") or args
  return first:match("([^/]+)$") or first
end

---Format POSIX `ps` `etime` strings (e.g. `00:15`, `05:23`, `02:15:00`, `3-04:12:00`) into compact labels (`15s`, `5m`, `2h15m`, `3d4h`).
---@param raw? string
---@return string?
function M.format_etime(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local s = trim(raw)
  local days, hh, mm, ss = s:match("^(%d+)%-(%d+):(%d+):(%d+)$")
  if days then
    local d, h, m = tonumber(days), tonumber(hh), tonumber(mm)
    if h > 0 then
      return string.format("%dd%dh", d, h)
    end
    if m > 0 then
      return string.format("%dd%dm", d, m)
    end
    return string.format("%dd", d)
  end
  hh, mm, ss = s:match("^(%d+):(%d+):(%d+)$")
  if hh then
    local h, m = tonumber(hh), tonumber(mm)
    if h > 0 then
      return m > 0 and string.format("%dh%dm", h, m) or string.format("%dh", h)
    end
    return string.format("%dm", m)
  end
  mm, ss = s:match("^(%d+):(%d+)$")
  if mm then
    local m, sec = tonumber(mm), tonumber(ss)
    if m > 0 then
      return string.format("%dm", m)
    end
    return string.format("%ds", sec)
  end
  return s
end

---Parse `ps -ww -o pid=,user=,etime=,args= -p <pids>` output into `{ [pid] = info }`.
---@param text string
---@return table<integer, { pid: integer, user: string, etime?: string, comm: string, args: string }>
function M.parse_ps_output(text)
  local out = {}
  if type(text) ~= "string" or text == "" then
    return out
  end
  for line in (text .. "\n"):gmatch("([^\r\n]*)\r?\n") do
    local pid_str, user, etime, args = line:match("^%s*(%d+)%s+(%S+)%s+(%d[%d:%-]*)%s+(.+)$")
    if not pid_str then
      -- Fallback for legacy 3-column output without etime.
      pid_str, user, args = line:match("^%s*(%d+)%s+(%S+)%s+(.+)$")
      etime = nil
    end
    local pid = tonumber(pid_str)
    if pid and args then
      local cleaned = trim(args)
      out[pid] = {
        pid = pid,
        user = user,
        etime = etime,
        comm = M.extract_exec_name(cleaned),
        args = cleaned,
      }
    end
  end
  return out
end

---Normalize file:// URLs if present.
---@param raw? string
---@return string?
function M.normalize_path(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local path = raw:match("^file://[^/]*(/.*)$")
  if path then
    path = path:gsub("%%(%x%x)", function(hex)
      return string.char(tonumber(hex, 16))
    end)
    return path
  end
  return raw
end

---Replace leading HOME directory with `~`.
---@param path? string
---@param home? string
---@return string?
function M.shorten_path(path, home)
  if type(path) ~= "string" or path == "" then
    return nil
  end
  local h = home or os.getenv("HOME")
  if type(h) == "string" and h ~= "" then
    h = h:gsub("/+$", "")
    if path == h then
      return "~"
    end
    if path:sub(1, #h + 1) == h .. "/" then
      return "~" .. path:sub(#h + 1)
    end
  end
  return path
end

---Extract the basename of a directory path.
---@param path? string
---@return string?
function M.basename(path)
  if type(path) ~= "string" or path == "" then
    return nil
  end
  local clean = path:gsub("/+$", "")
  if clean == "" then
    return "/"
  end
  return clean:match("([^/]+)$") or clean
end

---Return a meaningful project display name for a cwd/git_root, omitting `/` and `$HOME`.
---@param cwd? string
---@param git_root? string
---@param home? string
---@return string?
function M.project_label(cwd, git_root, home)
  local target = git_root or cwd
  if type(target) ~= "string" or target == "" then
    return nil
  end
  local clean = target:gsub("/+$", "")
  if clean == "" or clean == "/" or clean == "/tmp" or clean == "/private/tmp" then
    return nil
  end
  local h = home or os.getenv("HOME")
  if type(h) == "string" and h ~= "" and clean == h:gsub("/+$", "") then
    return nil
  end
  return M.basename(clean)
end

local function read_first_line(path)
  local f = io.open(path, "r")
  if not f then
    return nil
  end
  local line = f:read("*l")
  f:close()
  return line
end

---Zero-boot Git branch detector by walking up `.git/HEAD` (supports linked Git worktrees).
---@param start_dir? string
---@return string? branch
---@return string? git_root
function M.read_git_branch(start_dir)
  if type(start_dir) ~= "string" or start_dir == "" then
    return nil, nil
  end
  local dir = start_dir:gsub("/+$", "")
  if dir == "" then
    return nil, nil
  end

  for _ = 1, 20 do
    local head_path = dir .. "/.git/HEAD"
    local head = read_first_line(head_path)
    if not head then
      -- Linked git worktree: `.git` is a file containing `gitdir: /path/to/gitdir`.
      local dotgit = read_first_line(dir .. "/.git")
      if dotgit then
        local gitdir = dotgit:match("^gitdir:%s*(.+)$")
        if gitdir then
          gitdir = trim(gitdir)
          if gitdir:sub(1, 1) ~= "/" then
            gitdir = dir .. "/" .. gitdir
          end
          head = read_first_line(gitdir .. "/HEAD")
        end
      end
    end

    if head then
      local ref = head:match("^ref:%s*refs/heads/(.+)$")
      if ref then
        return trim(ref), dir
      end
      local sha = head:match("^([0-9a-fA-F]+)$")
      if sha then
        return sha:sub(1, 7), dir
      end
      return nil, dir
    end

    local parent = dir:match("^(.+)/[^/]+$")
    if not parent or parent == dir then
      break
    end
    dir = parent
  end

  return nil, nil
end

local SERVICE_PATTERNS = {
  { pattern = "next%-server", label = "Next.js", category = "web" },
  { pattern = "/next[%s/$]", label = "Next.js", category = "web" },
  { pattern = "next dev", label = "Next.js", category = "web" },
  { pattern = "vite", label = "Vite", category = "web" },
  { pattern = "nuxt", label = "Nuxt", category = "web" },
  { pattern = "astro", label = "Astro", category = "web" },
  { pattern = "remix", label = "Remix", category = "web" },
  { pattern = "storybook", label = "Storybook", category = "web" },
  { pattern = "webpack", label = "Webpack", category = "web" },
  { pattern = "esbuild", label = "esbuild", category = "web" },
  { pattern = "wrangler", label = "Wrangler", category = "web" },
  { pattern = "workerd", label = "Cloudflare workerd", category = "web" },
  { pattern = "miniflare", label = "Miniflare", category = "web" },
  { pattern = "puma", label = "Rails (Puma)", category = "web" },
  { pattern = "bin/rails", label = "Rails", category = "web" },
  { pattern = "rails s", label = "Rails", category = "web" },
  { pattern = "uvicorn", label = "Uvicorn", category = "web" },
  { pattern = "gunicorn", label = "Gunicorn", category = "web" },
  { pattern = "manage%.py%s+runserver", label = "Django", category = "web" },
  { pattern = "flask", label = "Flask", category = "web" },
  { pattern = "streamlit", label = "Streamlit", category = "web" },
  { pattern = "jupyter", label = "Jupyter", category = "web" },
  { pattern = "artisan%s+serve", label = "Laravel", category = "web" },
  { pattern = "hugo%s+server", label = "Hugo", category = "web" },
  { pattern = "caddy", label = "Caddy", category = "proxy" },
  { pattern = "nginx", label = "Nginx", category = "proxy" },
  { pattern = "traefik", label = "Traefik", category = "proxy" },
  { pattern = "postgres", label = "PostgreSQL", category = "database" },
  { pattern = "postmaster", label = "PostgreSQL", category = "database" },
  { pattern = "mysqld", label = "MySQL", category = "database" },
  { pattern = "mariadbd", label = "MariaDB", category = "database" },
  { pattern = "redis%-server", label = "Redis", category = "database" },
  { pattern = "valkey%-server", label = "Valkey", category = "database" },
  { pattern = "mongod", label = "MongoDB", category = "database" },
  { pattern = "clickhouse", label = "ClickHouse", category = "database" },
  { pattern = "memcached", label = "Memcached", category = "database" },
  { pattern = "mailpit", label = "Mailpit", category = "web" },
  { pattern = "mailhog", label = "MailHog", category = "web" },
  { pattern = "minio", label = "MinIO", category = "web" },
  { pattern = "docker%-proxy", label = "Docker", category = "container" },
  { pattern = "com%.docker%.backend", label = "Docker", category = "container" },
  { pattern = "orbstack", label = "OrbStack", category = "container" },
  { pattern = "limactl", label = "Lima", category = "container" },
  { pattern = "kubectl", label = "kubectl port-forward", category = "proxy" },
  { pattern = "^ssh:", label = "SSH tunnel", category = "proxy" },
}

local DATABASE_PORTS = {
  [5432] = "PostgreSQL",
  [3306] = "MySQL",
  [6379] = "Redis",
  [27017] = "MongoDB",
  [11211] = "Memcached",
  [9000] = nil,
}

---Infer human-friendly label and category for a listening port entry.
---@param entry table
---@return string label
---@return string category
function M.infer_service(entry)
  local parts = {}
  if type(entry.script) == "string" and entry.script ~= "" then
    parts[#parts + 1] = entry.script
  end
  if type(entry.cmdline) == "string" and entry.cmdline ~= "" then
    parts[#parts + 1] = entry.cmdline
  end
  if type(entry.argv0) == "string" and entry.argv0 ~= "" then
    parts[#parts + 1] = entry.argv0
  end
  if type(entry.process_name) == "string" and entry.process_name ~= "" then
    parts[#parts + 1] = entry.process_name
  end
  local hay = table.concat(parts, " "):lower()

  for i = 1, #SERVICE_PATTERNS do
    local rule = SERVICE_PATTERNS[i]
    if hay:find(rule.pattern) then
      return rule.label, rule.category
    end
  end

  if entry.port and DATABASE_PORTS[entry.port] and hay == "" then
    return DATABASE_PORTS[entry.port], "database"
  end

  -- Follow Rex's own recommendation: script -> argv0 -> name.
  if type(entry.script) == "string" and entry.script ~= "" then
    local base = M.basename(entry.script)
    if base and base ~= "" then
      if entry.process_name and entry.process_name ~= "" and entry.process_name ~= base then
        return entry.process_name .. " (" .. base .. ")", "runtime"
      end
      return base, "runtime"
    end
  end
  if type(entry.process_name) == "string" and entry.process_name ~= "" then
    return entry.process_name, "runtime"
  end
  if type(entry.argv0) == "string" and entry.argv0 ~= "" then
    local base = M.basename(entry.argv0)
    if base and base ~= "" then
      return base, "runtime"
    end
  end
  return "unknown", "runtime"
end

---Determine whether an entry is suitable to open as an HTTP(S) URL.
---@param entry table
---@param opts? table
---@return string url
function M.format_url(entry, opts)
  local port = entry.port
  local scheme = nil
  if opts and type(opts.schemes) == "table" and opts.schemes[port] then
    scheme = opts.schemes[port]
  elseif port == 443 or port == 8443 or port == 4443 then
    scheme = "https"
  else
    scheme = "http"
  end

  local localhost = (opts and opts.localhost) or "localhost"
  local addr = entry.address or ""
  local host = localhost
  if addr ~= "" and addr ~= "*" and addr ~= "0.0.0.0" and addr ~= "::" and addr ~= "127.0.0.1" and addr ~= "::1" then
    if addr:find(":", 1, true) then
      host = "[" .. addr .. "]"
    else
      host = addr
    end
  end

  return string.format("%s://%s:%d", scheme, host, port)
end

return M
