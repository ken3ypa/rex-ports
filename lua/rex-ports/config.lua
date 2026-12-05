local M = {}

---Common desktop/OS background daemons hidden by default when scanning local OS ports.
---Users can override or toggle them in the picker at any time.
M.DEFAULT_IGNORED_PROCESSES = {
  rapportd = true,
  ControlCenter = true,
  ControlCe = true,
  AirPlayXPCHelper = true,
  AirPlayXP = true,
  mDNSResponder = true,
  sharingd = true,
  identityservicesd = true,
  remotepairingd = true,
  ARDAgent = true,
  cupsd = true,
  Spotify = true,
  ["Adobe CEF Helper"] = true,
  ["OneDrive"] = true,
  ["Dropbox"] = true,
  ["SynologyDrive"] = true,
  ["raycast"] = true,
  ["Raycast"] = true,
  ["Rex"] = true,
  ["rex"] = true,
  ["rex-server"] = true,
}

M.DEFAULTS = {
  -- Also scan local OS listeners outside Rex panes via `lsof` / `ss`.
  include_external = true,
  -- Scan configured remote Rex hosts (`rex.servers()`) in addition to the active server.
  include_remote_servers = true,
  -- Show OS background daemons (ControlCenter, rapportd, etc.) in the default view.
  include_system = false,
  -- Optional list of extra process names to hide when `include_system` is false.
  ignore_processes = {},
  -- Optional list of ports (numbers) to always hide unless showing all ports.
  ignore_ports = {},
  -- Optional URL scheme overrides by port number (e.g. { [8443] = "https" }).
  schemes = {},
  -- Preferred host string when opening/copying wildcard-bound ports (0.0.0.0 / :: / *).
  localhost = "localhost",
  -- Split orientation for `rex forward open` or shell splits ("horizontal" or "vertical").
  split_direction = "horizontal",
  -- Login shell used for splits (defaults to $SHELL or /bin/zsh).
  shell = nil,
  -- Shell flags passed before `-c` command string (defaults to { "-lc" }).
  shell_args = nil,
  -- Path or name of `rex` CLI binary used for `rex forward open` splits.
  rex_bin = nil,
  -- Optional keybindings map: { [action_name] = "<rex key sequence>" }
  keybindings = {},
}

---@param user_opts? table
---@return table
function M.normalize(user_opts)
  local opts = {}
  for k, v in pairs(M.DEFAULTS) do
    if type(v) == "table" then
      local copy = {}
      for tk, tv in pairs(v) do
        copy[tk] = tv
      end
      opts[k] = copy
    else
      opts[k] = v
    end
  end

  if type(user_opts) == "table" then
    for k, v in pairs(user_opts) do
      if v ~= nil then
        opts[k] = v
      end
    end
  end

  local ignored_procs = {}
  for name, enabled in pairs(M.DEFAULT_IGNORED_PROCESSES) do
    if enabled then
      ignored_procs[name:lower()] = true
    end
  end
  if type(opts.ignore_processes) == "table" then
    for k, v in pairs(opts.ignore_processes) do
      if type(k) == "number" and type(v) == "string" then
        ignored_procs[v:lower()] = true
      elseif type(k) == "string" then
        ignored_procs[k:lower()] = v == true
      end
    end
  end
  opts._ignored_procs = ignored_procs

  local ignored_ports = {}
  if type(opts.ignore_ports) == "table" then
    for k, v in pairs(opts.ignore_ports) do
      if type(k) == "number" and type(v) == "number" then
        ignored_ports[v] = true
      elseif type(k) == "number" and type(v) == "boolean" then
        ignored_ports[k] = v
      end
    end
  end
  opts._ignored_ports = ignored_ports

  return opts
end

return M
