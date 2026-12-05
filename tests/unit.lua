package.path = "./lua/?.lua;./lua/?/init.lua;" .. package.path

local actions = require("rex-ports.actions")
local config = require("rex-ports.config")
local parsers = require("rex-ports.parsers")
local rex_ports = require("rex-ports")
local scanner = require("rex-ports.scanner")

local passed = 0
local failed = 0

local function assert_eq(actual, expected, msg)
  if actual ~= expected then
    error((msg or "assert_eq failed") .. ": expected " .. tostring(expected) .. ", got " .. tostring(actual), 2)
  end
end

local function assert_true(cond, msg)
  if not cond then
    error(msg or "assert_true failed", 2)
  end
end

local function test(name, fn)
  local ok, err = pcall(fn)
  if ok then
    passed = passed + 1
    io.write("[PASS] " .. name .. "\n")
  else
    failed = failed + 1
    io.write("[FAIL] " .. name .. ": " .. tostring(err) .. "\n")
  end
end

test("parsers.split_host_port handles IPv4, IPv6, wildcard, and mapped IPv4", function()
  local addr, port = parsers.split_host_port("127.0.0.1:3000")
  assert_eq(addr, "127.0.0.1")
  assert_eq(port, 3000)

  addr, port = parsers.split_host_port("[::1]:5173")
  assert_eq(addr, "::1")
  assert_eq(port, 5173)

  addr, port = parsers.split_host_port("*:8080")
  assert_eq(addr, "*")
  assert_eq(port, 8080)

  addr, port = parsers.split_host_port("[::ffff:127.0.0.1]:4000")
  assert_eq(addr, "127.0.0.1")
  assert_eq(port, 4000)

  addr, port = parsers.split_host_port("127.0.0.1:3000->127.0.0.1:51234")
  assert_eq(addr, nil)
  assert_eq(port, nil)
end)

test("parsers.parse_lsof_listeners parses LISTEN sockets and unescapes command names", function()
  local sample = table.concat({
    "p680",
    "cControl\\x20Center",
    "u501",
    "f8",
    "n*:7000",
    "TST=LISTEN",
    "p1234",
    "cnode",
    "u501",
    "f21",
    "n127.0.0.1:3000",
    "TST=LISTEN",
    "f22",
    "n[::1]:3000",
    "TST=LISTEN",
    "f23",
    "n127.0.0.1:3000->127.0.0.1:59001",
    "TST=ESTABLISHED",
  }, "\n")

  local res = parsers.parse_lsof_listeners(sample)
  assert_eq(#res, 3, "count")
  assert_eq(res[1].pid, 680)
  assert_eq(res[1].process_name, "Control Center")
  assert_eq(res[1].port, 7000)
  assert_eq(res[2].pid, 1234)
  assert_eq(res[2].address, "127.0.0.1")
  assert_eq(res[2].port, 3000)
  assert_eq(res[3].address, "::1")
  assert_eq(res[3].port, 3000)
end)

test("parsers.parse_lsof_cwds parses pid-to-cwd map", function()
  local sample = "p100\nfcwd\nn/Users/dev/app1\np200\nfcwd\nn/Users/dev/app2\n"
  local cwds = parsers.parse_lsof_cwds(sample)
  assert_eq(cwds[100], "/Users/dev/app1")
  assert_eq(cwds[200], "/Users/dev/app2")
end)

test("parsers.parse_ss_listeners parses Linux ss -tlnpH output", function()
  local sample = table.concat({
    'LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:(("node",pid=4201,fd=21))',
    'LISTEN 0 128 [::1]:5173 [::]:* users:(("vite",pid=4302,fd=18),("vite",pid=4303,fd=19))',
    "LISTEN 0 128 *:5432 *:*",
  }, "\n")

  local res = parsers.parse_ss_listeners(sample)
  assert_eq(#res, 4, "count")
  assert_eq(res[1].pid, 4201)
  assert_eq(res[1].process_name, "node")
  assert_eq(res[1].port, 3000)
  assert_eq(res[2].pid, 4302)
  assert_eq(res[2].address, "::1")
  assert_eq(res[2].port, 5173)
  assert_eq(res[3].pid, 4303)
  assert_eq(res[4].pid, nil)
  assert_eq(res[4].port, 5432)
end)

test("parsers.parse_ps_output parses pid, user, etime, args, and macOS .app binaries including spaces", function()
  local sample = table.concat({
    "  1234 alice   05:23 /opt/homebrew/bin/node /app/node_modules/.bin/next dev -p 3000",
    "  5678 postgres 3-04:12:00 postgres -D /var/lib/postgresql/data",
    "   680 alice 1-00:05:10 /System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter",
    "   662 alice   00:42 /Applications/Spotify.app/Contents/MacOS/Spotify --autostart",
    "   701 alice   01:02:03 /Applications/Adobe Creative Cloud/Adobe CEF Helper.app/Contents/MacOS/Adobe CEF Helper --type=renderer",
    "   702 alice   10:00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --profile-directory=Default",
    "   703 alice   00:15 /Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python server.py",
  }, "\n")

  local out = parsers.parse_ps_output(sample)
  assert_eq(out[1234].user, "alice")
  assert_eq(out[1234].etime, "05:23")
  assert_eq(parsers.format_etime(out[1234].etime), "5m")
  assert_eq(out[1234].comm, "node")
  assert_true(out[1234].args:find("next dev", 1, true) ~= nil)
  assert_eq(out[5678].comm, "postgres")
  assert_eq(parsers.format_etime(out[5678].etime), "3d4h")
  assert_eq(out[680].comm, "ControlCenter")
  assert_eq(parsers.format_etime(out[680].etime), "1d5m")
  assert_eq(out[662].comm, "Spotify")
  assert_eq(parsers.format_etime(out[662].etime), "42s")
  assert_eq(out[701].comm, "Adobe CEF Helper")
  assert_eq(parsers.format_etime(out[701].etime), "1h2m")
  assert_eq(out[702].comm, "Google Chrome")
  assert_eq(out[703].comm, "Python")

  assert_eq(parsers.project_label("/", nil, "/Users/alice"), nil)
  assert_eq(parsers.project_label("/Users/alice", nil, "/Users/alice"), nil)
  assert_eq(parsers.project_label("/Users/alice/src/web/packages/app", "/Users/alice/src/web", "/Users/alice"), "web")
end)

test("config.normalize supports ignore_processes overrides and ignore_ports list/map", function()
  local opts = config.normalize({
    ignore_processes = { "CustomDaemon", Spotify = false },
    ignore_ports = { 53, 5353 },
  })
  assert_eq(opts._ignored_procs["customdaemon"], true)
  assert_eq(opts._ignored_procs["spotify"], false)
  assert_eq(opts._ignored_procs["controlcenter"], true)
  assert_eq(opts._ignored_ports[53], true)
  assert_eq(opts._ignored_ports[5353], true)
  assert_eq(opts._ignored_ports[3000], nil)
end)

test("parsers.infer_service recognizes common frameworks and databases", function()
  local label, cat = parsers.infer_service({ process_name = "node", cmdline = "node ./node_modules/.bin/next dev", port = 3000 })
  assert_eq(label, "Next.js")
  assert_eq(cat, "web")

  label, cat = parsers.infer_service({ process_name = "ruby", argv0 = "puma 6.4.0 (tcp://0.0.0.0:3000)", port = 3000 })
  assert_eq(label, "Rails (Puma)")
  assert_eq(cat, "web")

  label, cat = parsers.infer_service({ process_name = "postgres", port = 5432 })
  assert_eq(label, "PostgreSQL")
  assert_eq(cat, "database")

  label, cat = parsers.infer_service({ process_name = "python3", script = "/app/api/server.py", port = 8000 })
  assert_eq(label, "python3 (server.py)")
  assert_eq(cat, "runtime")
end)

test("parsers.format_url chooses scheme and host cleanly", function()
  assert_eq(parsers.format_url({ port = 3000, address = "0.0.0.0" }, {}), "http://localhost:3000")
  assert_eq(parsers.format_url({ port = 8443, address = "::1" }, {}), "https://localhost:8443")
  assert_eq(parsers.format_url({ port = 3000, address = "127.0.0.1" }, { localhost = "127.0.0.1" }), "http://127.0.0.1:3000")
  assert_eq(parsers.format_url({ port = 3000, address = "127.0.0.1" }, { schemes = { [3000] = "https" } }), "https://localhost:3000")
  assert_eq(parsers.format_url({ port = 8080, address = "192.168.1.50" }, {}), "http://192.168.1.50:8080")
  assert_eq(parsers.format_url({ port = 8080, address = "fe80::1" }, {}), "http://[fe80::1]:8080")
end)

test("parsers.read_git_branch reads both standard .git/HEAD and linked worktree .git files", function()
  local tmp = os.tmpname()
  os.remove(tmp)
  assert_true(os.execute("mkdir -p " .. tmp .. "/repo/.git/worktrees/wt1 " .. tmp .. "/wt1/sub") == 0 or true)
  local f1 = assert(io.open(tmp .. "/repo/.git/HEAD", "w"))
  f1:write("ref: refs/heads/main\n")
  f1:close()

  local f2 = assert(io.open(tmp .. "/repo/.git/worktrees/wt1/HEAD", "w"))
  f2:write("ref: refs/heads/feat/ports\n")
  f2:close()

  local f3 = assert(io.open(tmp .. "/wt1/.git", "w"))
  f3:write("gitdir: " .. tmp .. "/repo/.git/worktrees/wt1\n")
  f3:close()

  local br1, root1 = parsers.read_git_branch(tmp .. "/repo")
  assert_eq(br1, "main")
  assert_eq(root1, tmp .. "/repo")

  local br2, root2 = parsers.read_git_branch(tmp .. "/wt1/sub")
  assert_eq(br2, "feat/ports")
  assert_eq(root2, tmp .. "/wt1")

  os.execute("rm -rf " .. tmp)
end)

test("scanner.merge_and_rank dedupes dual-stack, merges OS cmdline, detects conflicts, filters system daemons, and ranks", function()
  local opts = config.normalize({})
  local rex_entries = {
    {
      source = "rex",
      is_remote = false,
      session_id = "s1",
      session_label = "app",
      window_id = "w1",
      window_label = "server",
      block_id = "b1",
      is_current_session = true,
      is_current_pane = false,
      port = 3000,
      address = "127.0.0.1",
      protocol = "tcp",
      pid = 1001,
      process_name = "node",
      cwd = "/Users/me/src/app",
      project_name = "app",
    },
    {
      source = "rex",
      is_remote = false,
      session_id = "s1",
      session_label = "app",
      window_id = "w1",
      window_label = "server",
      block_id = "b1",
      is_current_session = true,
      is_current_pane = false,
      port = 3000,
      address = "::1",
      protocol = "tcp",
      pid = 1001,
      process_name = "node",
      cwd = "/Users/me/src/app",
      project_name = "app",
    },
    {
      source = "rex",
      is_remote = true,
      server_label = "devbox",
      session_id = "rs1",
      session_label = "api",
      window_id = "rw1",
      window_label = "go",
      block_id = "rb1",
      is_current_session = false,
      is_current_pane = false,
      port = 8080,
      address = "0.0.0.0",
      protocol = "tcp",
      pid = 9001,
      process_name = "api-server",
      cwd = "/srv/api",
      project_name = "api",
    },
  }

  local os_entries = {
    {
      source = "external",
      is_remote = false,
      port = 3000,
      address = "127.0.0.1",
      protocol = "tcp",
      pid = 1001,
      process_name = "node",
      cmdline = "node ./node_modules/.bin/next dev",
    },
    {
      source = "external",
      is_remote = false,
      port = 3000,
      address = "0.0.0.0",
      protocol = "tcp",
      pid = 2002,
      process_name = "ruby",
      cmdline = "ruby bin/rails s",
    },
    {
      source = "external",
      is_remote = false,
      port = 7000,
      address = "*",
      protocol = "tcp",
      pid = 680,
      process_name = "ControlCenter",
    },
  }

  local visible, hidden = scanner.merge_and_rank(rex_entries, os_entries, opts, "/Users/me/src/app", false)
  assert_eq(hidden, 1, "ControlCenter hidden")
  assert_eq(#visible, 3, "3 visible entries after dedupe")

  -- Rank 1: Rex entry in current project/session, merged with Next.js cmdline and dual-stack addresses.
  assert_eq(visible[1].source, "rex")
  assert_eq(visible[1].port, 3000)
  assert_eq(visible[1].service_label, "Next.js")
  assert_eq(#visible[1].addresses, 2, "dual-stack addresses merged")
  assert_true(visible[1].conflict, "port 3000 conflict flagged")

  -- Rank 2: remote Rex server
  assert_eq(visible[2].is_remote, true)
  assert_eq(visible[2].port, 8080)

  -- Rank 3: external conflicting rails server
  assert_eq(visible[3].source, "external")
  assert_eq(visible[3].service_label, "Rails")
  assert_true(visible[3].conflict, "external conflict flagged")

  -- show_all includes ControlCenter
  local all_visible, hidden_all = scanner.merge_and_rank(rex_entries, os_entries, opts, "/Users/me/src/app", true)
  assert_eq(hidden_all, 0)
  assert_eq(#all_visible, 4)
end)

test("actions.format_agent_markdown outputs structured markdown with dynamic fence escaping", function()
  local md = actions.format_agent_markdown({
    source = "rex",
    port = 3000,
    url = "http://localhost:3000",
    service_label = "Next.js",
    addresses = { "127.0.0.1", "::1" },
    protocol = "tcp",
    pid = 1234,
    process_name = "node",
    user = "dev",
    etime = "05:23",
    cmdline = "node -e `console.log(1)`",
    cwd = "/tmp/my-app",
    git_branch = "feat/login",
    session_label = "work",
    window_label = "web",
    block_id = "block:abc",
  }, { "ready - started server on 0.0.0.0:3000", "```json", '{"ok":true}', "```" })

  assert_true(md:find("### Port `:3000` — Next.js", 1, true) ~= nil)
  assert_true(md:find("up 5m", 1, true) ~= nil, "uptime included")
  assert_true(md:find("`/tmp/my-app`", 1, true) ~= nil, "absolute path emitted")
  assert_true(md:find("branch `feat/login`", 1, true) ~= nil)
  assert_true(md:find("rex capture -s block:abc -b block:abc --trim | tail -n 80", 1, true) ~= nil, "live capture command included")
  assert_true(md:find("`` node -e `console.log(1)` ``", 1, true) ~= nil, "inline backticks escaped")
  assert_true(md:find("````text\n", 1, true) ~= nil, "fence widened to 4 backticks")
  assert_true(md:find("\n````\n", 1, true) ~= nil, "closing 4-backtick fence")
end)

test("scanner.scan_all handles remote ctx.server isolation, ports_only RPC skipping, and blob_read pagination", function()
  local list_blocks_calls = 0
  local blob_chunks = {
    [0] = '{"status":"ok","ports":[{"port":4000,"address":"0.0.0.0","protocol":"tcp","pid":777,"first_seen_at":"2026-01-01T00:00:00Z"}],',
  }
  blob_chunks[#blob_chunks[0]] = '"processes":[{"pid":777,"user_id":1000,"name":"api","cwd":"/srv/api"}]}'

  _G.rex = {
    call = function(method, args)
      if method == "session.list" then
        return { sessions = { { session_id = "rs1", label = "remote-api" } } }
      elseif method == "session.view" then
        return {
          session_id = "rs1",
          windows = {
            {
              window_id = "rw1",
              label = "api",
              layers = {
                {
                  blocks = {
                    { block_id = "rb1", creator_name = "com.superlogical.terminal", label = "srv" },
                  },
                },
              },
            },
          },
        }
      elseif method == "session.list_blocks" then
        list_blocks_calls = list_blocks_calls + 1
        return { blocks = {} }
      elseif method == "com.superlogical.terminal.ports" then
        return { status = "ok", truncated = true, id = 42, ports = {}, processes = {} }
      elseif method == "com.superlogical.terminal.blob_read" then
        local off = args.args.offset
        local chunk = blob_chunks[off] or ""
        return { id = 42, data = chunk, eof = (off > 0), total = 180 }
      end
      return nil
    end,
    block = {
      call = function(_, method)
        if method == "process" then
          return { foreground = { cwd = "/srv/api" } }
        end
        return nil
      end,
    },
    exec = function(argv)
      if argv[1] == "lsof" and argv[2] == "-nP" then
        -- Local OS has an unrelated process with the SAME pid (777) and port (4000)!
        return { ok = true, stdout = "p777\nclocal-app\nu501\nf8\nn127.0.0.1:4000\nTST=LISTEN\n" }
      end
      return { ok = true, stdout = "" }
    end,
    json = {
      decode = function(text)
        assert_true(text:find('"port":4000', 1, true) ~= nil and text:find('"name":"api"', 1, true) ~= nil)
        return {
          status = "ok",
          ports = { { port = 4000, address = "0.0.0.0", protocol = "tcp", pid = 777, first_seen_at = "2026-01-01T00:00:00Z" } },
          processes = { { pid = 777, user_id = 1000, name = "api", cwd = "/srv/api" } },
        }
      end,
    },
    servers = function()
      return { "devbox" }
    end,
    server = function()
      error("should not re-scan active server label")
    end,
  }

  local opts = config.normalize({})
  local entries = scanner.scan_all(
    { server = "devbox", session_id = "rs1", block_id = "rb1" },
    opts,
    { ports_only = true }
  )

  assert_eq(list_blocks_calls, 0, "ports_only skips session.list_blocks")
  assert_eq(#entries, 2, "remote pid 777 must NOT merge with local pid 777")
  assert_eq(entries[1].source, "rex")
  assert_eq(entries[1].is_remote, true, "active remote session marked is_remote=true")
  assert_eq(entries[1].is_active_server, true)
  assert_eq(entries[1].is_current_pane, true)
  assert_eq(entries[1].server_label, "devbox")
  assert_eq(entries[2].source, "external")
  assert_eq(entries[2].is_remote, false)
  assert_eq(entries[2].in_current_project, false, "remote active_cwd must not match local external entry")
end)

test("actions with mocked rex API (jump, open, ctrl-c, kill guard, tunnels)", function()
  local calls = {}
  local queued = {}
  local execs = {}

  _G.rex = {
    call = function(method, args)
      calls[#calls + 1] = { method = method, args = args }
      if method == "com.superlogical.terminal.format" then
        return { content = "line1\nline2\nline3\n\n" }
      end
      return { ok = true }
    end,
    client = {
      queue = function(name, args)
        queued[#queued + 1] = { name = name, args = args }
      end,
    },
    exec = function(argv, opts)
      execs[#execs + 1] = { argv = argv, opts = opts }
      return { ok = true, code = 0, stdout = "", stderr = "" }
    end,
    session = {
      new_split = function(args)
        calls[#calls + 1] = { method = "session.new_split", args = args }
        return { block_id = "block:split1" }
      end,
    },
    layout = {
      block = function(spec)
        return spec
      end,
    },
  }

  local entry = {
    source = "rex",
    is_remote = false,
    session_id = "session:1",
    window_id = "window:1",
    block_id = "block:1",
    port = 5173,
    url = "http://localhost:5173",
  }

  local ok = actions.jump_to_pane(entry)
  assert_true(ok)
  assert_eq(calls[1].method, "session.focus_block")
  assert_eq(queued[1].name, "session.select")
  assert_eq(queued[1].args.window_id, "window:1")

  ok = actions.open_in_browser({}, entry, config.normalize({}))
  assert_true(ok)
  assert_eq(queued[2].name, "client.url.open")
  assert_eq(queued[2].args.url, "http://localhost:5173")

  ok = actions.send_ctrl_c(entry)
  assert_true(ok)
  assert_eq(calls[2].method, "com.superlogical.terminal.write")
  assert_eq(calls[2].args.args.data, "\003")

  local tail = actions.read_pane_tail(entry, 2)
  assert_eq(#tail, 2)
  assert_eq(tail[1], "line2")
  assert_eq(tail[2], "line3")

  -- Refuse PID <= 1
  local kill_ok = actions.kill_pid(1, "TERM")
  assert_eq(kill_ok, false)

  kill_ok = actions.kill_pid(4242, "TERM")
  assert_true(kill_ok)
  assert_eq(execs[1].argv[1], "kill")
  assert_eq(execs[1].argv[2], "-TERM")
  assert_eq(execs[1].argv[3], "4242")

  -- Protected Rex process guard
  assert_eq(actions.is_protected_process({ process_name = "Rex" }), true)
  assert_eq(actions.is_protected_process({ process_name = "rex-server" }), true)
  assert_eq(actions.is_protected_process({ process_name = "helper", cmdline = "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex" }), true)
  assert_eq(actions.is_protected_process({ process_name = "node", cmdline = "node vite dev" }), false)

  -- Clipboard sets UTF-8 locale env on macOS pbcopy
  local clip_ok, clip_tool = actions.copy_to_clipboard("日本語ポート")
  assert_true(clip_ok)
  assert_eq(clip_tool, "pbcopy")
  assert_eq(execs[2].argv[1], "/usr/bin/pbcopy")
  assert_eq(execs[2].opts.env.LC_CTYPE, "UTF-8")
  assert_eq(execs[2].opts.env.LANG, "en_US.UTF-8")
  assert_eq(execs[2].opts.env.LC_ALL, false)

  -- Remote port forward from remote session queues client.host.forward_port
  local remote_entry = {
    source = "rex",
    is_remote = true,
    is_active_server = true,
    server_label = "devbox",
    port = 8080,
    url = "http://localhost:8080",
  }
  ok = actions.open_in_browser({ server = "devbox" }, remote_entry, config.normalize({}))
  assert_true(ok)
  assert_eq(queued[3].name, "client.host.forward_port")

  -- Format picker item smoke check
  local item = rex_ports.format_picker_item({
    source = "rex",
    is_current_pane = true,
    port = 5173,
    service_label = "Vite",
    project_name = "web",
    session_label = "dev",
    window_label = "vite",
    addresses = { "127.0.0.1" },
    pid = 4242,
  }, "p:1")
  assert_eq(item.icon, "star")
  assert_eq(item.detail, "HERE")
  assert_true(item.title:find(":5173  Vite  (web)", 1, true) ~= nil)
end)

io.write(string.format("\nSummary: %d passed, %d failed\n", passed, failed))
if failed > 0 then
  os.exit(1)
end
