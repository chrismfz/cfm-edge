-- What CFM's real cfm_panel.lua does on cPanel's ports, for made-up answers of all that it asks. Runs inside cfm-edge (panel_cfm.sh), so what
-- it calls of nginx's is nginx's. `order`: panel_cfm.tsv; `text`: panel_text.tsv. tests/panel.rs has cfm-edge's own come to the same.
--
-- order, a line: what is so (FIELDS' order), a tab, what was asked in which order, what the daemon was told, the end, its headers and its
-- cookie, a tab, the Lua's own name for the end, and then the log's lines. What the Lua hands to those it asks is looked at here (`must`): it ends the run if it is something else.
-- text, a line: what, its input, a tab, and what the Lua made of it. Bytes that are not plain are \xNN.

local CFM, WHAT, N, out = ...
local real, real_require = ngx, require
math.randomseed(11)
local function none() end
local function one(t) return t[math.random(#t)] end
local function yes(p) return math.random() < p end
local function plain(s) return (s:gsub("[%z\1-\32\\\127-\255]", function(c) return ("\\x%02x"):format(c:byte()) end)) end

local f                       -- what is so
local asked, told, said, to, why, away -- what happened
local ever = ""
local var, header = {}, {}
local function ask(c) if asked:sub(-1) ~= c then asked = asked .. c end if not ever:find(c, 1, true) then ever = ever .. c end end

local function must(ok, what, got) if not ok then io.stderr:write("cfm_panel.lua: ", what, ": ", tostring(got), "\n") os.exit(1) end end

-- (what is logged once a minute, and told once in 120 s)
local SH = { delete = none,
  set = function(_, k, _, ttl) if k:sub(1, 9) == "ok_touch|" then must(k == "ok_touch|panel|192.0.2.1|a.example|panel:" .. f.port and ttl == 120, "ok/touch is held back by", k .. " " .. tostring(ttl)) end return true end,
  add = function(_, k, _, ttl)
    if k:sub(1, 7) == "waf_ll|" then must((k == "waf_ll|192.0.2.1|402" or k == "waf_ll|192.0.2.1|WAF_HEADER_LINES") and ttl == 60, "the log of a hit is held back by", k .. " " .. tostring(ttl)) return not f.logged end
    if k == "panel_daemon_away" then must(ttl == 60, "the log of a daemon that is away is held back for", ttl) end
    return true
  end,
  get = function(_, k)
    if k == "panel_challenge_gone" then ask("G") return f.gone and 1 or nil end
    if k:sub(1, 9) == "ok_touch|" then return f.touched and real.now() - 100 or nil end
  end }
local stand_in = {
  cfm_clearance = { mint = function(ip, host, scope, secret, ttl)
      must(ip == "192.0.2.1" and host == "a.example" and scope == "panel:" .. f.port and secret == "t" and ttl == 1800, "a cookie is made for", scope)
      return f.mints and "fresh" or nil, "not_made"
    end, normalize_host = function(h) return h end, panel_scope = function(_, _, o) return "panel:" .. o:match("(%d+)$") end,
    validate = function(token, ip, host, scope, secret)
      ask("C")
      must(ip == "192.0.2.1" and host == "a.example" and scope == "panel:" .. f.port and secret == "t" and token == (f.clear == "ok" and "old" or nil), "the cookie is looked at for", scope)
      if f.clear == "raises" then error("x") end
      return f.clear == "ok", f.clear
    end },
  cfm_decision = { new = function()
    return { breaker_should_skip = function() ask("B") return f.breaker end,
      rpc = function(_, what, how, where, body)
        must(what == "ok_touch" and how == "POST" and where == "/nginx/ok/touch" and body:find('"scope":"panel:' .. f.port .. '"', 1, true) and body:find('"ttl_sec":1800', 1, true), "the daemon is told", body)
        told = told .. "t"
      end,
      get = function(_, ip, host, uri, args, method, scheme, ua, country, scope)
        ask("Q")
        must(ip == "192.0.2.1" and host == "a.example" and uri == var.uri and args == var.args and ua == (var.http_user_agent or "-") and method == "GET" and scheme == var.scheme and country == "GR" and scope == "panel:" .. f.port, "the daemon is asked for", scope)
        if f.err ~= "-" then return { ip_action = "allow", vhost_action = "allow", err = (f.err:gsub(":_", ": "):gsub("http_500_", "http 500 ")) } end
        local w = { a = "allow", c = "challenge", b = "block", t = "throttle", o = "observe", s = "shed", y = "allow" }
        return { ip_action = w[f.ip], vhost_action = w[f.vhost], rule_action = f.rule ~= "a" and w[f.rule] or nil, policy_deny = f.by_policy, _cache = f.kept or nil }
      end }
  end },
  cfm_native = { country = function() return "GR" end, asn = none },
  cfm_tables = { addr = function() if f.alone == "u" then return nil end return f.alone == "y" end, deny = function(ip, country, asn) ask("N") must(ip == "192.0.2.1" and country == "GR" and type(asn) == "function", "an armed deny is looked up for", country) return f.denied end,
    fp = function() ask("F") if f.fp == "raises" then error("x") end if f.fp ~= "-" then return f.fp, "f00d" end end },
  cfm_ask = { open = function() ask("B") return f.ask_open end, panel_said = none, panel_away = none, panel_solved = function() ask("S") return f.solved end },
  cfm_waf = { enabled = function() return f.waf_on end, check = function(c)
    ask("W")
    must(c.body == "" and c.body_unread == true and c.self_origin == false and c.ip == "192.0.2.1" and c.uri == var.uri and c.args == var.args and c.cookie == (var.http_cookie or "") and c.headers.here, "the WAF is asked with", tostring(c.body_unread))
    if f.waf == "raises" then error("x") end
    if f.waf == "-" then return false end
    return true, "WAF_X", 1, f.waf, {}, 402
  end },
  cfm_waf_util = { waf_request_headers = function() return { here = true }, f.headers ~= "-", f.headers == "block" end },
  cfm_tlsfp = { value = function() return "1|x" end },
  cfm_bridge_cfg = { TOKEN_PATH = "", token = function() if f.secret then return "t" end return nil, "gone" end,
    get = function() return { fp_policy = f.policies, clearance_refresh = f.refresh, cookie_life_sec = 1800, waf_test_ips = f.test and { ["192.0.2.1"] = true } or nil,
      panel_waf_mode = f.waf_mode, panel_fp_policy_mode = f.fp_mode, panel_decision_mode = f.dec_mode } end },
}
local env = setmetatable({
  require = function(m) return stand_in[m] or real_require(m) end,
  os = { getenv = function(k) return ({ CFM_PANEL_WAF = f.waf_env, CFM_PANEL_FP_POLICY = f.fp_env, CFM_PANEL_DECISION = f.dec_env })[k] end },
}, { __index = _G })
env.ngx = setmetatable({
  var = setmetatable({}, { __index = function(_, k) return var[k] end, __newindex = function(_, k, v) var[k] = v end }),
  header = setmetatable({}, { __index = function(_, k) return header[k] end, __newindex = function(_, k, v) header[k] = v end }),
  shared = { cfm_decisions = SH }, ctx = {},
  req = { get_method = function() return "GET" end, is_internal = function() return false end, get_uri_args = real.req.get_uri_args, get_headers = function() return {} end },
  log = function(l, ...)
    local s = table.concat({ ... })
    local w, m = s:match("^%[cfm_panel_(%a+)%] (%S+)")
    if w == "waf" and m ~= "header_lines=over_max" or w == "decision" or w == "fppolicy" then
      must(l == (m:find("^observe=") and real.NOTICE or real.WARN), "the log's level of", s)
      said = said .. "\t" .. plain(s)
    end
    if s:find("^CFM_PANEL decision ") then why = s:match(" reason=(%S+)") end
    if s:find("the daemon does not answer", 1, true) then must(l == real.ERR, "the log's level of", s) away = true end
    if s:find("request_failure", 1, true) then io.stderr:write(s, "\n") os.exit(1) end
  end,
  exit = function(c) to = tostring(c) end,
  redirect = function(u, c) to = tostring(c) header.Location = u end,
}, { __index = real })
local chunk = setfenv(assert(loadfile(CFM .. "/configs/lua/cfm_panel.lua")), env)

local function run(v)
  asked, told, said, to, why, away, header = "", "", "", "panel", "-", false, {}
  var = { host = "a.example", scheme = "https", https = "on", remote_addr = "192.0.2.1", cfm_upstream = "-", cfm_panel_origin = "https://127.0.0.1:2083",
    http_user_agent = "Mozilla/5.0", request_uri = v.uri, args = "", request_id = "r" }
  for k, x in pairs(v) do var[k] = x or nil end
  f.port = var.cfm_panel_origin:match("(%d+)$")
  env.ngx.ctx = {}
  chunk()
  for k in pairs(header) do must(k == "X-CFM-Panel-Scope" or k == "X-CFM-Panel-Clearance" or k == "X-CFM-Action" or k == "Cache-Control" or k == "Set-Cookie" or k == "Location", "a header that panel.rs does not know", k) end
  must(away == (why == "daemon_away_no_challenge"), "a daemon that is away is logged, and nothing else as that", why)
  must(to ~= "panel" or var.cfm_pass == var.cfm_panel_origin, "a request goes to", var.cfm_pass)
end

local function well()
  return { waf_mode = "enforce", fp_mode = "enforce", dec_mode = "enforce", policies = true, alone = "n", waf_on = true, refresh = true, mints = true, waf = "-", headers = "-", fp = "-", clear = "missing", secret = true,
    denied = false, ip = "a", vhost = "a", rule = "a", err = "-", gone = false, breaker = false, ask_open = false, solved = false }
end

if WHAT == "order" then
  local PATHS = { internal = "/__cfm_verify", own = "/json-api/x", exempt = "/ping", session = "/cpsess12/x", door = "/login/", other = "/x y\n\127\195\169" }
  local FIELDS = { "path", "bad_login", "browser", "waf_mode", "fp_mode", "dec_mode", "policies", "alone", "test", "waf_on", "waf", "headers", "fp", "clear", "secret", "denied",
    "ip", "vhost", "rule", "by_policy", "err", "gone", "breaker", "ask_open", "loop", "port", "waf_env", "fp_env", "dec_env", "kept", "refresh", "mints", "touched", "logged", "agent", "solved" }
  local ENV = { "-", "-", "-", "-", "-", "-", "0", "1", "2", "LogOnly", "no" }
  local MODES = { "enforce", "enforce", "enforce", "logonly", "off" }
  local seen, n = {}, 0
  while n < N do
    f = { path = one { "door", "door", "door", "door", "door", "door", "session", "other", "other", "own", "exempt", "internal" }, bad_login = yes(0.02), browser = yes(0.75),
      waf_mode = one(MODES), fp_mode = one(MODES), dec_mode = one(MODES), policies = yes(0.85), alone = one { "n", "n", "n", "n", "y", "u" }, test = yes(0.1), waf_on = yes(0.9),
      waf = one { "-", "-", "-", "-", "logonly", "challenge", "challenge_v2", "block", "raises" }, headers = one { "-", "-", "-", "-", "-", "logonly", "block" },
      fp = one { "-", "-", "-", "-", "challenge", "challenge_v2", "deny", "raises" },
      clear = one { "ok", "ok", "missing", "missing", "missing", "bad_sig", "expired", "scope_mismatch", "raises", "crypto_unavailable", "module_error" }, secret = yes(0.93), denied = yes(0.1),
      ip = one { "a", "a", "a", "a", "c", "b" }, vhost = one { "a", "a", "a", "a", "c", "b" }, rule = one { "a", "a", "a", "a", "a", "a", "t", "c", "b", "b", "o", "s", "y" }, by_policy = yes(0.5),
      err = one { "-", "-", "-", "-", "timeout", "connect:_refused", "http_500_body=x", "decode_failed", "bridge_token_missing" },
      gone = yes(0.15), breaker = yes(0.1), ask_open = yes(0.1), loop = yes(0.2), port = one { "2083", "2087", "2096", "2082" },
      waf_env = one(ENV), fp_env = one(ENV), dec_env = one(ENV), kept = yes(0.3), refresh = yes(0.8), mints = yes(0.9), touched = yes(0.3), logged = yes(0.2), agent = one { "is", "is", "is", "is", "empty", "none" }, solved = yes(0.2) }
      if f.agent ~= "is" then f.browser = false end
    local l = {}
    for i, k in ipairs(FIELDS) do local v = f[k] l[i] = v == true and "1" or v == false and "0" or v end
    l = table.concat(l, " ")
    if not seen[l] then
      seen[l] = true
      n = n + 1
      for _, k in ipairs { "waf_env", "fp_env", "dec_env" } do if f[k] == "-" then f[k] = nil end end
      local plainly = f.port == "2082" -- (one of the three without TLS)
      run { uri = PATHS[f.path], scheme = plainly and "http" or "https", https = plainly and "" or "on", cfm_panel_origin = (plainly and "http" or "https") .. "://127.0.0.1:" .. f.port, http_authorization = f.bad_login and "Basic !" or "", args = "q=1", http_cookie = "c=1", ["cookie_cfm_clearance_p" .. f.port] = f.clear == "ok" and "old" or nil,
        cookie_cfm_vd_loop = f.loop and "1" or nil, http_user_agent = f.agent == "is" and (f.browser and "Mozilla/5.0" or "curl/8") or f.agent == "empty" and "" or false }
      local cookie = header["Set-Cookie"]
      if type(cookie) == "table" then cookie = table.concat(cookie, ",") end
      if cookie and cookie:find("^cfm_vd_loop=") then cookie = nil end -- (panel.rs leaves it out)
      out:write(l, "\t", asked == "" and "-" or asked, " ", told == "" and "-" or told, " ", to, " ", var.cfm_upstream, " ",
        header["X-CFM-Panel-Scope"] or "-", " ", header["X-CFM-Panel-Clearance"] or "-", " ", header["X-CFM-Action"] or "-", " ", header["Cache-Control"] and plain(header["Cache-Control"]) or "-", " ",
        cookie and plain(cookie) or "-", "\t", why, said, "\n")
    end
  end
  assert(#ever == 8, "asked for no more than " .. ever .. ": something that cfm_panel.lua needs is not here")
  return
end

-- ── text ──
local function line(what, input, got) out:write(what, " ", input, "\t", got, "\n") end
local function esc(s) return s == "" and "-" or plain(s) end

local function spoil(s)
  if s == "" or yes(0.5) then return s end
  local at, c = math.random(#s), one { "/", ".", "?", "%", "2", "e", "E", "f", "5", "C", "\\", "=", "&", "+", ";", "A", "s", "0", "#" }
  local how = math.random(3)
  if how == 1 then return s:sub(1, at - 1) .. c .. s:sub(at) elseif how == 2 then return s:sub(1, at - 1) .. s:sub(at + 1) end
  return s:sub(1, at - 1) .. c .. s:sub(at + 1)
end

-- where a path goes, by what is asked for it: nothing (404, or to cPanel), the policy alone (a session), the WAF, the clearance (the door)
local function path(uri, sent, port)
  f = well()
  run { uri = uri, request_uri = sent, cfm_panel_origin = "https://127.0.0.1:" .. port }
  local is = to == "404" and "Internal" or var.cfm_upstream == "cfm_panel_passthrough" and "Own" or asked:find("C") and "Door" or asked == "F" and "Session" or asked == "" and "Exempt" or "Other"
  line("path", port .. " " .. esc(uri) .. " " .. esc(sent), is)
end
local PATHS = { "/", "/login", "/login/", "/login/x", "/cpanel", "/cpanel/", "/whm", "/whm/", "/webmail", "/webmail/", "/Login", "/json-api/", "/json-api", "/execute/a", "/xml-api/a", "/cpanelwebcall",
  "/cpanelwebcallx", "/openid_connect/", "/openid_connect", "/session", "/session/", "/sessionx", "/xfercpanel", "/xfercpanel/", "/xfercpsess", "/api", "/api/", "/apix", "/acctxfer", "/acctxferrsync/u",
  "/cgi/transfer", "/cgi/transferx", "/cgi/live_tail_log", "/cgi/live", "/healthz", "/healthz/", "/ping", "/__cfm_challenge", "/__cfm_challenge/", "/__cfm_challengex", "/__cfm_verify", "/__cfm_verify/",
  "/__cfm_panel_decide", "/__cfm_panel_decide/", "/.well-known/", "/.well-known", "/cpsess1/", "/cpsess1", "/cpsess/", "/cpsess12/json-api/x", "/cpsess12/json-api", "/CPSESS12/JSON-API/x", "/CPSESS12/x",
  "/cpsess12/login/", "/cpsess12/login", "/cpsess12/websocket/a", "/cpsess12/xml-api/a", "/cpsess12/execute/", "/cpsess12/executex/", "/cpsess12/3rdparty/phpMyAdmin/index.php", "/cpsess12x/a", "/x/cpsess12/a",
  "/cpsess12//json-api/", "", "x" }
for _, p in ipairs(PATHS) do path(p, p, 2083) path(p, p, 2222) end
local SENT = { "/cpsess12/a", "/cpsess12/a?b=/../c", "/cpsess12/../cpsess13/a", "/x/../cpsess12/a", "/x/%2e%2e/cpsess12/a", "/cpsess12/%2E%2E/cpsess12/a", "/cpsess12/a/..", "/cpsess12/a/.", "/cpsess12/a/%2e",
  "/cpsess12/..a", "/cpsess12/a..", "/cpsess12/...", "/cpsess12\\a", "\\cpsess12\\..\\x", "/cpsess12%2fa", "/cpsess12%5Ca", "/cpsess12/a%5c..%5cb", "//cpsess12/a", "/%63psess12/a", "/CPSESS12/a", "/cpsess12", "/cpsess12?/a",
  "", "/cpsess12/a\\.", "/cpsess12/%252e%252e/x" }
for _, s in ipairs(SENT) do path("/cpsess12/a", s, 2083) end
for _ = 1, 1500 do local p = spoil(one(PATHS)) path(p, yes(0.5) and p or spoil(one(SENT)), 2083) end

local function login(v)
  f = well()
  run { uri = "/x", http_authorization = v }
  line("login", esc(v), to == "403" and "no" or "yes")
end
local b64 = real.encode_base64
for _, v in ipairs { "", "Basic", "Basic ", "Basic  ", "basic\t", "BASIC !", "bAsic !", "Bearer !", "Basic!", "Basic YWJj", "basic YWJj", "Basic  YWJj", "Basic YWJj ", "Basic YW", "Basic YWJ", "Basic YWJjY", "Basic YW==", "Basic YW=!",
  "Basic =", "Basic ==", "Basic Y", "Basic Y=", "Basic YWJj\tYWJj", "Basic -_-_", "Basic " .. b64("a\rb"), "Basic " .. b64("a\nb"), "Basic " .. b64("a\0b"), "Basic " .. b64("root:\255\254"),
  "Basic " .. b64(("a"):rep(4096)), "Basic " .. b64(("a"):rep(4097)), "Basic " .. b64(("a"):rep(4095) .. "\n") } do login(v) end
for _ = 1, 600 do
  local raw = {}
  for i = 1, math.random(0, 9) do raw[i] = string.char(one { 0, 10, 13, 97, 58, 255, math.random(0, 255), 120, 120, 120, 120 }) end
  login(spoil("Basic " .. b64(table.concat(raw))))
end

local function agent(v)
  f = well()
  run { uri = "/", http_user_agent = v }
  line("agent", esc(v), to == "307" and "yes" or "no")
end
for _, v in ipairs { "", "-", "Mozilla/5.0", "MOZILLA", "mozill", "curl/8.1", "x chrome x", "SaFaRi", "firefox", "Edg/1", "Edge", "hedgehog", "ed g", "WHM-API", "Python-urllib/3" } do agent(v) end

local function back(sent)
  f = well()
  local args = sent:match("^[^?]*%?(.*)$")
  real.req.set_uri_args(args or "")
  run { uri = "/login/", request_uri = sent, args = args }
  assert(to == "307", to)
  line("back", esc(sent) .. " " .. esc(real.var.args or ""), esc(header.Location))
end
local e = real.escape_uri
local TO = { "/", "/login/", "/a?b=c", "/a?next=/b", "/a?b=c&next=/d&e", "/a?", "/a?&&", "/a?=x&b", "/a?NEXT=1", "/a?n%65xt=/b&c=1", "https://evil.example/", "//evil.example/x", "\\\\evil", "javascript:alert(1)", "x", "",
  "/__cfm_challenge", "/__cfm_challenge?next=/x", "/__cfm_challenge/x", "/__cfm_challengex", "/__cfm_verify?next=%2f", "/__cfm_verify", "/a/__cfm_panel_decide", "/a?b=/__cfm_panel_decide", " /__cfm_challenge ", " /a", "/a ",
  "https://h/__cfm_challenge/?", "https://h/__cfm_verify/a", "https://h/__cfm_verify?a=b", "https://h/__cfm_challenge?", "https://h/__cfm_challenge", "http://h/__cfm_verify#a?", "http:///__cfm_verify/a?", "https://h/x/__cfm_verify/a?", "/a\r\nSet-Cookie: x=1", "/\xce\xb1?\xce\xb2=\xff", "/a+b", "/a%2bb",
  "/a#b", "/a?b=c#next=/d", "/%zz%2", "/a?b==c", "/a?next", "/a?next&b", "/cpsess12/a?x=1" }
local function wrap(s, n) for _ = 1, n do s = e(s) end return s end
for _, t in ipairs(TO) do
  for n = 1, 14 do if n < 4 or n == 6 or n == 7 or n == 8 or n > 11 then back("/login/?next=" .. wrap(t, n)) end end
  back("/login/?a=1&next=" .. e(t) .. "&next=/second")
  back("/?next=" .. e("/__cfm_challenge") .. "&next=" .. e(t))
  back("/login/?next=" .. e("https://h/__cfm_verify/?") .. "&next=" .. e(t))
end
for _, s in ipairs { "/login/", "/", "/login/?a=b", "/login/?a=b&c", "/login/?next", "/login/?next=", "/login/?next=&next=/x", "/login/?next&next=/x", "/login/?%6eext=/x", "/login/?=x&next=/y", "/login/?&&&next=/y", "/login/?a=%2&b=%zz",
  "/login/?a=b%26next=/z", "/login/?" .. ("a&"):rep(98) .. "next=/x", "/login/?" .. ("a&"):rep(99) .. "next=/x", "/login/?" .. ("a&"):rep(100) .. "next=/x", "/login/?" .. ("&"):rep(99) .. "next=/x", "/login/?" .. ("&"):rep(100) .. "next=/x",
  "/login/?" .. ("&"):rep(50) .. ("a&"):rep(49) .. "next=/x", "/login/?" .. ("&"):rep(50) .. ("a&"):rep(50) .. "next=/x", "/%6cogin/", "/x/../login/?q", "/login/?next=/a?b=c", "/login/?next=/a%3Fnext%3D/b%26c" } do back(s) end
for _ = 1, 2500 do
  local p = {}
  for i = 1, math.random(1, 4) do
    p[i] = one { "next", "next", "next", "a", "n%65xt", "" } .. one { "=", "=", "=", "" } .. wrap(spoil(one(TO)):gsub("[%c ]", "_"), math.random(1, 3))
  end
  local args = spoil(table.concat(p, "&")):gsub("[%c #]", "_")
  back("/login/?" .. args)
end
