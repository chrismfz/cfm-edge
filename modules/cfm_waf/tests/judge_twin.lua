-- The other side of tests/judge.rs: the check() that CFM's Lua had, told what the engine found. Since the engine
-- decides, it stands in CFM's record (edge-native/0021-waf-verdict), with the rules' modes as they are now.
--   luajit judge_twin.lua <a checkout of chrismfz/cfm> [other]
-- `other`: a node with every setting of its own that the judge has too.
-- In: `Q{…}`, a page of requests (they are numbered as they come), or `C{…}`, a case; a Lua
-- table each. Out: a line for each. The rules' modes are CFM's as shipped but for what a
-- case sets.
local ffi = require("ffi")
local said, evidence = nil, {}
-- a rule logs a client once a minute, which is not what is compared: every look is minutes later
local clock = 0
_G.ngx = {
  now = function() clock = clock + 100; return clock end, time = function() return 1000 end,
  decode_base64 = function() end, var = {}, ctx = {}, ERR = 4, WARN = 5, INFO = 7,
  log = function(_, ...)
    if select(1, ...) == "[cfm_waf] evidence rule=" then
      evidence[#evidence + 1] = select(2, ...) .. "=" .. select(8, ...)
    elseif select(1, ...) == "[cfm_waf] " then
      -- what the caller of the engine says of itself: that it started, an error of the stub's
      local line = table.concat({ ... })
      if line:find("error") then said = line end
    end
  end,
}
package.path = arg[1] .. "/edge-native/0021-waf-verdict/original/?.lua;" .. arg[1] .. "/configs/lua/?.lua"
local hosts = require("cfm_panel_hosts")
hosts.proxy_hosts_reach_panel = function() return true end
if arg[2] == "other" then
  package.preload.cfm_waf_config = function()
    return {
      default_ttl_sec = 71, block_ttl_sec = 72, auth_ttl_sec = 73, auth_wp_login_head_ttl_sec = 74, auth_wp_login_noua_ttl_sec = 75,
      auth_xmlrpc_multicall_ttl_sec = 76, auth_xmlrpc_pingback_ttl_sec = 77, xmlrpc_post_ttl_sec = 78, bad_ua_min_score = 5,
      auth_burst_direct_mode = "logonly", php_file_body_multipart_mode = "challenge", xmlrpc_jetpack_nets = { "203.0.113.0/24", "10.0.0.0/8" },
    }
  end
end
local waf = require("cfm_waf")
local req = require("cfm_waf_native_request")
local det = require("cfm_waf_detectors")
local MODES = require("cfm_waf_modes")
local SET = "0123456789ab"
waf._native_set_loaded(function(_, _, id) return MODES[id] and 1 or 0 end, function() return 19 end)

local case, asked, first, keep
local hit, unread
local function answer(_, _, out)
  local list, nr = case.r or {}, case.nr or {}
  if not first then list, nr = case.wide or {}, {} end
  first = false
  local a, u = hit(#list + 1), unread(#nr + 1)
  keep = { a, u }
  for i, h in ipairs(list) do
    local c = a[i - 1]
    c.id, c.tag.data, c.tag.len, c.value.data, c.value.len, c.number = h[1], h[2], #h[2], h[3], #h[3], h[4]
  end
  for i, id in ipairs(nr) do u[i - 1] = id end
  out.hits, out.hit, out.unread, out.unread_id = #list, a, #nr, u
  return #list + #nr
end
local function rate(rule, kind, len)
  asked[#asked + 1] = "over:" .. rule .. ":" .. kind:sub(1, tonumber(len))
  return case.over and 1000 or 2
end
-- the name tells where it was asked for
local name
local function upload(_, _, _, at, out)
  at = tonumber(at)
  name = case.name and case.name .. (at > 0 and at or "")
  out.leave = case.media and 1 or 0
  out.name.data, out.name.len = name or nil, name and #name or 0
  return 0
end
req._set(answer, function(_, _, id) return MODES[id] and 1 or 0 end, nil, rate, upload)
hit, unread = ffi.typeof("cfm_waf_hit_t[?]"), ffi.typeof("uint32_t[?]") -- declared by _set

local function line()
  local t = {}
  if case.bnr then t[1] = "nr=" .. table.concat(case.bnr, ",") end
  for _, h in ipairs(case.b or {}) do
    t[#t + 1] = ("%d:%s;t=raw;%so=%d;past=%d"):format(h[1], h[2], h[3] and "k=" .. h[3] .. ";" or "", h[4], h[5] and 1 or 0)
  end
  return "v=1 set=" .. SET .. " done=1" .. (t[1] and " " or "") .. table.concat(t, " ")
end

local pages, out = {}, {}
local function run(c)
  case, asked, first, evidence, said = c, {}, true, {}, nil
  waf._evidence_reset()
  ngx.var.cfm_waf_hits = line()
  local shipped = {}
  for id, mode in pairs(c.modes or {}) do
    shipped[id] = MODES[id].mode
    waf.set_rule(MODES[id].name, mode)
  end
  local q = { critical_only = c.critical }
  for k, v in pairs(pages[c.q]) do q[k] = v end
  if c.skip then
    q.skip_rule_ids = {}
    for _, id in ipairs(c.skip) do q.skip_rule_ids[id] = true end
  end
  local ok, _, reason, ttl, action, hits, id = pcall(waf.check, q)
  for rule, mode in pairs(shipped) do waf.set_rule(MODES[rule].name, mode) end
  if not ok then return "raised " .. tostring(_) end
  if said then return "said " .. said end
  local t = { reason and ("%d %s %d %s"):format(id, action, ttl, reason) or "-" }
  for _, h in ipairs(hits or {}) do
    t[#t + 1] = ("%d %s %d %s"):format(h.waf_rule_id, h.action, h.ttl, h.reason)
  end
  -- as cfm.lua goes on with a client who has solved a challenge, by what a node may set for that
  for _, set in ipairs({ { "logonly", "block" }, { "logonly", "logonly" }, { "block", "block" }, { "challenge", "challenge_v2" } }) do
    local a, why, whose, turned = action, reason, id, false
    if reason then
      local h = action == "block" and waf.cleared_headline(hits, id, set[2])
      if h then why, whose = h.reason, h.waf_rule_id end
      a, turned = waf.post_clearance_action(action, why, set[1], set[2])
    end
    t[#t + 1] = reason and ("cleared %d %s %s %s"):format(whose, a, tostring(turned), why) or "cleared -"
  end
  t[#t + 1] = "evidence " .. table.concat(evidence, "\1")
  t[#t + 1] = "asked " .. table.concat(asked, " ")
  return (table.concat(t, "\2"):gsub("[^\1\2 -\126]", function(b) return ("\\x%02x"):format(b:byte()) end))
end
_G.Q = function(q)
  q.headers = q.headers or {}
  pages[#pages + 1] = q
  local webdisk = det.is_webdav_target("", q.host)
  local cfg = waf.get_config()
  return ("panel=%s webdisk=%s limits=%d/%d,%d/%d,%d/%d"):format(tostring(hosts.is_proxy_panel_host(q.host)), tostring(webdisk),
    cfg.auth_window_sec, cfg.auth_burst_threshold, cfg.auth_wp_login_head_window_sec, cfg.auth_wp_login_head_threshold,
    cfg.xmlrpc_post_window_sec, cfg.xmlrpc_post_threshold)
end
_G.C = run
for l in io.lines() do
  io.write(assert(loadstring("return " .. l))(), "\n")
end
