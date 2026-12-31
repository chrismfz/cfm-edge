-- What CFM's real cfm.lua does with a request after the first steps, for made-up answers of all that it asks: middle_cfm.tsv.
--
--   cd <a cfm checkout>; luajit <this file> [how many] [seed] > <cfm-edge>/modules/cfm_flow/tests/middle_cfm.tsv
--
-- A line: what is so (one letter or word a field, in FIELDS' order), a tab, what was asked in which order, what the daemon was told, and the end.
-- tests/middle.rs has cfm-edge's own come to the same. The Lua's other parts are stand-ins; its order is its own.

local N, SEED = tonumber(arg[1] or 4000), tonumber(arg[2] or 7)
math.randomseed(SEED)
package.path = "configs/lua/?.lua;" .. package.path

local f                    -- what is so
local asked, told, out     -- what happened
local method
local function ask(c) if asked:sub(-1) ~= c then asked = asked .. c end end

local SH = {
  get = function() end, set = function() return true end, delete = function() end, incr = function() return 1 end, get_keys = function() return {} end,
  free_space = function() return 1e9 end, safe_set = function() return true end,
  add = function(_, k) if k:sub(1, 5) == "abrs|" then ask("L") return f.spared end return false end,
}
local function none() end
local P = package.loaded
local function quiet(t) return setmetatable(t or {}, { __index = function() return none end }) end
P["cjson.safe"] = { encode = function(t) return t end, decode = none }
P["cfm_filecache"] = { get = function() return {} end }
P["cfm_shdict"] = { incr = function() return 1 end }
P["cfm_panel_hosts"] = quiet { is_session_api = function() return f.panel end, is_proxy_panel_host = function() return f.panel end,
  proxy_hosts_reach_panel = function() return f.panel end }
P["cfm_clearance"] = { validate = function() return f.clear ~= "n", "ok" end, mint = function() return "fresh" end, normalize_host = function(h) return h end,
  panel_scope = function() return "web" end }
P["cfm_bridge_cfg"] = { token = function() return "t" end, get = function() return { fp_policy = f.policies, clearance_refresh = true } end, TOKEN_PATH = "" }
P["cfm_clamav"] = { init = none, notify = function() ask("S") if f.infected then return { block = true, signature = "x" } end end }
P["cfm_rules"] = { wait = function() ask("T") return f.wait and 5 or nil end }
P["cfm_tables"] = { revoked = function() return f.clear == "r" end, deny = function() ask("D") return f.denied == "e" end,
  revoke_over = function() told = told .. "v" end, lockdown = function() return true end, addr = none }
P["cfm_pcw"] = quiet {}
P["cfm_cache"] = { micro_gate = function() return "@page" end, note_skip = none }
P["cfm_waf_util"] = { header_string = function(v) return v end, waf_request_headers = function() return {}, f.waf == "headers", f.waf == "headers" end, waf_body_gate = function() return false end,
  magento_soap_call = none }
P["cfm_post"] = { mode = function() ask("K") if f.kept then return "on" end end, keep = function() return "ntoken" end,
  back = function() if f.back then method = "POST" return "body", "/x?a=1" end end }
P["cfm_ask"] = {}
P["cfm_native"] = { country = function() return "" end, asn = none, asn_first = none, ours = none, flow_compared = none }
P["cfm_fppolicy"] = { lookup_ip = function() ask("D") return f.denied == "d" and "deny" or nil end }
P["cfm_tlsfp"] = { value = none }
P["cfm_waf_excluded"] = { skip_for = function() return f.waf == "excluded" end }
P["cfm_decision"] = {
  plain_target = function() return true end,
  new = function()
    local function tell(what, body)
      -- (capital: under the name of too many logins, not of the hit that heads the verdict)
      local burst = body.waf_rule_id == 501
      if what == "ip_push" then told = told .. (burst and "P" or "p") elseif what == "ok_touch" then told = told .. "t"
      elseif what == "observe" then told = told .. (body.reason == "REPLAYED_POST_RECHALLENGED" and "R" or burst and "O" or "o") end
    end
    return {
      rpc = function(_, what, _, _, body) tell(what, body) end,
      tell = function(_, what, _, body) tell(what, body) end,
      get = function()
        ask("Q")
        local w = { a = "allow", c = "challenge", b = "block", t = "throttle" }
        return { ip_action = w[f.ip], vhost_action = w[f.vhost], rule_action = f.rule ~= "a" and w[f.rule] or nil, policy_deny = f.policy,
          clrrv = f.fresh and 0 or 1, _cache = nil }
      end,
    }
  end,
}
local waf = { enabled = function() return f.waf ~= "off" end, should_push = function() return true end, auth_window_sec = function() return 20 end,
  hits_auth_burst = function() return f.burst and { reason = "WAF_AUTH", waf_rule_id = 501 } or nil end,
  cart_crawl_redirect = function() return f.crawl end, site_own = function() return f.own end, query_without_field = function() return "" end, native_replay = none }
function waf.check()
  ask("W")
  if f.waf == "clean" then return false end
  if f.waf == "waf_no_verdict" then return nil end
  if f.waf == "waf_error" then error("x") end
  local id = f.identity and 337 or 402
  local head = { reason = "WAF_X", ttl = 1, waf_rule_id = id }
  if f.conv then return true, "WAF_X", 1, "challenge", { head }, id, { head, f.waf, true } end
  return true, "WAF_X", 1, f.waf, { head }, id, f.clear == "y" and { head, f.waf, false } or nil
end
P["cfm_waf"] = waf

local header, var = {}, {}
_G.ngx = {
  var = setmetatable({}, { __index = function(_, k) return var[k] end, __newindex = function(_, k, v) var[k] = v end }),
  header = setmetatable({}, { __index = function(_, k) return header[k] end, __newindex = function(_, k, v) header[k] = v end }),
  req = { get_method = function() return method end, get_headers = function() return {} end, read_body = none,
    get_body_data = function() return "abc" end, get_uri_args = function() return {} end, start_time = function() return 0 end, set_uri_args = none },
  shared = { cfm_decisions = SH, cfm_pcw = SH, cfm_fppolicy = SH }, now = function() return 1000 end, time = function() return 1000 end,
  log = function(l, ...) local s = table.concat({ ... }) if l == 1 and not s:find('waf_error', 1, true) and not (f.closed and f.waf == 'waf_error') then io.stderr:write(s, '\n') end end, md5 = function(s) return s end, encode_base64 = function(s) return s end, escape_uri = function(s) return s end, worker = { pid = function() return 1 end },
  timer = { at = none }, HTTP_SEE_OTHER = 303, HTTP_POST = 8, HTTP_INTERNAL_SERVER_ERROR = 500, ERR = 1, WARN = 2, INFO = 3, DEBUG = 4,
  exit = function(c) out = tostring(c) end, exec = function(t) out = "page" end,
  redirect = function(u, c) out = c == 301 and "cart" or "kept" end,
}
local real_open = io.open
local src = assert(real_open("configs/lua/cfm.lua")):read("*a")
local chunk = assert((loadstring or load)(src, "=cfm.lua"))
os.getenv = function(k) if k == "CFM_FAIL_OPEN" and f.closed then return "0" end end

local FIELDS = { "panel", "clear", "back", "forced", "floor", "policies", "waf", "conv", "identity", "burst", "crawl", "spared", "infected", "denied", "ip", "vhost", "rule",
  "policy", "fresh", "kept", "wait", "closed", "own" }
local function one(t) return t[math.random(#t)] end
local function yes(p) return math.random() < p end
local seen, n = {}, 0
while n < N do
  local hit
  f = { panel = yes(0.02), clear = one { "n", "n", "y", "r" }, back = yes(0.3), forced = yes(0.1), floor = yes(0.15), policies = yes(0.85),
    waf = one { "off", "excluded", "headers", "clean", "clean", "clean", "waf_no_verdict", "waf_error", "logonly", "logonly", "logonly", "logonly", "block", "challenge" },
    infected = yes(0.1), denied = one { "n", "n", "n", "n", "e", "d" }, ip = one { "a", "a", "a", "c", "b" }, vhost = one { "a", "a", "a", "c", "b" }, rule = one { "a", "a", "t", "c", "b" },
    policy = yes(0.5), fresh = yes(0.5), kept = yes(0.5), wait = yes(0.5), spared = yes(0.5), closed = yes(0.1), own = false, conv = false, identity = false, burst = false, crawl = false }
  hit = f.waf == "logonly" or f.waf == "block" or f.waf == "challenge"
  if hit then f.identity, f.burst, f.crawl = yes(0.3), yes(0.3), yes(0.2) f.own = f.waf == "block" and yes(0.3) end
  -- (a client that is cleared meets no challenge: cfm-edge says what becomes of it)
  if f.clear == "y" and hit then f.conv = f.waf ~= "challenge" and yes(0.5) if f.waf == "challenge" then f.waf = "logonly" f.conv = true end end
  -- the daemon's own word on a deny is asked only for a client that is cleared; for another it is in its decision
  if f.denied == "d" and f.clear ~= "y" then f.denied = "n" end
  if f.back then f.kept = false end
  local l = {}
  for i, k in ipairs(FIELDS) do local v = f[k] l[i] = v == true and "1" or v == false and "0" or v end
  l = table.concat(l, " ")
  if not seen[l] then
    seen[l] = true
    n = n + 1
    asked, told, out, header = "", "", "site", {}
    var = { host = "a.example", uri = "/x", request_uri = "/x?a=1", args = "a=1", scheme = "https", remote_addr = "192.0.2.1", realip_remote_addr = "192.0.2.1",
      cfm_flow = "on:" .. (f.floor and "challenge" or ""), cookie_cfm_clearance = "c", cfm_upstream = "cfm_apache", cfm_edge_sc = "", content_type = "text/plain",
      content_length = "3", arg_cfm_rt = f.back and "ntoken" or nil, cfm_force_challenge = f.forced and "1" or "0", server_addr = "127.0.0.1",
      -- what cfm-edge found out by itself
      cfm_middle = "e C" .. (f.clear == "n" and 0 or 1) .. " F" .. (f.forced and 1 or 0) .. " f" .. (f.floor and 1 or 0) .. " D" .. (f.denied == "e" and 1 or 0) }
    ngx.ctx = {}
    method = f.kept and "POST" or "GET" -- one that comes back is a GET first
    P["cfm_cfg"] = nil -- (it reads the environment)
    chunk()
    if out == "site" and var.cfm_pass == "http://cfm_challenge" then out = "challenge" end
    io.write(l, "\t", asked == "" and "-" or asked, " ", told == "" and "-" or told, " ", out, " ", header["X-CFM-Action"] or "-", " ", var.cfm_upstream, "\t", var.cfm_middle, "\n")
  end
end
