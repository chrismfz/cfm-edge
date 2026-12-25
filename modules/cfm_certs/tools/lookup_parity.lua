-- Runs tests/fixtures/lookup.txt through the edge Lua's own set_cert
-- (CFM edge-native/0002-certificate-store/original/sslcollector.lua), so the native index and the Lua are
-- pinned to the same answers.
--
--   luajit tools/lookup_parity.lua <cfm checkout>/edge-native/0002-certificate-store/original tests/fixtures/lookup.txt
--
-- Entries go into the module's store under the module's own normalize_name
-- (both upvalues of M.set_cert), in fixture order; each query runs the real
-- M.set_cert with a mocked ngx.ssl and reads which pair it set.
local luadir, fixture = arg[1], arg[2]
assert(luadir and fixture, "usage: lookup_parity.lua <cfm configs/lua> <lookup.txt>")

local served
local sni = ""
package.loaded["ngx.ssl"] = {
  server_name = function() return sni end,
  parse_pem_cert = function() return {} end,
  parse_pem_priv_key = function() return {} end,
  clear_certs = function() return true end,
  set_cert = function(d) served = d; return true end,
  set_priv_key = function() return true end,
}
package.loaded["resty.http"] = { new = function() return {} end }
package.loaded["cjson.safe"] = { encode = function() return "{}" end, decode = function() return nil end }
_G.ngx = {
  shared = { sslcache = setmetatable({}, { __index = function() return function() end end }) },
  log = function() end,
  now = function() return 0 end,
  time = function() return 0 end,
  WARN = 1, ERR = 2, INFO = 3, DEBUG = 4, NOTICE = 5,
  timer = { at = function() return true end, every = function() return true end },
  worker = { id = function() return 0 end, pid = function() return 1 end, exiting = function() return false end },
  config = { subsystem = "http" },
  re = { match = function() return nil end },
}
local real_loadfile = loadfile
_G.loadfile = function(p)
  if p:match("cfm_token%.lua$") then return function() return ("a"):rep(48) end end
  return real_loadfile(p)
end
package.path = luadir .. "/?.lua;" .. package.path
local M = require("sslcollector")
_G.loadfile = real_loadfile

local up = {}
for i = 1, 64 do
  local n, v = debug.getupvalue(M.set_cert, i)
  if not n then break end
  up[n] = v
end
local store, normalize = assert(up._store, "no _store"), assert(up.normalize_name, "no normalize_name")

local function unescape(s)
  if s == "%00" then return "" end
  return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
end

local fails, n = 0, 0
for line in io.lines(fixture) do
  local kind, raw, want = line:match("^(%S+)%s+(%S+)%s+(%S+)%s*$")
  if kind and not kind:match("^#") then
    raw = unescape(raw)
    if kind == "exact" or kind == "wild" then
      local name = normalize(raw)
      if name ~= "" then
        store[(kind == "exact" and "e:" or "w:") .. name] = { cert_der = want, key_der = want }
      end
    elseif kind == "q" then
      n = n + 1
      sni, served = raw, nil
      M.set_cert()
      local got = served or "-"
      if got ~= want then
        fails = fails + 1
        io.stderr:write(("FAIL: %s -> %s, want %s\n"):format(line, got, want))
      end
    end
  end
end
print(("lookup parity: %d queries, %d failed"):format(n, fails))
os.exit(fails == 0 and 0 or 1)
