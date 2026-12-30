-- CFM's own log-cfm.lua on requests that twin.rs makes up: `luajit log_twin.lua <a cfm checkout>`. A request is a line of
-- `<name>=<hex>` fields, a TAB between them; the answer is the line the Lua sends, in hex.
local cfm = arg[1]
package.path = cfm .. "/configs/lua/?.lua;" .. package.path
local bit = require "bit"

local function unhex(s) return (s:gsub("%x%x", function(h) return string.char(tonumber(h, 16)) end)) end
-- as lua-nginx-module's
local function unescape(s)
  local out, i, n = {}, 1, #s
  while i <= n do
    local c = s:sub(i, i)
    if c == "+" then c = " "
    elseif c == "%" then
      local h = s:match("^%x%x", i + 1)
      if h then c = string.char(tonumber(h, 16)); i = i + 2 end
    end
    out[#out + 1] = c
    i = i + 1
  end
  return table.concat(out)
end
local tbl = {}
for i = 0, 255 do
  local c = i
  for _ = 1, 8 do c = bit.band(c, 1) == 1 and bit.bxor(bit.rshift(c, 1), 0xEDB88320) or bit.rshift(c, 1) end
  tbl[i] = c
end
local function crc32(s)
  local c = 0xFFFFFFFF
  for i = 1, #s do c = bit.bxor(bit.rshift(c, 8), tbl[bit.band(bit.bxor(c, s:byte(i)), 0xFF)]) end
  c = bit.bxor(c, 0xFFFFFFFF)
  return c < 0 and c + 4294967296 or c
end

local req, sent, timers
_G.ngx = {
  now = function() return 1000 end, log = function(_, ...) error(table.concat({ ... })) end,
  WARN = 1, ERR = 0, INFO = 2, DEBUG = 3, var = {}, header = {}, shared = {}, ctx = {},
  timer = { at = function(_, cb, kind) timers[#timers + 1] = function() cb(false, kind) end return true end },
  socket = { tcp = function()
    return { settimeouts = function() end, connect = function() return true end, setkeepalive = function() return true end,
             close = function() end, send = function(_, p) sent = p return true end }
  end },
  unescape_uri = unescape, crc32_long = crc32,
  re = { find = function() end, match = function() end, gsub = function(s) return s end },
  decode_base64 = function() end,
}
local function lines(all, lower)
  local t, n = {}, 0
  for k, v in all:gmatch("([^\1]*)\2([^\1]*)\1") do
    n = n + 1
    k = lower and k:lower() or k
    if t[k] == nil then t[k] = v
    elseif type(t[k]) == "table" then t[k][#t[k] + 1] = v
    else t[k] = { t[k], v } end
  end
  return t, n
end
ngx.req = {
  get_headers = function(most)
    local t, n = lines(req["%headers"] or "", true)
    if n > most then return t, "truncated" end
    return t
  end,
  get_body_data = function() return req["%body"] end,
  get_uri_args = function(most)
    local t, n = {}, 0
    for p in (req["%args"] or ""):gmatch("[^&]+") do
      local eq = p:find("=", 1, true)
      local k = unescape(eq and p:sub(1, eq - 1) or p)
      local v = eq and unescape(p:sub(eq + 1)) or true
      if k ~= "" then
        n = n + 1
        if n > most then return t, "truncated" end
        if t[k] == nil then t[k] = v
        elseif type(t[k]) == "table" then table.insert(t[k], v)
        else t[k] = { t[k], v } end
      end
    end
    return t
  end,
}
-- CFM's reader of a form is cfm-edge's own (cfm_waf_fields_v1): here the Lua it was, which cfm_waf's tests keep
do
  local reader = assert(loadfile(arg[0]:match("^(.*/)") .. "../../cfm_waf/tests/frozen_fields.lua"))(function() return false end)
  require("cfm_waf_native_request").fields = function(body, names)
    local want, list, has = {}, {}, {}
    for n in names:gmatch("[^,]+") do want[n], list[#list + 1] = true, n end
    local f = reader.php_request_fields("post", "", body, ngx.req.get_headers(1000), want)
    for n, name in ipairs(list) do has[n] = f[name] and true or nil end
    local all = f[list[1]]
    for n = 2, all and #all or 0 do if all[n] ~= all[1] then all = nil break end end
    return has, all and all[1]
  end
end
local m = require "log-cfm"
for l in io.lines() do
  req, sent, timers = {}, nil, {}
  for k, v in (l .. "\t"):gmatch("([^=\t]+)=(%x*)\t") do req[k] = unhex(v) end
  ngx.var = req
  ngx.header = lines(req["%answer"] or "")
  ngx.ctx = { cfm_micro_unstorable = req["%unstorable"] }
  m.log()
  for _, t in ipairs(timers) do t() end
  io.write((sent:gsub(".", function(c) return ("%02x"):format(c:byte()) end)), "\n")
end
