-- The other side of tests/transforms.rs and tests/checks.rs: CFM's own functions,
-- for the transforms and checks that are twins of them. Run by them with LuaJIT:
--   luajit lua_twins.lua <a checkout of chrismfz/cfm>
-- One `<name>\t<hex>` a line in, the value in hex (`nil`: none) out; a check's
-- answer is 1 or 0, rule 402's its tag.
_G.ngx = {
  now = function() return 0 end,
  log = function() end,
  decode_base64 = function() error("only the edge has it: tests/t/cfm_waf.t") end,
  ERR = 0, WARN = 1, INFO = 2,
}
package.path = arg[1] .. "/configs/lua/?.lua"
local u = require("cfm_waf_util")
require("cfm_waf") -- gives the detectors their config
local det = require("cfm_waf_detectors")
-- a local function of CFM's that `f` calls
local function inner(f, name)
  for i = 1, 60 do
    local n, v = debug.getupvalue(f, i)
    if n == name then return v end
  end
  error("no " .. name .. ": renamed? rule 402's checks have to follow")
end
local short_echo = inner(det.detect_upload_content, "has_php_short_echo")
local open_tag_loose = inner(det.detect_upload_content, "php_open_tag_loose")
local bit = { [true] = "1", [false] = "0" }
local checks = {
  php_short_echo = function(s) return bit[short_echo(s)] end,
  -- detect_upload_content's own condition (rule_402 below runs all of it)
  php_opener_loose = function(s)
    return bit[open_tag_loose(s) or s:find("<script%s+language%s*=%s*['\"]?php") ~= nil]
  end,
  rule_402 = function(s)
    return det.detect_upload_content(s, { ["content-type"] = "multipart/form-data; boundary=b" }) or "nil"
  end,
}
local fns = {
  lua_normalize = u.normalize,
  json_unescape_ascii = u.json_unescape_ascii,
  remove_sql_comments = u.strip_sql_comments,
}
for l in io.lines() do
  local name, h = l:match("^(%S+)\t(%x*)$")
  local s = h:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end)
  if checks[name] then
    io.write(checks[name](s), "\n")
  else
    local v = assert(fns[name], name)(s)
    io.write(v and v:gsub(".", function(c) return ("%02x"):format(c:byte()) end) or "nil", "\n")
  end
end
