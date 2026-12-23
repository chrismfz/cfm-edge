-- The other side of tests/transforms.rs: CFM's own functions, for the transforms
-- that are twins of them. Run by it with LuaJIT:
--   luajit lua_twins.lua <a checkout of chrismfz/cfm>
-- One `<transform>\t<hex>` a line in, the value in hex (`nil`: none) out.
_G.ngx = {
  now = function() return 0 end,
  log = function() end,
  decode_base64 = function() error("only the edge has it: tests/t/cfm_waf.t") end,
  ERR = 0, WARN = 1, INFO = 2,
}
package.path = arg[1] .. "/configs/lua/?.lua"
local u = require("cfm_waf_util")
local fns = {
  lua_normalize = u.normalize,
  json_unescape_ascii = u.json_unescape_ascii,
  remove_sql_comments = u.strip_sql_comments,
}
for l in io.lines() do
  local name, h = l:match("^(%S+)\t(%x*)$")
  local v = assert(fns[name], name)((h:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end)))
  io.write(v and v:gsub(".", function(c) return ("%02x"):format(c:byte()) end) or "nil", "\n")
end
