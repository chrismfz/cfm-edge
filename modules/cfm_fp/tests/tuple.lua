-- The other side of tests/tls.rs: cfm_tlsfp.lua next to this file, its value().
-- Run with LuaJIT:
--   luajit tuple.lua <this directory>
-- A line in: protocol, ciphers, curves, ALPN, HTTP version, resumed in hex
-- ("-": the variable is not set). A line out: the tuple in hex ("-": none).
package.path = arg[1] .. "/?.lua"
_G.ngx = { var = {} }
local tlsfp = require "cfm_tlsfp"
local names = { "ssl_protocol", "ssl_ciphers", "ssl_curves", "ssl_alpn_protocol", "server_protocol", "ssl_session_reused" }
for line in io.lines() do
  local i = 0
  for h in line:gmatch("%S+") do
    i = i + 1
    ngx.var[names[i]] = h ~= "-" and h:gsub("..", function(x) return string.char(tonumber(x, 16)) end) or nil
  end
  assert(i == #names)
  local v = tlsfp.value()
  print(v and v:gsub(".", function(c) return string.format("%02x", c:byte()) end) or "-")
end
