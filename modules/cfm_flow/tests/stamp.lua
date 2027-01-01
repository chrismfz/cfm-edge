-- The other side of tests/stamp.rs: cfm_tlsfp.lua next to this file, the header that its stamp() sets.
-- Run with LuaJIT:
--   luajit stamp.lua <this directory>
-- A line in: $cfm_tls_tuple, $cfm_ja4, $cfm_ja4n, $cfm_h2fp, $cfm_tls_rtt, $cfm_syn in hex ("-": not set). A line out: the header in hex ("-": none).
package.path = arg[1] .. "/?.lua"
local header
_G.ngx = { var = {}, req = { clear_header = function() header = nil end, set_header = function(_, v) header = v end } }
local tlsfp = require "cfm_tlsfp"
local names = { "cfm_tls_tuple", "cfm_ja4", "cfm_ja4n", "cfm_h2fp", "cfm_tls_rtt", "cfm_syn" }
for line in io.lines() do
  local i = 0
  for h in line:gmatch("%S+") do
    i = i + 1
    ngx.var[names[i]] = h ~= "-" and h:gsub("..", function(x) return string.char(tonumber(x, 16)) end) or nil
  end
  assert(i == #names)
  tlsfp.stamp()
  print(header and header:gsub(".", function(c) return string.format("%02x", c:byte()) end) or "-")
end
