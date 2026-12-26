-- The other side of tests/lua.rs: CFM's cfm_ja4.lua, its hello() and then its
-- lookup(), as the edge runs them. Run with LuaJIT:
--   luajit twin.lua <a checkout of chrismfz/cfm>
-- A line in: the ciphers and the extensions in hex ("-": none), the legacy
-- version, 1 for a QUIC connection. A line out: ja4, ja4n, qtp ("-": none).
local bit = require "bit"
local ffi = require "ffi"
local band, bxor, bnot, ror, rshift, tobit = bit.band, bit.bxor, bit.bnot, bit.ror, bit.rshift, bit.tobit

-- resty.sha256 needs nginx's OpenSSL. The constants are the first 32 bits of
-- the fractional parts of the primes' roots; bisected, a double holds them.
local function frac32(p, n)
  local lo, hi = 0, p
  for _ = 1, 100 do
    local mid = (lo + hi) / 2
    if mid ^ n <= p then lo = mid else hi = mid end
  end
  return tobit(math.floor((lo - math.floor(lo)) * 2 ^ 32))
end
local K, H0 = {}, {}
do
  local p = 2
  while #K < 64 do
    local prime = true
    for d = 2, math.floor(math.sqrt(p)) do if p % d == 0 then prime = false break end end
    if prime then
      if #H0 < 8 then H0[#H0 + 1] = frac32(p, 2) end
      K[#K + 1] = frac32(p, 3)
    end
    p = p + 1
  end
end
local function sha256_hex(s)
  local len = #s
  s = s .. "\128" .. string.rep("\0", (55 - len) % 64) .. "\0\0\0\0"
    .. string.char(band(rshift(len * 8, 24), 255), band(rshift(len * 8, 16), 255),
                   band(rshift(len * 8, 8), 255), band(len * 8, 255))
  local h, w = { unpack(H0) }, {}
  for at = 1, #s, 64 do
    for i = 1, 16 do
      local a, b, c, d = s:byte(at + 4 * i - 4, at + 4 * i - 1)
      w[i] = tobit(a * 2 ^ 24 + b * 2 ^ 16 + c * 256 + d)
    end
    for i = 17, 64 do
      local x, y = w[i - 15], w[i - 2]
      w[i] = tobit(w[i - 16] + bxor(ror(x, 7), ror(x, 18), rshift(x, 3)) + w[i - 7]
        + bxor(ror(y, 17), ror(y, 19), rshift(y, 10)))
    end
    local a, b, c, d, e, f, g, i8 = unpack(h)
    for i = 1, 64 do
      local t1 = tobit(i8 + bxor(ror(e, 6), ror(e, 11), ror(e, 25)) + bxor(band(e, f), band(bnot(e), g)) + K[i] + w[i])
      local t2 = tobit(bxor(ror(a, 2), ror(a, 13), ror(a, 22)) + bxor(band(a, b), band(a, c), band(b, c)))
      i8, g, f, e, d, c, b, a = g, f, e, tobit(d + t1), c, b, a, tobit(t1 + t2)
    end
    for i, v in ipairs({ a, b, c, d, e, f, g, i8 }) do h[i] = tobit(h[i] + v) end
  end
  for i = 1, 8 do h[i] = bit.tohex(h[i]) end
  return table.concat(h)
end
assert(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

package.loaded["resty.sha256"] = {
  new = function()
    local s = ""
    return { update = function(_, more) s = s .. more end, final = function() return sha256_hex(s) end }
  end,
}
package.loaded["resty.string"] = { to_hex = function(s) return s end }
package.loaded["resty.lrucache"] = {
  new = function()
    local t = {}
    return { set = function(_, k, v) t[k] = v end, get = function(_, k) return t[k] end }
  end,
}
local conn = ffi.cast("void *", 0x1000)
package.loaded["ngx.ssl"] = {
  get_req_ssl_pointer = function() return conn end,
  raw_client_addr = function() return "\127\0\0\1" end,
  server_port = function() return 443 end,
}
_G.ngx = { var = { binary_remote_addr = "\127\0\0\1", server_port = "443" } }

package.path = arg[1] .. "/configs/lua/?.lua"
local ja4 = require "cfm_ja4"
local function unhex(s)
  return s == "-" and "" or (s:gsub("..", function(h) return string.char(tonumber(h, 16)) end))
end
for line in io.lines() do
  local ciphers, exts, legacy, quic = line:match("^(%S+) (%S+) (%d+) (%d)$")
  ja4._reader = function() return unhex(ciphers), unhex(exts), tonumber(legacy) end
  ngx.var.server_protocol = quic == "1" and "HTTP/3.0" or "HTTP/2.0"
  ja4.hello()
  local a, n, q = ja4.lookup()
  print((a or "-") .. " " .. (n or "-") .. " " .. (q or "-"))
end
