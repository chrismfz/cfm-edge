-- Which bodies CFM's real cfm.lua reads, and how much of one its WAF is told to read: body_cfm.tsv.
--
--   cd <a cfm checkout>; luajit <this file> [how many] [seed] > <cfm-edge>/modules/cfm_flow/tests/body_cfm.tsv
--
-- A line: method, path, query, type, length (-: none), buffered, then 1 (read) or 0, and the budget of 1 to 5 (other, form, JSON, XML,
-- multipart). The functions are cut out of cfm.lua, which cannot be loaded for them alone; what they ask is made up.
math.randomseed(tonumber(arg[2] or 7))
package.path = "configs/lua/?.lua;" .. package.path
local var = {}
_G.ngx = { var = var, ctx = {}, log = function() end, unescape_uri = nil }
local util = require("cfm_waf_util")
util.init({ max_scan_len = 9, body_scan_budget = { other = 1, urlencoded = 2, json = 3, xml = 4, multipart = 5 } })
local src = assert(io.open("configs/lua/cfm.lua")):read("*a")
local from = assert(src:find("local function waf_should_read_other", 1, true))
local to = assert(src:find("local function get_req_body_for_waf", from, true))
local head = [[
local wutil, waf_ok, wutil_ok, CFG = ...
local lower = function(s) return string.lower(s or "") end
local function has(s, pat) return s and s ~= "" and string.find(s, pat, 1, true) ~= nil or false end
]]
local read = assert(loadstring(head .. src:sub(from, to - 1) .. "\nreturn waf_should_read_body_or_soap"))(util, true, true, { waf_body_read_max_cl = 1048576 })

-- every word that cfm.lua looks for in a path
local words = {}
for w in src:sub(from, to):gmatch('has%(uri, "([^"]+)"%)') do words[#words + 1] = w end
local function one(t) return t[math.random(#t)] end
local plain = { "/", "/checkout", "/Order/new", "/a.PHP", "/x.php", "/x.phtml", "/x.php/info", "/x.phtml/y", "/files/a", "/files/a/b.php.txt", "/files/x.PHP5", "/x.ph", "/wp-adm/",
  "/uploads/x/y.php", "/soap", "/soap/", "//SOAP//default", "/rest/soap", "/soapy", "/index/soap/v1", "/a/soaps/", "/x.jpg", "/files", "/\206\177.php", "/a b" }
local queries = { "", "", "", "a=1", "wc-ajax=x", "a=1&WC-Ajax=", "xwc-ajax=1", "wc-ajax", "services=1", "wsdl&Services=all", "%73ervices=x", "s+ervices", "%7", "a=%zz&services" }
local types = { "", "application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8", "Application/JSON", "application/vnd.api+json", "text/json", "text/plain",
  "multipart/form-data; boundary=x", "multipart/mixed", "application/octet-stream", "image/png", "application/zip", "text/xml", "application/soap+xml; action=x", "json", "x/jsonp",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/json; x=multipart/form-data", "application/pdf; text/", "application/x-amf" }
local lengths = { "-", "-", "0", "1", "300", "1048575", "1048576", "1048577", "90000000" }
local methods = { "POST", "POST", "POST", "POST", "PUT", "PATCH", "GET", "HEAD", "DELETE", "OPTIONS", "PROPFIND", "post" }

local seen, n = {}, 0
local function line(m, p, q, t, l, b)
  local k = table.concat({ m, p, q, t, l, b }, "\t")
  if seen[k] then return end
  seen[k], n = true, n + 1
  ngx.ctx = {}
  for v in pairs(var) do var[v] = nil end
  var.args, var.http_content_type, var.cfm_body_buffered = q, t ~= "" and t or nil, b
  if l ~= "-" then var.http_content_length = l end
  io.write(k, "\t", read(p, m) and 1 or 0, "\t", util.body_budget({ ["content-type"] = t ~= "" and t or nil }), "\n")
end
-- each word by itself, where nothing else has the body read
for _, w in ipairs(words) do line("POST", "/a" .. w .. "x", "", "image/png", "-", "") line("PUT", "/a" .. w:upper(), "", "image/png", "-", "1") end
while n < tonumber(arg[1] or 2500) do
  line(one(methods), math.random() < 0.3 and one(words) or one(plain), one(queries), one(types), one(lengths), one { "", "1" })
end
