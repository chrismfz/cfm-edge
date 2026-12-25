-- The other side of tests/transforms.rs, tests/checks.rs, tests/hidden.rs, tests/score.rs,
-- tests/names.rs and tests/request.rs: CFM's own functions,
-- for the transforms and checks that are twins of them. Run by them with LuaJIT:
--   luajit lua_twins.lua <a checkout of chrismfz/cfm>
-- One `<name>\t<hex>` a line in, the value in hex (`nil`: none) out; a check's
-- answer is 1 or 0, a rule's its tag.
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
  error("no " .. name .. ": renamed? the checks of rules 402 and 415 have to follow")
end
local short_echo = inner(det.detect_upload_content, "has_php_short_echo")
local open_tag_loose = inner(det.detect_upload_content, "php_open_tag_loose")
local deep = det.detect_upload_content_deep
local binary, shell_like = inner(deep, "bf415_binary_magic"), inner(deep, "bf415_shell_like")
local FORM = { ["content-type"] = "multipart/form-data; boundary=b" }
local bit = { [true] = "1", [false] = "0" }
local checks = {
  php_short_echo = function(s) return bit[short_echo(s)] end,
  -- detect_upload_content's own condition (rule_402 below runs all of it)
  php_opener_loose = function(s)
    return bit[open_tag_loose(s) or s:find("<script%s+language%s*=%s*['\"]?php") ~= nil]
  end,
  rule_402 = function(s)
    return det.detect_upload_content(s, FORM) or "nil"
  end,
  php_short_tag = function(s) return bit[short_echo(s, true)] end,
  -- detect_upload_content_deep's condition where chance does not count
  php_short_tag_code = function(s)
    return bit[short_echo(s, true) and not (binary(s) and not shell_like(s))]
  end,
  -- the tag without the file's extension
  rule_415 = function(s) return (deep(s, FORM) or "nil"):gsub(":.*", "") .. "" end,
  -- the same body as an attachment in Roundcube, where chance does not count
  rule_415_waived = function(s)
    return (deep(s, FORM, "/cpsess1/3rdparty/roundcube/", "_action=upload", "webmail.a.gr") or "nil")
      :gsub(":.*", "") .. ""
  end,
}
-- rules 431, 433, 435 and 436 (tests/hidden.rs): each is one function of CFM's
local hidden = {
  { "php_char_pool", det.detect_php_char_pool_obfuscation },
  { "php_eval_loader_b64", det.detect_php_eval_loader_b64 },
  { "php_concat_call", det.detect_php_concat_funcname_eval },
  { "php_decode_chain", det.detect_php_decode_chain },
}
for _, h in ipairs(hidden) do
  checks[h[1]] = function(s) return bit[h[2](s) ~= nil] end
end
-- the tags of those that hit
function checks.rules_hidden(s)
  local out = {}
  for _, h in ipairs(hidden) do out[#out + 1] = h[2](s) end
  return out[1] and table.concat(out, ",") or "nil"
end
-- rules 403, 404, 405, 412, 417 and 439 (tests/score.rs) on a whole request: its
-- Content-Type lines, each with a \n behind it, a \0, the body
local function request(f)
  return function(s)
    local head, body = s:match("^(%Z*)%z(.*)$")
    local lines = {}
    for l in head:gmatch("([^\n]*)\n") do lines[#lines + 1] = l end
    -- as ngx.req.get_headers() has them: one is a string, several a table
    local ct = lines
    if #lines < 2 then ct = lines[1] end
    return f(body, { ["content-type"] = ct }) or "nil"
  end
end
checks.rule_403 = request(det.detect_upload_obfuscation)
checks.rule_404 = request(det.detect_php_webshell_body)
checks.rule_405 = request(det.detect_script_obfuscation)
checks.rule_412 = request(det.detect_polyglot_upload)
checks.rule_417 = request(function(b, h) return det.detect_php_webshell_body(b, h, 32768) end)
checks.rule_439 = request(det.detect_php_numeric_xor_obfuscation)
-- rules 401 and 414 (tests/names.rs): the kind of name, not the name
local function kind(f, head)
  return request(function(b, h)
    local tag = f(b, h)
    return tag and head .. tag:match("^[%w_]+:([^:]*)"):upper():gsub("[^%w]", "_"):gsub("^_", "")
  end)
end
checks.rule_401 = kind(det.detect_upload_filename, "UPLOAD_FNAME_")
checks.rule_414 = request(function(b, h) return (det.detect_upload_archive_php(b, h) or "nil"):match("^[^:]*") end)
-- rules 104, 336, 410, 413, 602 and 612 (tests/request.rs) on a request without its
-- body: method, path, host and then each header's name and value, its length and a :
-- in front of each
local function asked(f)
  return function(s)
    local v, at = {}, 1
    while at <= #s do
      local n, e = s:match("^(%d+):()", at)
      v[#v + 1], at = s:sub(e, e + n - 1), e + n
    end
    -- as ngx.req.get_headers() has them, and then as CFM trims them
    local h = {}
    for i = 4, #v, 2 do
      local k, old = v[i]:lower(), nil
      old = h[k]
      if old == nil then h[k] = v[i + 1]
      elseif type(old) == "table" then old[#old + 1] = v[i + 1]
      else h[k] = { old, v[i + 1] } end
    end
    h = u.waf_request_headers({ get_headers = function() return h end })
    return f(v[1], v[2], v[3], h) or "nil"
  end
end
checks.rule_104 = asked(function(m, uri, host) return det.detect_secret_file_path(m:lower(), uri, host) end)
checks.rule_336 = asked(function(_, _, _, h) return det.detect_scanner_ua(h) end)
checks.rule_410 = asked(function(_, uri)
  local tag, known = det.detect_webshell_path(uri)
  return not known and tag
end)
checks.rule_413 = asked(function(_, uri)
  local tag, known = det.detect_webshell_path(uri)
  return known and tag
end)
checks.rule_602 = asked(function(_, _, _, h) return det.detect_ip_host(u.header_string(h.host)) and "IP_HOST" end)
checks.rule_612 = asked(function(m, uri, _, h) return det.detect_fetch_metadata_missing(h, m, uri) end)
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
