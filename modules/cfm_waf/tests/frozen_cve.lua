-- CFM's Lua twins of the CVE rules, as they were when CFM took them out (chrismfz/cfm
-- edge-native/0013-waf-cve-rules has them too, with their comments, why, and how to put them
-- back): 10001 to 10014, 10016 to 10034, 10036 to 10045. FROZEN, as frozen_request.lua:
-- tests/requests.rs and heads.rs compare the engine with them. A rule that is changed on purpose
-- leaves this file, and its line in `check` below and the test; its cases by hand stay.
-- The readers of a form and of a multipart body are a copy too (tests/fields.rs compares the
-- engine's with the ones CFM has). `det`: frozen_upload.lua, whose detectors of rules 401, 402 and
-- 414 some of these ask. The limits as CFM ships them.
local det = ...
local util = require("cfm_waf_util")
local has, header_string, lower, cap, normalize = util.has, util.header_string, util.lower, util.cap, util.normalize
local strip_host_port, body_budget, url_decode_once = util.strip_host_port, util.body_budget, util.url_decode_once
local CFG = { uri_scan_len = 8192, max_scan_len = 2048 }
local _M = { trim_ows = util.trim_ows }

local function has_dotdot_segment(v)
  local s = "/" .. v:gsub("\\", "/") .. "/"
  return s:find("/%.%./") ~= nil
end

local function php_var_name(k)
  local z = k:find("\0", 1, true)
  if z then k = k:sub(1, z - 1) end
  k = k:gsub("^ +", "")
  local b = k:find("[", 1, true)
  if not b then return (k:gsub("[ %.]", "_")) end
  local base = k:sub(1, b - 1):gsub("[ %.]", "_")
  if k:find("]", b + 1, true) then return base end
  return base .. "_" .. k:sub(b + 1):gsub("[ %.%[]", "_")
end

local function _form_unescape(s)
  return url_decode_once((s:gsub("%+", " ")))
end

local function each_form_pair(s, src, fn)
  for part in s:gmatch("[^&]+") do
    local eq = part:find("=", 1, true)
    local k, v
    if eq then k, v = part:sub(1, eq - 1), part:sub(eq + 1) else k, v = part, "" end
    if k:find("[%%+]") then k = _form_unescape(k) end
    fn(k, v, src, true)
  end
end

local function php_media_type(ct_raw)
  return lower((ct_raw or ""):match("^[^;, ]*"))
end

local GETWORD_CLASS = { [";"] = "[;\"']", ["="] = "[=\"']" }
local function php_ap_getword(s, i, stop)
  local n, j = #s, i
  while j <= n do
    local k = s:find(GETWORD_CLASS[stop], j)
    if not k then break end
    local c = s:sub(k, k)
    if c == stop then
      local e = k
      while s:sub(e + 1, e + 1) == stop do e = e + 1 end
      return s:sub(i, k - 1), e + 1
    end
    local p = k + 1
    while true do
      local q = s:find(c, p, true)
      if not q then return s:sub(i), n + 1 end
      p = q + 1
      if s:sub(q - 1, q - 1) ~= "\\" then break end
    end
    j = p
  end
  return s:sub(i), n + 1
end

local function php_ap_getword_conf(s, i)
  i = s:find("%S", i)
  if not i then return "" end
  local q = s:sub(i, i)
  local str, cls
  if q == '"' or q == "'" then
    str, cls = s:sub(i + 1), "[\\" .. q .. "]"
  else
    str, cls, q = s:match("^%S*", i), "\\", nil
  end
  local out, j, n = {}, 1, #str
  while j <= n do
    local k
    if q then k = str:find(cls, j) else k = str:find(cls, j, true) end
    if not k then out[#out + 1] = str:sub(j); break end
    out[#out + 1] = str:sub(j, k - 1)
    local c = str:sub(k, k)
    if c == q then break end
    local nx = str:sub(k + 1, k + 1)
    if nx == "\\" or (q and nx == q) then
      out[#out + 1] = nx; j = k + 2
    else
      out[#out + 1] = c; j = k + 1
    end
  end
  return table.concat(out)
end

local function php_mp_boundary(ct_raw)
  local s = ct_raw:find("boundary", 1, true) or lower(ct_raw):find("boundary", 1, true)
  if not s then return nil end
  local eq = ct_raw:find("=", s + 8, true)
  if not eq then return nil end
  local rest = ct_raw:sub(eq + 1)
  if rest:sub(1, 1) == '"' then
    local q = rest:find('"', 2, true)
    return q and rest:sub(2, q - 1) or nil
  end
  return rest:match("^[^,;]*")
end

local MP_FILLUNIT = 5120
local function mp_get_line(b, p, n)
  if p > n then return nil end
  local lim = p + MP_FILLUNIT - 1
  local le = b:find("\n", p, true)
  local line, nxt
  if le and le <= lim then
    local e = le - 1
    if e >= p and b:byte(e) == 13 then e = e - 1 end
    line, nxt = b:sub(p, e), le + 1
  elseif n - p + 1 >= MP_FILLUNIT then
    local z = b:find("\0", p, true)
    line, nxt = b:sub(p, (z and z <= lim) and z - 1 or lim), lim + 1
  else
    return nil
  end
  local z = line:find("\0", 1, true)
  if z then line = line:sub(1, z - 1) end
  return line, nxt
end

local MP_MAX_FILE_UPLOADS = 20
local function mp_upload_name_ok(name)
  if not name then return true end
  local c = 0
  for i = 1, #name do
    local ch = name:sub(i, i)
    if ch == "[" then
      c = c + 1
    elseif ch == "]" then
      c = c - 1
      local nx = name:sub(i + 1, i + 1)
      if nx ~= "" and nx ~= "[" then return false end
    end
    if c < 0 then return false end
  end
  return c == 0
end
local function mp_part_head(b, p, n, max_lines)
  local hdrs, cur, lines = {}, nil, 0
  while true do
    local l, np = mp_get_line(b, p, n)
    if not l then break end
    p = np
    if l == "" then break end
    lines = lines + 1
    if max_lines and lines > max_lines then break end
    local c1 = l:sub(1, 1)
    local colon = (not c1:find("^%s")) and l:find(":", 1, true)
    if colon then
      cur = { k = lower(l:sub(1, colon - 1)), v = { (l:sub(colon + 1):gsub("^%s+", "")) } }
      hdrs[#hdrs + 1] = cur
    elseif cur then
      cur.v[#cur.v + 1] = l
    end
  end
  local cd
  for _, h in ipairs(hdrs) do
    if h.k == "content-disposition" then cd = table.concat(h.v); break end
  end
  if not cd then return p, false, nil, nil, lines end
  local name, filename
  local i = cd:find("%S") or #cd + 1
  while i <= #cd do
    local pair
    pair, i = php_ap_getword(cd, i, ";")
    i = cd:find("%S", i) or #cd + 1
    if pair:find("=", 1, true) then
      local key, j = php_ap_getword(pair, 1, "=")
      local lk = lower(key)
      if lk == "name" then name = php_ap_getword_conf(pair, j)
      elseif lk == "filename" then filename = php_ap_getword_conf(pair, j) end
    end
  end
  return p, true, name, filename, lines
end

local function mp_value(b, p, n, nextb, bound, lastlf)
  local cut = bound
  if not cut then
    local k
    if lastlf == nil then k = b:find("\n[^\n]*$", p)
    elseif lastlf and lastlf >= p then k = lastlf end
    if k and n - k + 1 < #nextb and nextb:sub(1, n - k + 1) == b:sub(k) then cut = k end
  end
  local v = b:sub(p, (cut or n + 1) - 1)
  if cut and v:sub(-1) == "\r" then v = v:sub(1, -2) end
  return v
end

local function mp_strtoll(v)
  return tonumber((v or ""):match("^%s*([+-]?%d+)")) or 0
end

local function multipart_parse(b, ct_raw, fn, on_file, max_uploads, stat)
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return 0, false end -- an EMPTY boundary is valid to PHP: parts split on `--` lines
  local B, nextb = "--" .. bnd, "\n--" .. bnd
  local n, p = #b, 1
  local uploads, mfs, cut_short, refused = 0, 0, false, false
  while true do
    local line
    repeat
      line, p = mp_get_line(b, p, n)
      if not line then
        if stat then stat.stop = "end" end
        return uploads, cut_short
      end
    until line == B
    if stat then stat.parts = (stat.parts or 0) + 1 end
    local has_cd, name, filename
    p, has_cd, name, filename = mp_part_head(b, p, n)
    if has_cd then
      if not name and not filename then
        if stat then stat.stop, stat.at = "garbled", p end
        return uploads, cut_short
      end
      local bound = b:find(nextb, p, true)
      if filename and on_file then on_file(filename, name, p, (bound or n + 1) - 1) end
      if name and not filename and name ~= "" then
        local is_mfs = lower(name) == "max_file_size"
        if fn or is_mfs then
          local v = mp_value(b, p, n, nextb, bound)
          if fn then fn(name, v) end
          if is_mfs then mfs = mp_strtoll(v) end
        end
      end
      local kept = true
      if filename then
        refused = refused or not mp_upload_name_ok(name)
        if refused then
          kept = false
        elseif filename == "" then
          kept = false
        else
          uploads = uploads + 1
          kept = uploads <= max_uploads
          if kept and mfs ~= 0 and (bound or n + 1) - p > mfs then cut_short = true end
        end
      end
      if kept then p = bound or n + 1 end -- else: line by line from here
    end
  end
end

local function mp_boundary_lines(b, bnd, visit)
  local B = "--" .. bnd
  local n, pos, last = #b, 1, nil
  while true do
    local s = b:find(B, pos, true)
    if not s then return end
    local c = b:byte(s + #B)
    if c == 10 or c == 13 or c == 0 or #B == MP_FILLUNIT then
      local l, hs = mp_get_line(b, s, n)
      if l == B and hs ~= last then
        last = hs
        if visit(hs) then return end
      end
    end
    pos = s + 1
  end
end

local MP_RESCUE_MAX_LINES = 17
local function multipart_rescue(b, ct_raw, fn, on_file)
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return end
  local nextb, n = "\n--" .. bnd, #b
  local nb_at, nb_from, nb_none = nil, 0, nil
  local function next_bound(p)
    if nb_none and p >= nb_none then return nil end
    if not (nb_at and nb_at >= p and nb_from <= p) then
      nb_at, nb_from = b:find(nextb, p, true), p
      if not nb_at then nb_none = p end
    end
    return nb_at
  end
  local lastlf = b:find("\n[^\n]*$") or false
  local left, over = 3 * n + 8192, false
  mp_boundary_lines(b, bnd, function(hs)
    local p, has_cd, name, filename = mp_part_head(b, hs, n, MP_RESCUE_MAX_LINES)
    left = left - (p - hs)
    if left < 0 then over = true; return true end
    if not has_cd or (not name and not filename) then return false end
    local bound = next_bound(p)
    left = left - ((bound or n + 1) - p) - 32
    if left < 0 then over = true; return true end
    if filename and on_file then on_file(filename, name, p, (bound or n + 1) - 1) end
    if fn and name and not filename and name ~= "" then fn(name, mp_value(b, p, n, nextb, bound, lastlf)) end
    return false
  end)
  return over
end

local each_multipart_field
do
local MPF = {}  -- body, ct, events, again, over (in a block: the chunk is at Lua's 200 locals)
function each_multipart_field(b, ct_raw, fn, on_file)
  if not (b == MPF.body and ct_raw == MPF.ct) then
    local ev = {}
    local function rec_field(name, v) ev[#ev + 1] = { false, name, v } end
    local function rec_file(fname, name, s, e) ev[#ev + 1] = { true, fname, name, s, e } end
    local uploads, cut_short = multipart_parse(b, ct_raw, rec_field, rec_file, MP_MAX_FILE_UPLOADS)
    local again, over = false, false
    if uploads > MP_MAX_FILE_UPLOADS then
      local _, c2 = multipart_parse(b, ct_raw, rec_field, rec_file, math.huge)
      cut_short, again = cut_short or c2, true
    end
    if cut_short then over = multipart_rescue(b, ct_raw, rec_field, rec_file); again = true end
    MPF.body, MPF.ct, MPF.events, MPF.again, MPF.over = b, ct_raw, ev, again, over
  end
  local ev, again, over = MPF.events, MPF.again, MPF.over
  for i = 1, #ev do
    local x = ev[i]
    if x[1] then
      if on_file then on_file(x[2], x[3], x[4], x[5]) end
    elseif fn then
      fn(x[2], x[3])
    end
  end
  return again, over
end
end
function _M.php_multipart_joined(body, ct_raw)
  return each_multipart_field(body or "", ct_raw or "", nil, nil)
end

local function php_content_type(headers)
  local v = headers and (headers["Content-Type"] or headers["content-type"])
  if type(v) == "table" then
    local parts = {}
    for _, s in ipairs(v) do
      s = type(s) == "string" and _M.trim_ows(s) or ""
      if s ~= "" then parts[#parts + 1] = s end
    end
    return table.concat(parts, ", ")
  end
  return type(v) == "string" and _M.trim_ows(v) or ""
end

local fp_body, fp_ct, fp_parts, fp_names
local function php_multipart_parse(body, ct_raw)
  if body == fp_body and ct_raw == fp_ct then return fp_parts, fp_names end
  local parts, names = {}, {}
  each_multipart_field(body, ct_raw, function(name)
    names[lower(name)] = true
  end, function(fname, name, s, e)
    parts[#parts + 1] = { fname, s, e }
    if name then names[lower(name)] = true end
  end)
  fp_body, fp_ct, fp_parts, fp_names = body, ct_raw, parts, names
  return parts, names
end
local function php_file_parts(body, ct_raw)
  return (php_multipart_parse(body, ct_raw))
end
function _M.php_file_names(body, ct_raw)
  local out = {}
  for _, f in ipairs(php_file_parts(body, ct_raw)) do out[#out + 1] = f[1] end
  return out
end

local function each_request_field(method, args, body, headers, fn, skip)
  if args and args ~= "" and not (skip and skip(args)) then each_form_pair(args, "args", fn) end
  if method ~= "post" or not body or body == "" then return end
  local ct_raw = php_content_type(headers)
  local mt = php_media_type(ct_raw)
  if mt == "multipart/form-data" then
    each_multipart_field(body, ct_raw, function(k, v) fn(k, v, "body", false) end)
  elseif mt == "application/x-www-form-urlencoded" and not (skip and skip(body)) then
    each_form_pair(body, "body", fn)
  end
end

_M.PHP_FIELDS_WANT = {
  pagename = true, action = true, string_ids = true, ["trp-edit-translation"] = true,
  user_login = true, wc_reset_password = true, ["woocommerce-lost-password-nonce"] = true,
  rest_route = true, _method = true,
  results = true,  -- rule 10034
  callback = true,  -- rule 10036
}

local function want_hints(want)
  local h = {}
  for name in pairs(want) do
    local parts = {}
    for p in name:gmatch("[^_]+") do parts[#parts + 1] = p end
    h[#h + 1] = parts
  end
  return h
end

local function holds_hint(d, hints)
  for _, parts in ipairs(hints) do
    local all = true
    for _, p in ipairs(parts) do
      if not d:find(p, 1, true) then all = false; break end
    end
    if all then return true end
  end
  return false
end

local SOURCE_PREFILTER_MIN = 4096
local function source_lacks(hints)
  return function(s)
    if #s < SOURCE_PREFILTER_MIN then return false end
    return not holds_hint(lower(s:find("[%%+]") and _form_unescape(s) or s), hints)
  end
end

function _M.php_request_fields(method, args, body, headers, want)
  local f = {}
  each_request_field(method, args, body, headers, function(k, v, src, enc)
    local name = k:find("[%z %.%[]") and php_var_name(k) or k
    if want then
      name = lower(name)
      if not want[name] then return end
    end
    if enc and v:find("[%%+]") then v = _form_unescape(v) end
    local t = f[name]
    if not t then t = { srcs = {} }; f[name] = t end
    t[#t + 1] = v
    t.srcs[#t] = src
  end, want and source_lacks(want_hints(want)))  -- hints from `want` as it is now: never stale
  return f
end

function _M.query_without_field(args, name)
  if not args or args == "" then return "", 0 end
  local kept, dropped = {}, 0
  for part in args:gmatch("[^&]+") do
    local eq = part:find("=", 1, true)
    local k = eq and part:sub(1, eq - 1) or part
    if k:find("[%%+]") then k = _form_unescape(k) end
    if k:find("[%z %.%[]") then k = php_var_name(k) end
    if k == name then dropped = dropped + 1 else kept[#kept + 1] = part end
  end
  return table.concat(kept, "&"), dropped
end

local function request_fields(method, args, body, headers, get_fields)
  if get_fields then return get_fields() end
  return _M.php_request_fields(method, args, body, headers, _M.PHP_FIELDS_WANT)
end

local function field_gate_open(method, args, body, headers, _nab, word, value_word)
  if not _nab then return true end
  local bn = body_budget(headers)
  if #(args or "") > bn or #(body or "") > bn then return true end
  if not value_word and method == "post" and body and body ~= ""
     and php_media_type(php_content_type(headers)) == "multipart/form-data" then
    return true
  end
  return has(_nab, word)
end

local NAME_HEAD = 96
function _M.detect_cve_wp_pagename_traversal(uri, method, args, body, headers, _nab, get_fields)
  if not field_gate_open(method, args, body, headers, _nab, "pagename") then return nil end

  local f = request_fields(method, args, body, headers, get_fields)
  local t = f.pagename
  local found
  for i, v in ipairs(t or {}) do
    if has_dotdot_segment(normalize(v)) then
      if t.srcs[i] == "args" then return "ARG" end
      found = "BODY"
    end
  end
  if found then return found end

  if method ~= "post" or not body or body == "" then return nil end
  if not has(lower(php_content_type(headers)), "multipart/form-data") then return nil end
  local bn = body_budget(headers)
  if _nab and #(args or "") <= bn and #body <= bn and not has(_nab, "pagename") then return nil end
  local b  = cap(body, bn)
  local lb = lower(b)
  local pos = 1
  local hs, he, checked_he
  while true do
    local _, e = lb:find("[^%w_]name%s*=%s*", pos)
    if not e then break end
    pos = e + 1
    local q = lb:sub(pos, pos)
    local name
    local ns = pos
    local cont
    if q == '"' or q == "'" then
      ns = lb:find("[^ ]", pos + 1) or (#lb + 1)
      name = lb:sub(ns, ns + NAME_HEAD - 1):match(q == '"' and '^[^";%s]*' or "^[^';%s]*")
      local nb = lb:sub(ns + #name, ns + #name)
      cont = nb ~= "" and nb ~= q and nb ~= "\r" and nb ~= "\n"
    else
      name = lb:sub(pos, pos + NAME_HEAD - 1):match("^[^;%s]*")
      cont = #name == NAME_HEAD and lb:find("^[^;%s]", pos + #name) ~= nil
    end
    if ns + #name > pos then pos = ns + #name end
    local c1 = name:sub(1, 1)
    local nn = (c1 == "%" or (c1 == "p" and (name:sub(1, 8) == "pagename" or name:find("%", 1, true))))
               and normalize(name)
    if nn and php_var_name(nn) == "pagename"
       and not (cont and nn:gsub("^ +", "") == "pagename") then
      if not hs or hs < pos then hs, he = b:find("\r?\n\r?\n", pos) end
      if not hs then break end
      if he ~= checked_he then
        checked_he = he
        local v = b:match("^[^\r\n]*", he + 1)
        if v and has_dotdot_segment(normalize(v)) then return "BODY" end
      end
    end
  end
  return nil
end

_M._DRUPAL_RENDER_KEYS = { "region_callback", "post_render", "pre_render", "lazy_builder", "access_callback" }

do  -- own block: the module is at Lua's 200-locals limit
local function drupal_render_key_in_name(name)
  if not name:find("#", 1, true) then
    if not name:find("%", 1, true) then return nil end
    name = _form_unescape(name)                -- double-encoded `%2523`
    if not name:find("#", 1, true) then return nil end
  end
  name = lower(name)
  local keys = _M._DRUPAL_RENDER_KEYS
  for i = 1, #keys do
    if name:find("[#" .. keys[i] .. "]", 1, true) then return keys[i] end
  end
  return nil
end

local function json_unescape(j)
  if not j:find("\\", 1, true) then return j end
  return (j:gsub("\\(.)(%x?%x?%x?%x?)", function(c, hex)
    if c == "u" and #hex == 4 then
      local cp = tonumber(hex, 16)
      if cp < 0x80 and cp ~= 0x22 and cp ~= 0x5c then return string.char(cp) end
      return "\1"
    end
    return "\1" .. hex
  end))
end

local function drupal_render_key_in_json(j, nkeys)
  if not (j:find("#", 1, true) or j:find("\\u", 1, true)) then return nil end
  local raw = not (j:find("\\u0023") or j:find("\\u00[4-7]%x"))
  j = lower(raw and j or json_unescape(j))
  if not j:find("#", 1, true) then return nil end
  local keys = _M._DRUPAL_RENDER_KEYS
  for i = 1, nkeys or #keys do
    local lit = '"#' .. keys[i] .. '"'
    local init = 1
    while true do
      local a, e = j:find(lit, init, true)
      if not a then break end
      if (a == 1 or j:byte(a - 1) ~= 92) and j:find("^%s*:", e + 1) then return keys[i] end
      init = e + 1
    end
  end
  return nil
end

local function json_doc(v)
  return v:find("^%s*[{%[]") ~= nil
end

local drupal_render_skip
do
  local want = {}
  for _, k in ipairs(_M._DRUPAL_RENDER_KEYS) do want[k] = true end
  local hints = want_hints(want)
  drupal_render_skip = function(s)
    if #s < SOURCE_PREFILTER_MIN then return false end
    local d = lower(s:find("[%%+]") and _form_unescape(s) or s)
    if d:find("\\u0023") or d:find("\\u00[4-7]%x") or d:find("%%5cu00[2-7]%x") then return false end
    return not holds_hint(d, hints)
  end
end

local JSON_CT = { ["Content-Type"] = "application/json" }

function _M.detect_cve_drupal_render_callback(method, args, body, headers)
  local hit
  each_request_field(method, args, body, headers, function(k, v, _, enc)
    if hit then return end
    hit = drupal_render_key_in_name(k)
    if hit or not v then return end
    if enc and v:find("[%%+]") then v = _form_unescape(v) end   -- as PHP: once
    if lower(k) == "destination" then
      hit = drupal_render_key_in_name(v)
      return
    end
    if not v:find("[#%%\\]") then return end
    if not v:find('"', 1, true) and v:find("%%22") then v = _form_unescape(v) end
    if json_doc(v) then hit = drupal_render_key_in_json(v, 1) end
  end, drupal_render_skip)
  if not hit and (method == "post" or method == "put" or method == "patch")
     and body and body ~= "" then
    local mt = php_media_type(php_content_type(headers)) or ""
    if mt:find("json", 1, true) then
      hit = drupal_render_key_in_json(cap(body, body_budget(headers)))
    elseif mt ~= "multipart/form-data" and mt ~= "application/x-www-form-urlencoded"
       and json_doc(body) then
      hit = drupal_render_key_in_json(cap(body, body_budget(JSON_CT)))
    end
  end
  return hit and hit:upper() or nil
end
end

function _M.detect_cve_fabrik_listfilter_eval(uri, method, args, body, headers, _nab)
  if not field_gate_open(method, args, body, headers, _nab, "eval", true) then return nil end
  local route = has(lower(uri or ""), "fabrik")
  if not route and _nab and not (has(_nab, "fabrik") or has(_nab, "___")) then
    local bn = body_budget(headers)
    if #(args or "") <= bn and #(body or "") <= bn then return nil end
  end
  local set_src, zero, seen_eval_key = nil, false, false
  each_request_field(method, args, body, headers, function(k, v, src, enc)
    local lk = lower(k)
    if enc and v:find("[%%+]") then v = _form_unescape(v) end
    if not route and lk:match("^%s*option$") and lower(v):match("^%s*com_fabrik") then route = true end
    if not lk:find("%[%s*eval%s*%]") then return end
    seen_eval_key = true
    if not route and lk:find("___", 1, true) then route = true end
    if v == "" then return end
    if v == "0" then zero = true; return end
    if not set_src or src == "args" then set_src = src end
  end)
  if not seen_eval_key or not route then return nil end
  if set_src then return set_src == "args" and "EVAL_ARG" or "EVAL_BODY" end
  if zero then return "EVAL_ZERO" end
  return nil
end

local AUTH_BODY_CUT = tonumber(os.getenv("CFM_WAF_BODY_MAX_LEN") or "") or 32768
_M.BODY_CUT = AUTH_BODY_CUT

local function body_was_cut(body, headers)
  local clen_raw = headers and (headers["content-length"] or headers["Content-Length"])
  local clen = tonumber(header_string(clen_raw)) or 0
  return #body >= AUTH_BODY_CUT or clen > #body or (body == "" and clen_raw == nil)
end

local function _cve_sfl_has_exec_ext(s)
  if s:find("%.pht%f[%W]")       then return true end  -- .pht
  if s:find("%.phtml?%f[%W]")    then return true end  -- .phtm / .phtml
  if s:find("%.phar%f[%W]")      then return true end  -- .phar
  if s:find("%.php[0-9]*%f[%W]") then return true end  -- .php / .php3 / .php5 / .php7 / .php56 / .php74 (MultiPHP handlers)
  return false
end

function _M.detect_cve_simple_file_list_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  local u = lower(uri or "")

  if has(u, "/simple-file-list/ee-file-engine.php") then
    local s = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
    if _cve_sfl_has_exec_ext(s) then
      return "RENAME_TO_PHP"
    end
  end

  if has(u, "/simple-file-list/ee-upload-engine.php") then
    if det.detect_upload_content(body, headers) then
      return "UPLOAD_PHP"
    end
  end

  return nil
end

function _M.detect_cve_joomla_jce_profile_import(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  local qs = lower((uri or "") .. "&" .. (args or ""))
  if not has(qs, "com_jce") then return nil end
  if not (has(qs, "profiles.import")
          or has(lower(cap(body or "", CFG.max_scan_len)), "profiles.import")) then
    return nil
  end
  if det.detect_upload_filename(body, headers) then
    return "PROFILE_IMPORT"
  end
  return nil
end

function _M.detect_cve_ninja_forms_fu_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if not has(scope, "nf_fu_upload") then return nil end
  if det.detect_upload_filename(body, headers) then
    return "UPLOAD_PHP"
  end
  local function _trav(v)
    if not v or v == "" then return false end
    return has(v, "../") or has(v, "..\\") or has(v, "..%2f")
        or has(v, "..%5c") or has(v, "%2e%2e")
  end
  if _trav(scope:match("image_jpg=([^&\r\n]*)"))
     or _trav(scope:match('name="image_jpg".-\r?\n\r?\n([^\r\n]*)'))
     or _trav(scope:match("name='image_jpg'.-\r?\n\r?\n([^\r\n]*)")) then
    return "TRAVERSAL"
  end
  return nil
end

function _M.detect_cve_elementor_pro_form_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if not has(scope, "elementor_pro_forms_send_form") then return nil end
  if det.detect_upload_filename(body, headers) then
    return "UPLOAD_PHP"
  end
  return nil
end

function _M.detect_cve_litespeed_privesc(cookie)
  if not cookie or cookie == "" then return nil end
  if cookie:find("^litespeed_hash=") or cookie:find(";%s*litespeed_hash=") then
    return "HASH_COOKIE"
  end
  if cookie:find("^litespeed_role=") or cookie:find(";%s*litespeed_role=") then
    return "ROLE_COOKIE"
  end
  return nil
end

local PYS_COOKIES = {
  pystrafficsource = true, last_pystrafficsource = true,
  pys_landing_page = true, last_pys_landing_page = true,
}
local PYS_LANDING = { pys_landing_page = true, last_pys_landing_page = true }
for _, t in ipairs({ "source", "medium", "campaign", "term", "content" }) do
  PYS_COOKIES["pys_utm_" .. t] = true
  PYS_COOKIES["last_pys_utm_" .. t] = true
end
local PYS_UTM_WANT = { utm_source = true, utm_medium = true, utm_campaign = true, utm_term = true, utm_content = true }

local EXEC_TAGS = { script = true, iframe = true, frame = true, object = true,
                    embed = true, meta = true, base = true }
local function exec_markup(v)
  if not v:find("<", 1, true) then return false end
  local lv = lower(v)
  for tag in lv:gmatch("<(%a[%w%-]*)") do
    if EXEC_TAGS[tag] then return true end
  end
  for el in lv:gmatch("<%a[^>]*") do
    if el:find("[%s/\"']on%a+%s*=") or el:find("[%s/\"']srcdoc%s*=")
       or el:find("javascript:", 1, true) then
      return true
    end
  end
  return false
end

local function attr_breakout(v)
  if not v:find('"', 1, true) then return false end
  local lv = lower(v)
  local inner = lv:match('^"(.*)"$') or lv
  local q = inner:find('"', 1, true)
  if not q then return false end
  local rest = inner:sub(q)
  return rest:find('[%s/"]on%a+%s*=') ~= nil or rest:find('[%s/"]style%s*=') ~= nil
end

local NAMED_REFS = { colon = ":", tab = "\t", newline = "\n", sol = "/", lpar = "(", rpar = ")" }
local function html_unescape(s)
  s = s:gsub("&#[xX](%x+);?", function(h) local n = tonumber(h, 16); return n and n < 256 and string.char(n) or "" end)
  s = s:gsub("&#(%d+);?", function(d) local n = tonumber(d); return n and n < 256 and string.char(n) or "" end)
  s = s:gsub("&(%a+);?", function(n) return NAMED_REFS[lower(n)] end)
  return s
end
local SCRIPT_SCHEMES = { javascript = true, vbscript = true, data = true }
local function landing_script_url(v)
  if not v:find(":", 1, true) and not v:find("&", 1, true) then return false end
  local u = lower(html_unescape(v)):gsub("[%c%s]", ""):gsub('^["\']+', "")
  local scheme = u:match("^(%a[%w+.%-]*):")
  return scheme ~= nil and SCRIPT_SCHEMES[scheme] == true
end

local function header_variants(headers, name, first)
  local out = {}
  if first and first ~= "" then out[#out + 1] = first end
  local h = headers and (headers[name] or headers[name:sub(1, 1):upper() .. name:sub(2)])
  if type(h) == "table" then
    for _, v in ipairs(h) do out[#out + 1] = tostring(v) end
    out[#out + 1] = table.concat(h, ", ")
  elseif type(h) == "string" and h ~= first then
    out[#out + 1] = h
  end
  return out
end

local function referer_host(ref)
  local s = ref:match("^[^?#]*")
  local auth = s:match("^%a[%w+.%-]*://([^/]*)") or s:match("^//([^/]*)")
  if auth then
    auth = auth:match("@([^@]*)$") or auth
    return (auth:gsub(":%d*$", ""))
  end
  local head, port = s:match("^([^/]*):(%d+)$")
  if not head then head, port = s:match("^([^/]*):(%d+)/") end
  if head and #port <= 5 then return head end
  return nil
end

function _M.detect_cve_pixelyoursite_xss(cookie, headers)
  local values = header_variants(headers, "cookie", cookie)
  for _, c in ipairs(values) do
    if c:find("[Pp][Yy][Ss]") then
      for pair in c:gmatch("[^;]+") do
        local eq = pair:find("=", 1, true)
        if eq then
          local k = lower(php_var_name((pair:sub(1, eq - 1):gsub("^%s+", ""))))
          if PYS_COOKIES[k] then
            local v = pair:sub(eq + 1)
            if v:find("%", 1, true) then v = url_decode_once(v) end
            if exec_markup(v) then return "COOKIE_MARKUP" end
            if PYS_LANDING[k] then
              if attr_breakout(v) then return "COOKIE_ATTR_BREAKOUT" end
              if landing_script_url(v) then return "COOKIE_SCRIPT_URL" end
            end
          end
        end
      end
    end
  end
  return nil
end

function _M.detect_cve_pixelyoursite_session_xss(raw_uri, headers, args)
  if raw_uri and raw_uri ~= "" then
    local path = raw_uri:match("^[^?]*")
    if path:find("[<\"]") then
      if exec_markup(path) then return "PATH_MARKUP" end
      if attr_breakout(path) then return "PATH_ATTR_BREAKOUT" end
    end
  end
  for _, ref in ipairs(header_variants(headers, "referer")) do
    if ref:find("<", 1, true) then
      local host = referer_host(ref)
      if host and exec_markup(host) then return "REFERER_HOST_MARKUP" end
    end
  end
  if args and args ~= "" and (args:find("[Uu][Tt][Mm]") or args:find("%", 1, true)) then
    local f = _M.php_request_fields("get", args, "", headers, PYS_UTM_WANT)
    for name in pairs(PYS_UTM_WANT) do
      for _, v in ipairs(f[name] or {}) do
        if exec_markup(v) then return "QUERY_UTM_MARKUP" end
      end
    end
  end
  return nil
end

function _M.detect_cve_revslider(method, args, body, cookie)
  local raw_args = args or ""
  local is_post = (method == "post")
  if not (has(raw_args, "revslider_")
          or (is_post and has(body or "", "revslider_"))) then
    return nil
  end
  local qs = lower(cap(raw_args, CFG.max_scan_len))

  if has(qs, "revslider_show_image")
     and (has(qs, "../") or has(qs, "..%2f") or has(qs, "..%5c")
          or has(qs, "%2e%2e")) then
    return "LFI"
  end

  local scope = is_post and (qs .. "&" .. lower(cap(body or "", CFG.max_scan_len))) or qs
  if has(scope, "revslider_ajax_action") and has(scope, "update_plugin")
     and not has(lower(cookie or ""), "wordpress_logged_in_") then
    return "UPDATE_PLUGIN"
  end
  return nil
end

function _M.detect_cve_w3tc(uri, method, headers, body)
  local ua = lower(header_string((headers or {})["user-agent"]
                              or (headers or {})["User-Agent"] or ""))
  if has(ua, "w3 total cache") then
    return "UA_TOKEN_LEAK"
  end

  if method == "post" then
    local u = lower(uri or "")
    if has(u, "/wp-comments-post.php") or has(u, "/wp-json/wp/v2/comments") then
      local b = lower(cap(body or "", CFG.max_scan_len))
      if has(b, "mfunc") or has(b, "mclude") then
        return "MFUNC"
      end
    end
  end
  return nil
end

function _M.detect_cve_post_smtp(uri, args, cookie)
  local u = lower(uri or "")
  local tag
  if has(u, "/wp-json/post-smtp/") then
    tag = "REST"
  elseif has(args or "", "postman")
     and (u .. "&" .. lower(args or "")):find("postman_%a+_log") then
    tag = "EMAIL_LOG"
  end
  if not tag then return nil end
  if has(lower(cookie or ""), "wordpress_logged_in_") then return nil end
  return tag
end

local FUSION_RCE_FUNCS = {
  "call_user_func", "shell_exec", "system", "passthru", "proc_open", "popen",
  "assert", "create_function", "file_put_contents", "move_uploaded_file",
  "base64_decode", "gzinflate", "phpinfo", "<?php", "<?=",
}

function _M.detect_cve_fusion_builder(uri, method, args, body)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))

  if has(scope, "fusion_form_submit_ajax") and has(scope, "privacy_expiration_action") then
    return "FILE_DELETE"
  end

  if has(scope, "fusion_get_widget_markup") and has(scope, "render_logics") then
    local src = cap((args or "") .. "&" .. (body or ""), CFG.max_scan_len)
    for cand in src:gmatch("render_logics=([^&\r\n]+)") do
      local dec = ngx.decode_base64(url_decode_once(cand))
      if dec and #dec >= 8 then
        local d = lower(dec)
        for _, fn in ipairs(FUSION_RCE_FUNCS) do
          if has(d, fn) then return "RCE" end
        end
      end
    end
  end
  return nil
end

function _M.detect_cve_kirki_forgot_password(uri, method, args, body)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "kirki-forgot-password") then return nil end
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if has(scope, "username") and has(scope, "email") then
    return "FORGOT_PASSWORD"
  end
  return nil
end

local function gform_unique_id_value(b)
  local _, ne = b:find('[Nn]ame="gform_unique_id"')
  if ne then
    local _, be = b:find("\r?\n\r?\n", ne + 1)
    if be then return b:match("^[^\r\n]*", be + 1) end
  end
  return b:match("gform_unique_id=([^&\r\n]*)")
end
_M.gform_unique_id_value = gform_unique_id_value

function _M.detect_cve_gf_multi_uploader(uri, method, args, body)
  if method ~= "post" then return nil end
  if not has(lower((uri or "") .. "&" .. (args or "")), "gf_page=upload") then return nil end
  local val = gform_unique_id_value(body or "")
  if not val then return nil end
  local v = lower(val)
  if (has(v, "../") or has(v, "..%2f") or has(v, "..%5c") or has(v, "%2e%2e"))
     and _cve_sfl_has_exec_ext(v) then
    return "TRAVERSAL_PHTML"
  end
  return nil
end

local function _wp2shell_is_batch_endpoint(uri, args)
  if has(normalize(uri or ""), "batch/v1") then return true end
  return has(normalize(args or ""), "batch/v1")
end
_M.wp2shell_is_batch_endpoint = _wp2shell_is_batch_endpoint

local function _wp2shell_sqli_in_author_param(s)
  for _, key in ipairs({ "author_exclude", "author_not_in" }) do
    for val in s:gmatch(key .. "[%[%]0-9]*=([^\"&\\]*)") do
      if val ~= "" and val:find("[^0-9,%s+]") then
        return true
      end
    end
  end
  return false
end

function _M.detect_cve_wp2shell(nab)
  local s = nab or ""
  if s == "" then return nil end
  if _wp2shell_sqli_in_author_param(s) then
    return "SQLI"
  end
  if s:find('path"%s*:%s*"%\\?/%\\?/%\\?/"') then
    return "DESYNC"
  end
  return nil
end

do
local W2S = { BURNIN = { PATH_CONFUSION = true, NESTED = true } }
_M.WP2SHELL_BURNIN = W2S.BURNIN

function W2S.names_batch(m_lower, uri, args, body, headers, get_fields)
  if _wp2shell_is_batch_endpoint(uri, args) then return true end
  if m_lower ~= "post" or not body or body == "" then return false end
  if not (body:find("[bB][aA][tT][cC][hH]") or body:find("%", 1, true)) then return false end
  local f = request_fields(m_lower, args, body, headers, get_fields)
  for _, r in ipairs(f.rest_route or {}) do
    if has(normalize(r), "batch/v1") then return true end
  end
  return false
end

W2S.METHOD_WANT = { _method = true }
function _M.wp2shell_batch_request(m_lower, uri, args, body, headers, get_fields)
  headers = headers or {}
  if not W2S.names_batch(m_lower, uri, args, body, headers, get_fields) then return false end
  if m_lower == "post" then return true end
  local ov = headers["x-http-method-override"] or headers["X-HTTP-Method-Override"]
  if lower(header_string(ov) or "") == "post" then return true end
  if not args or args == "" then return false end
  local f = _M.php_request_fields("get", args, "", {}, W2S.METHOD_WANT)
  for _, v in ipairs(f._method or {}) do
    if lower(v) == "post" then return true end
  end
  return false
end

function _M.wp2shell_core_route(m_lower, uri, args, body, headers, get_fields)
  if normalize(uri or ""):find("/batch/v1[/\\]*$") then return true end
  if (not args or args == "") and (m_lower ~= "post" or not body or body == "") then return false end
  local f = request_fields(m_lower, args, body, headers or {}, get_fields)
  for _, r in ipairs(f.rest_route or {}) do
    if normalize(r):find("^[/\\]*batch/v1[/\\]*$") then return true end
  end
  return false
end

function W2S.path_tag(p)
  if p == "///" then return "DESYNC" end
  local q = p:find("[?#]")
  local pp = q and p:sub(1, q - 1) or p
  if pp:find("//[/:]") or pp:sub(-2) == "//" then return "PATH_CONFUSION" end
  return nil
end

function W2S.json_paths(s, fn)
  local i, n = 1, #s
  while true do
    local _, b = s:find('"path"%s*:%s*"', i)
    if not b then return nil end
    local k = b + 1
    while k <= n do
      local q = s:find('[\\"]', k)
      if not q then k = n + 1; break end
      if s:byte(q) == 34 then k = q; break end
      k = q + 2
    end
    local tag = fn(s:sub(b + 1, k - 1))
    if tag then return tag end
    i = k + 1
  end
end

function _M.wp2shell_oversize(m_lower, args, body, headers, cookie, unread)
  body, headers = body or "", headers or {}
  local logged_in = cookie ~= nil and (";" .. cookie):find(";%s*wordpress_logged_in_[%w]*=") ~= nil
  if logged_in then
    local n = header_string(headers["x-wp-nonce"] or headers["X-WP-Nonce"])
    logged_in = (n ~= nil and n ~= "")
      or (type(args) == "string" and ("&" .. args):find("&_wpnonce=[^&]") ~= nil)
  end
  local cl_raw = headers["content-length"] or headers["Content-Length"]
  local cl = tonumber(header_string(cl_raw) or "")
  local cut = false
  if m_lower == "post" then
    cut = unread or body_was_cut(body, headers)
  else
    local te = headers["transfer-encoding"] or headers["Transfer-Encoding"]
    cut = unread or te ~= nil or (cl ~= nil and cl > #body) or #body >= AUTH_BODY_CUT
  end

  if not cut then return nil end
  return logged_in and "OVERSIZE:WP_LOGGED_IN" or "OVERSIZE"
end

function _M.detect_cve_wp2shell_shape(m_lower, args, body, headers, cookie, nab, unread, core)
  body, headers, nab = body or "", headers or {}, nab or ""
  local ov = core and _M.wp2shell_oversize(m_lower, args, body, headers, cookie, unread) or nil

  local block_tag, soft_tag
  each_request_field(m_lower, args, body, headers, function(k, v, _, enc)
    if block_tag then return end
    local lk = lower(k):gsub("^ +", "")
    if lk:sub(1, 9) ~= "requests[" then return end
    if lk:find("^requests%[[^%]]*%]%[body%]%[requests%]") then soft_tag = soft_tag or "NESTED" end
    local _, e = lk:find("^requests%[[^%]]*%]%[path%]")
    if e and lk:sub(e + 1, e + 1) ~= "[" then
      local pv = lower(enc and _form_unescape(v) or v)
      if _wp2shell_sqli_in_author_param(pv) then block_tag = "SQLI"; return end
      local t = W2S.path_tag(pv)
      if t == "DESYNC" then block_tag = t
      elseif t then soft_tag = soft_tag or t end
    end
  end)
  if block_tag then return block_tag end
  if ov then return ov end
  if soft_tag then return soft_tag end

  local t = W2S.json_paths(nab, function(p)
    local pt = W2S.path_tag(p)
    return pt == "PATH_CONFUSION" and pt or nil
  end)
  if t then return t end
  local c = 0
  for _ in nab:gmatch('"requests"%s*:%s*%[') do
    c = c + 1
    if c >= 2 then return "NESTED" end
  end
  return nil
end
end

function _M.detect_cve_woocommerce_payments(headers)
  headers = headers or {}
  if headers["x-wcpay-platform-checkout-user"]
     or headers["X-WCPAY-Platform-Checkout-User"]
     or headers["X-Wcpay-Platform-Checkout-User"] then
    return "PLATFORM_CHECKOUT_HDR"
  end
  return nil
end

function _M.detect_cve_gravity_smtp(uri, args, cookie)
  if not (has(uri or "", "gravitysmtp") or has(args or "", "gravitysmtp")) then
    return nil
  end
  local scope = normalize((uri or "") .. "&" .. (args or ""))
  if not has(scope, "gravitysmtp/v1/tests/mock-data") then return nil end
  if has(lower(cookie or ""), "wordpress_logged_in_") then return nil end
  return "MOCK_DATA"
end

function _M.detect_cve_sppagebuilder_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  local qs = lower((uri or "") .. "&" .. (args or ""))
  if not has(qs, "com_sppagebuilder") then return nil end
  if not (has(qs, "asset.upload")
          or has(lower(cap(body or "", CFG.max_scan_len)), "asset.upload")) then
    return nil
  end
  if det.detect_upload_filename(body, headers)   then return "PHP_FILENAME" end
  if det.detect_upload_archive_php(body, headers) then return "PHP_IN_ZIP" end
  if det.detect_upload_content(body, headers)     then return "PHP_CONTENT" end
  return nil
end

do -- rules 10027 / 10028: locals scoped (the file is near the 200-local cap)
  local POLY_NAMES = { customoptions = "co", fileinfo = "fi", base64encodeddata = "b64" }

  local function mmark(seen, name)
    local k = POLY_NAMES[(lower(name):gsub("_", ""))]
    if k then seen[k] = true end
    return seen.co and seen.fi and seen.b64
  end

  local function json_keys_hit(body, seen, mark)
    mark = mark or mmark
    local i, n = 1, #body
    while true do
      local q = body:find('"', i, true)
      if not q then return false end
      local j = q + 1
      while true do
        local k = body:find('["\\]', j)
        if not k then return false end
        if body:sub(k, k) == "\\" then j = k + 2 else j = k; break end
      end
      local after = body:find("[^ \t\r\n]", j + 1)
      if after and body:sub(after, after) == ":"
         and mark(seen, util.json_unescape_ascii(body:sub(q + 1, j - 1))) then
        return true
      end
      i = j + 1
      if i > n then return false end
    end
  end

  local function xml_names_hit(body, seen, mark)
    mark = mark or mmark
    for tag in lower(body):gmatch("<([^<>]*)") do
      local p = tag:find("%S")
      if p and tag:byte(p) == 47 then p = tag:find("%S", p + 1) end
      local name = p and tag:match("^[%w_%.:%-]+", p)
      if name and mark(seen, (name:match("^.*:(.*)$") or name)) then return true end
      for attr in tag:gmatch("%s([%w_%.:%-]+)%s*=") do
        if mark(seen, (attr:match("^.*:(.*)$") or attr)) then return true end
      end
    end
    return false
  end

  local function form_keys_hit(method, args, body, headers, seen, mark)
    mark = mark or mmark
    local hit = false
    each_request_field(method, args, body, headers, function(k)
      if hit then return end
      for key in (k:match("^.*%]") or ""):gmatch("%[([^%]]*)%]") do
        if mark(seen, key) then hit = true; return end
      end
    end)
    return hit
  end

  local function is_rest_path(u)
    if not u then return false end
    local i = u:find("/[Rr][Ee][Ss][Tt]/")
    return i ~= nil and u:find("/[Vv]%d+/", i) ~= nil
  end
  local function is_soap_path(u)
    if not u or not u:find("[Ss][Oo][Aa][Pp]") then return false end
    local p = lower(u):gsub("/+", "/")
    return p:find("/soap/?$") ~= nil or p:find("/soap/", 1, true) ~= nil
  end
  local function webapi_kind(uri, raw)
    if is_rest_path(uri) or is_rest_path(raw) then return "rest" end
    if is_soap_path(uri) or is_soap_path(raw) then return "soap" end
    return nil
  end

  local function cart_save_route(path, method)
    if not path or not is_rest_path(path) then return nil end
    path = lower(path):gsub("/+", "/"):gsub("/$", "")
    local seg, id = path:match("^.-/v%d+/([%w%-]+)/([^/]+)/items$")
    if not seg then seg, id = path:match("^.-/v%d+/([%w%-]+)/([^/]+)/items/.+$") end
    if seg == "guest-carts" or seg == "carts" then
      return "items", seg == "guest-carts" or id == "mine"
    end
    if method == "put" then
      id = path:match("^.-/v%d+/carts/([^/]+)$")
      if id then return "quote", id == "mine" end
    end
    return nil
  end

  local MAGENTO_SOAP_WANT = { services = true }
  local function soap_services(method, args, body, headers)
    local f = _M.php_request_fields(method, args, body, headers, MAGENTO_SOAP_WANT)
    local vals = f.services
    if not vals or #vals == 0 then return nil end
    for _, v in ipairs(vals) do
      local l = lower(v)
      if has(l, "cartitemrepository") or has(l, "cartrepository") then return "cart" end
    end
    return "other"
  end

  local function names_scan(memo, kind, method, args, body, headers, media)
    if memo and memo.scan then return memo.scan[1], memo.scan[2] end
    local seen = {}
    local hit = ((kind == "soap" or has(media, "xml")) and xml_names_hit(body, seen))
             or (has(media, "json") and json_keys_hit(body, seen))
             or form_keys_hit(method, args, body, headers, seen)
    if memo then memo.scan = { hit, seen } end
    return hit, seen
  end

  local function polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if memo and memo.done then return memo.ctx end
    if memo then memo.done = true end
    uri = uri or ""
    local raw = raw_uri and raw_uri:match("^[^?#]*") or nil
    local kind = webapi_kind(uri, raw)
    if not kind then return nil end
    if kind == "rest" and method ~= "post" and method ~= "put" and method ~= "patch" then return nil end
    local c = { kind = kind, body = body or "", media = php_media_type(php_content_type(headers)),
                write = method == "post" or method == "put" or method == "patch" }
    if kind == "rest" then
      for _, p in ipairs({ raw or false, uri }) do
        local r, anon = cart_save_route(p or nil, method)
        if r then c.route = c.route or r; c.anon = c.anon or anon end
      end
    else
      c.services = soap_services(c.write and method or "get", args, c.body, headers)
    end
    c.cartsave = c.route ~= nil or c.services == "cart"
    if memo then memo.ctx = c end
    return c
  end

  function _M.magento_soap_call(uri, args)
    if not is_soap_path(uri) or not args or args == "" then return false end
    local f = _M.php_request_fields("get", args, "", nil, MAGENTO_SOAP_WANT)
    return f.services ~= nil and #f.services > 0
  end

  function _M.detect_cve_magento_polyshell(uri, raw_uri, method, args, body, headers, memo)
    if method ~= "post" and method ~= "put" and method ~= "patch" then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    if not c.cartsave then return nil end
    if names_scan(memo, c.kind, method, args, c.body, headers, c.media) then return "FILE_INFO" end
    return nil
  end

  local function xml_enc_ascii_compatible(enc)
    return enc == "utf-8" or enc == "utf8" or enc == "us-ascii" or enc == "ascii"
        or enc:find("^iso[%-_]?8859") ~= nil or enc:find("^latin") ~= nil
        or enc:find("^windows%-?12%d%d$") ~= nil or enc:find("^cp12%d%d$") ~= nil
        or enc:find("^koi8") ~= nil
        or enc == "shift_jis" or enc == "sjis" or enc == "windows-31j" or enc == "euc-jp"
        or enc == "euc-kr" or enc == "gbk" or enc == "gb2312" or enc == "gb18030" or enc == "big5"
        or enc == "tis-620" or enc == "windows-874" or enc == "macintosh"
  end

  local function declares_body(headers)
    local cl = tonumber(header_string(headers and (headers["content-length"] or headers["Content-Length"])) or "")
    if cl and cl > 0 then return true end
    local te = headers and (headers["transfer-encoding"] or headers["Transfer-Encoding"])
    return te ~= nil and header_string(te) ~= ""
  end

  function _M.detect_cve_magento_polyshell_unseen(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    local maybe_soap_cart = c.kind == "soap" and c.services == nil
    if not c.cartsave and not maybe_soap_cart then return nil end
    local b = c.body
    if b:sub(1, 3) == "\239\187\191" then b = b:sub(4) end
    local lead = b:match("^%s*(.)")
    if maybe_soap_cart and lead ~= "<" then return nil end
    local xml = c.kind == "soap" or has(c.media, "xml")
    if c.write and b ~= "" and c.cartsave then
      if (xml or has(c.media, "json")) and b:find("%z") then return "UNREADABLE" end
      if xml then
        if lead ~= nil and lead ~= "<" then return "UNREADABLE" end
        local decl = lower(b:match("^%s*<%?[Xx][Mm][Ll].-%?>") or "")
        local enc = decl:match("encoding%s*=%s*[\"']([^\"']*)")
        if enc and not xml_enc_ascii_compatible(enc) then return "UNREADABLE" end
        if b:find("<!%s*[Ee][Nn][Tt][Ii][Tt][Yy]") then return "XML_ENTITY" end
        if c.kind == "soap" then
          for tag in b:gmatch("<([^<>]*)") do
            if tag:find(":[Tt][Yy][Pp][Ee]%s*=%s*[\"'][^\"']-[Mm][Aa][Pp]%s*[\"']") then return "UNREADABLE" end
          end
        end
      end
    end
    local cut
    if c.write then cut = body_was_cut(c.body, headers)
    elseif c.kind == "soap" then cut = c.body == "" and declares_body(headers) end
    if not cut then return nil end
    if c.kind == "soap" then
      if c.services == "cart" then return "OVERSIZE" end
      if maybe_soap_cart and c.media == "application/x-www-form-urlencoded" then return "OVERSIZE" end
      return nil
    end
    local _, seen = names_scan(memo, c.kind, method, args, c.body, headers, c.media)
    if seen.co or c.anon then return "OVERSIZE" end
    return nil
  end

  function _M.detect_cve_magento_polyshell_elsewhere(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread or (method ~= "post" and method ~= "put" and method ~= "patch") then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c or c.cartsave then return nil end
    if names_scan(memo, c.kind, method, args, c.body, headers, c.media) then return "FILE_INFO_ELSEWHERE" end
    return nil
  end

  local function cosmic_mark(seen, name)
    if (lower(name):gsub("_", "")) == "sourcedata" then seen.sd = true; return true end
    return false
  end

  local function cosmic_xml_tag(t)
    if t:find("<!entity", 1, true) then return "XML_ENTITY" end
    local i, stop = 1, 0 -- stop: the end of the root name read last
    while true do
      local _, b = t:find("<!doctype", i, true)
      local name = b and t:find("%S", b + 1)
      if not name then break end
      if name >= stop then
        stop = t:find("[%s%[>]", name) or #t + 1
        if stop > name then
          if t:find("^%s+system[%s\"']", stop) then return "XML_DTD" end
          local _, _, sys = t:find("^%s+public%s*[\"'][^\"']*[\"']%s*[\"']([^\"']*)", stop)
          if sys and not sys:find("^https?://www%.w3%.org/") then return "XML_DTD" end
        end
      end
      i = b + 1
    end
    return nil
  end

  local function xml_charref(n)
    n = tonumber(n)
    return (n and n > 0 and n < 128) and string.char(n) or nil
  end

  function _M.detect_cve_magento_cosmicsting(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    local seen = {}
    if ((c.kind == "soap" or has(c.media, "xml")) and xml_names_hit(c.body, seen, cosmic_mark))
       or (has(c.media, "json") and json_keys_hit(c.body, seen, cosmic_mark))
       or form_keys_hit(c.write and method or "get", args, c.body, headers, seen, cosmic_mark) then
      return "SOURCE_DATA"
    end
    if c.kind ~= "rest" or c.body == "" then return nil end
    local b = c.body
    if has(c.media, "json") then
      if b:find("<", 1, true) or b:find("\\u003[cC]") or b:find("\\u0000", 1, true) then
        local t = lower(util.json_unescape_ascii(b)):gsub('\\"', '"')
          :gsub("\\[nrt]", " "):gsub("\\u000[9ad]", " ")
        local tag = cosmic_xml_tag(t)
        if tag then return tag end
        local nonul = t:gsub("\\u0000", "")
        if nonul ~= t and nonul:find("<!", 1, true) then return "XML_DTD" end
      end
    elseif has(c.media, "xml") then
      if b:find("<!", 1, true) or b:find("&", 1, true) then
        local t = lower(b):gsub("&#x(%x+);", function(h) return xml_charref(tonumber(h, 16)) end)
          :gsub("&#(%d+);", xml_charref):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&quot;", '"')
          :gsub("&apos;", "'"):gsub("&amp;", "&")
        local tag = cosmic_xml_tag(t)
        if tag then return tag end
      end
    end
    if c.write and #b > 0 and body_was_cut(b, headers) then
      local p = lower((raw_uri and raw_uri:match("^[^?#]*")) or uri or "")
      local q = lower(uri or "")
      if p:find("/guest%-carts/") or p:find("/carts/mine") or q:find("/guest%-carts/") or q:find("/carts/mine") then
        return "OVERSIZE"
      end
    end
    return nil
  end

  local function reaper_mark(seen, name)
    if (lower(name):gsub("_", "")) == "sessionconfig" then seen.sc = true; return true end
    return false
  end

  function _M.detect_cve_magento_sessionreaper_api(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    local seen = {}
    if ((c.kind == "soap" or has(c.media, "xml")) and xml_names_hit(c.body, seen, reaper_mark))
       or (has(c.media, "json") and json_keys_hit(c.body, seen, reaper_mark))
       or form_keys_hit(c.write and method or "get", args, c.body, headers, seen, reaper_mark) then
      return "SESSION_CONFIG"
    end
    return nil
  end
end

do
  local function sessionreaper_route(uri)
    local u = lower(uri or "")
    local _, e = u:find("/customer/address_file/upload", 1, true)
    if not e then return false end
    local nx = u:sub(e + 1, e + 1)
    return nx == "" or nx == "/"
  end
  _M.sessionreaper_route = sessionreaper_route

  local SR_MARKERS = {
    { "o:", "^o:%+?%d+:\"" }, { "c:", "^c:%+?%d+:\"" },
    { "o%3a", "^o%%3a%d+%%3a%%22" }, { "c%3a", "^c%%3a%d+%%3a%%22" },
  }
  local function sessionreaper_object(s)
    for i = 1, #SR_MARKERS do
      local lit, pat = SR_MARKERS[i][1], SR_MARKERS[i][2]
      local p = s:find(lit, 1, true)
      while p do
        if s:find(pat, p) then return true end
        p = s:find(lit, p + 1, true)
      end
    end
    return false
  end

  local function sessionreaper_stored_name(fname)
    local b = (fname or ""):match("^.*[/\\](.*)$") or fname or ""
    return (lower(b):gsub("[^a-z0-9_%.%-]+", "_"))
  end

  function _M.detect_cve_magento_sessionreaper(uri, method, body, headers, body_unread)
    if body_unread or method ~= "post" or not body then return nil end
    local ct_raw = php_content_type(headers)
    if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
    local on_route = sessionreaper_route(uri)
    if body == "" then
      return (on_route and body_was_cut(body, headers)) and "OVERSIZE" or nil
    end
    local objected = false
    for _, f in ipairs(php_file_parts(body, ct_raw)) do
      local is_sess = sessionreaper_stored_name(f[1]):sub(1, 5) == "sess_"
      if on_route and is_sess then return "SESSION_FILE" end
      if (on_route and not objected) or is_sess then
        if sessionreaper_object(lower(body:sub(f[2], f[3]))) then
          if not on_route then return "OTHER_ROUTE" end
          objected = true
        end
      end
    end
    if not on_route then return nil end
    if body_was_cut(body, headers) then return "OVERSIZE" end
    if objected then return "SESSION_OBJECT" end
    return nil
  end
end

local TRP_RESET_ACTIONS = { lostpassword = true, retrievepassword = true }

local function any_value(f, name, pred)
  local t = f[name]
  if not t then return false end
  for _, v in ipairs(t) do
    if pred((v:gsub("\r", ""))) then return true end
  end
  return false
end

function _M.detect_cve_translatepress_reset_preview(method, args, body, headers, cookie, _nab, get_fields)
  if method ~= "post" then return nil end
  if not field_gate_open(method, args, body, headers, _nab, "trp-edit-translation") then return nil end
  local f = request_fields(method, args, body, headers, get_fields)
  if not f["trp-edit-translation"] then return nil end
  local tag
  if any_value(f, "action", function(v) return TRP_RESET_ACTIONS[v] end) then
    tag = "LOSTPASSWORD"
  elseif f.user_login and (f.wc_reset_password or f["woocommerce-lost-password-nonce"]) then
    tag = "WC_LOSTPASSWORD"
  end
  if not tag then return nil end
  return tag, has(lower(cookie or ""), "wordpress_logged_in_")
end

function _M.detect_cve_translatepress_id_lookup(method, args, body, headers, cookie, _nab, get_fields)
  if has(lower(cookie or ""), "wordpress_logged_in_") then return nil end
  if not field_gate_open(method, args, body, headers, _nab, "trp_get_translations_regular", true) then
    return nil
  end
  local f = request_fields(method, args, body, headers, get_fields)
  if not any_value(f, "action", function(v) return v == "trp_get_translations_regular" end) then
    return nil
  end
  if any_value(f, "string_ids", function(v) return v:find("[^%s%[%]]") ~= nil end) then return "STRING_IDS" end
  return nil
end

do
local SNEEIT_ACTIONS = {
  sneeit_articles_pagination = true,
  sneeit_compact_menu_mega_content = true,
}
local SNEEIT_DANGEROUS = {}
for name in ([[
  system exec shell_exec passthru popen proc_open pcntl_exec assert
  create_function call_user_func call_user_func_array forward_static_call
  forward_static_call_array array_map array_filter array_walk
  array_walk_recursive array_reduce usort uasort uksort iterator_apply
  preg_replace preg_replace_callback register_shutdown_function
  register_tick_function set_error_handler set_exception_handler
  spl_autoload_register ob_start
  file_put_contents file_get_contents fopen fwrite fputs readfile
  show_source highlight_file copy rename unlink rmdir mkdir chmod chown
  symlink link touch tempnam move_uploaded_file glob scandir opendir
  parse_str extract putenv getenv ini_set ini_alter dl phpinfo
  unserialize maybe_unserialize
  mail wp_mail fsockopen pfsockopen stream_socket_client curl_exec
  wp_insert_user wp_create_user wp_update_user wp_set_password
  wp_set_current_user wp_set_auth_cookie wp_delete_user
  add_option update_option delete_option
  add_site_option update_site_option delete_site_option
  add_user_meta update_user_meta get_users get_userdata get_user_by
  activate_plugin activate_plugins deactivate_plugins delete_plugins
  switch_theme download_url unzip_file media_sideload_image
  media_handle_sideload wp_delete_file wp_delete_attachment
  wp_create_nonce
  map_deep array_diff_ukey
  array_udiff preg_replace_callback_array mb_ereg_replace_callback
  header_register_callback session_set_save_handler error_log
  insert_with_markers load_template get_defined_constants get_defined_vars
  wp_load_alloptions parse_ini_file wp_remote_get wp_remote_post
  update_user_option update_metadata add_metadata grant_super_admin
  add_existing_user_to_blog update_network_option add_network_option
  wp_insert_post wp_update_post wp_schedule_single_event wp_schedule_event
]]):gmatch("%S+") do SNEEIT_DANGEROUS[name] = true end
local SNEEIT_GENERIC = {}
for name in ([[
  do_shortcode apply_filters do_action apply_filters_ref_array
  do_action_ref_array get_option print_r var_dump var_export file
]]):gmatch("%S+") do SNEEIT_GENERIC[name] = true end

function _M.detect_cve_sneeit_callback(method, args, body, headers, _nab, get_fields)
  if not field_gate_open(method, args, body, headers, _nab, "sneeit_", true) then return nil end
  local f = request_fields(method, args, body, headers, get_fields)
  if not f.callback then return nil end
  local tag
  if any_value(f, "action", function(v) return v == "sneeit_articles_pagination" end) then
    tag = "PAGINATION"
  elseif any_value(f, "action", function(v) return SNEEIT_ACTIONS[v] ~= nil end) then
    tag = "MEGA_MENU"
  else
    return nil
  end
  local function fn(v) return (lower(v):gsub("^\\", "")) end
  local name
  if any_value(f, "callback", function(v)
    if SNEEIT_DANGEROUS[fn(v)] == true then name = fn(v) return true end
  end) then
    return tag, false, name
  end
  if any_value(f, "callback", function(v)
    if SNEEIT_GENERIC[fn(v)] == true then name = fn(v) return true end
  end) then
    return tag .. "_HOOK", true, name
  end
  return nil
end
end

do
local JOOMLA_PUBLIC_WANT = { public = true }
function _M.detect_cve_joomla_api_public(uri, args, headers)
  if not args or args == "" then return nil end
  local lu = lower(uri or "")
  local tag
  if lu:find("/api/index.php/", 1, true) then
    tag = "INDEX"
  elseif lu:find("^/api/v1/config/") or lu:find("^/api/v1/users/?$") or lu:find("^/api/v1/users/") then
    tag = "SEF"
  else
    return nil
  end
  if args:find("&amp;", 1, true) then args = args:gsub("&amp;", "&") end
  local f = _M.php_request_fields("get", args, "", headers, JOOMLA_PUBLIC_WANT)
  if not f.public then return nil end
  return tag
end
end

do
  local ROCKET_HOST_ESC_DENY = "/?#@\\%:."
  local function rocket_host_esc(h)
    local c = tonumber(h, 16)
    if c >= 0x20 and c < 0x7f and not ROCKET_HOST_ESC_DENY:find(string.char(c), 1, true) then
      return "_"
    end
    return nil  -- keep the `%`, which refuses the entry below
  end
  local function rocket_is_origin(v)
    if v == "" or v == "null" then return true end
    local auth = v:match("^[%a][%w+.-]*://([^/?#@\\%c]*)/?$")
    if not auth or auth == "" then return false end
    auth = auth:gsub("%%(%x%x)", rocket_host_esc)
    if auth:find("%", 1, true) then return false end
    auth = auth:gsub(":%d+$", "", 1)
    if auth:find("^%[[%x:.]+%]$") then return true end
    return auth:find("[:%[%]]") == nil
  end

  local ROCKET_JSON_DEPTH = 511
  local function rocket_json(s)
    local pos, n = 1, #s
    local byte, sub, char = string.byte, string.sub, string.char
    local function ws()
      while pos <= n do
        local c = byte(s, pos)
        if c == 32 or c == 9 or c == 10 or c == 13 then pos = pos + 1 else return end
      end
    end
    local function utf8(cp)
      if cp < 0x80 then return char(cp) end
      if cp < 0x800 then return char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40) end
      if cp < 0x10000 then
        return char(0xE0 + math.floor(cp / 0x1000), 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
      end
      return char(0xF0 + math.floor(cp / 0x40000), 0x80 + math.floor(cp / 0x1000) % 0x40,
                  0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
    end
    local ESC = { [34] = '"', [92] = "\\", [47] = "/", [98] = "\b", [102] = "\f",
                  [110] = "\n", [114] = "\r", [116] = "\t" }
    local function str()
      pos = pos + 1  -- the opening quote
      local out, start = {}, pos
      while true do
        if pos > n then return nil end
        local c = byte(s, pos)
        if c == 34 then
          out[#out + 1] = sub(s, start, pos - 1)
          pos = pos + 1
          return table.concat(out)
        elseif c == 92 then
          out[#out + 1] = sub(s, start, pos - 1)
          local e = byte(s, pos + 1)
          if e == 117 then
            local h = sub(s, pos + 2, pos + 5)
            if not h:find("^%x%x%x%x$") then return nil end
            local cp = tonumber(h, 16)
            pos = pos + 6
            if cp >= 0xD800 and cp <= 0xDBFF and sub(s, pos, pos + 1) == "\\u" then
              local h2 = sub(s, pos + 2, pos + 5)
              local lo = h2:find("^%x%x%x%x$") and tonumber(h2, 16)
              if lo and lo >= 0xDC00 and lo <= 0xDFFF then
                cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
                pos = pos + 6
              end
            end
            out[#out + 1] = utf8(cp)
          elseif e and ESC[e] then
            out[#out + 1] = ESC[e]
            pos = pos + 2
          else
            return nil
          end
          start = pos
        elseif c < 32 then
          return nil
        else
          pos = pos + 1
        end
      end
    end
    local value
    local function container(open, depth)
      if depth > ROCKET_JSON_DEPTH then return nil end
      pos = pos + 1
      local t = { obj = open == 123 }
      ws()
      local close = open == 123 and 125 or 93
      if byte(s, pos) == close then pos = pos + 1; return t end
      while true do
        ws()
        local k
        if t.obj then
          if byte(s, pos) ~= 34 then return nil end
          k = str()
          if k == nil then return nil end
          ws()
          if byte(s, pos) ~= 58 then return nil end
          pos = pos + 1
          ws()
        end
        local ok, v = value(depth)
        if not ok then return nil end
        t[#t + 1] = t.obj and { k, v } or v
        ws()
        local c = byte(s, pos)
        if c == 44 then pos = pos + 1
        elseif c == close then pos = pos + 1; return t
        else return nil end
      end
    end
    value = function(depth)
      local c = byte(s, pos)
      if c == 34 then
        local v = str()
        return v ~= nil, v
      elseif c == 123 or c == 91 then
        local v = container(c, depth + 1)
        return v ~= nil, v
      end
      for _, lit in ipairs({ "true", "false", "null" }) do
        if sub(s, pos, pos + #lit - 1) == lit then pos = pos + #lit; return true, { lit = lit } end
      end
      local p = pos
      if byte(s, p) == 45 then p = p + 1 end
      local int = s:match("^%d+", p)
      if not int or (#int > 1 and int:sub(1, 1) == "0") then return false end
      p = p + #int
      if byte(s, p) == 46 then
        local frac = s:match("^%d+", p + 1)
        if not frac then return false end
        p = p + 1 + #frac
      end
      local ex = s:match("^[eE][%+%-]?%d+", p)
      if ex then p = p + #ex elseif s:find("^[eE]", p) then return false end
      local num = sub(s, pos, p - 1)
      pos = p
      return true, { num = num }
    end
    ws()
    if pos > n then return nil end
    local ok, v = value(0)
    if not ok then return nil end
    ws()
    if pos <= n then return nil end
    return v
  end
  _M._rocket_json = rocket_json  -- tests

  local function drop_crlf_escapes(s)
    local n
    s, n = s:gsub("%%0[aAdD]", "")
    if n == 0 or not s:find("%%0[aAdD]") then return s end
    local out, top = {}, 0
    for i = 1, #s do
      local c = s:byte(i)
      if (c == 97 or c == 65 or c == 100 or c == 68)
         and top > 1 and out[top] == 48 and out[top - 1] == 37 then
        top = top - 2
      else
        top = top + 1
        out[top] = c
      end
    end
    local t = {}
    for i = 1, top, 4096 do
      t[#t + 1] = string.char(unpack(out, i, math.min(i + 4095, top)))
    end
    return table.concat(t)
  end
  _M._drop_crlf_escapes = drop_crlf_escapes  -- tests

  local function rocket_as_stored(v)
    local s = v:gsub("\\(.?)", function(c) if c == "0" then return "" end return c end):gsub("\\", "")
    s = s:gsub(" ", "%%20")
    s = s:gsub("[^%w%-~+_%.%?#=!&;,/:%%@%$|%*'%(%)%[%]\128-\255]", "")
    return lower(drop_crlf_escapes(s))
  end
  local function rocket_bad_font(v)
    return rocket_as_stored(v):find("fonts.googleapis.com", 1, true) ~= nil
  end

  local ROCKET_LISTS = {
    preconnect_external_domain = { tag = "NON_ORIGIN",
                                   bad = function(v) return not rocket_is_origin(v) end },
    preload_fonts              = { tag = "PRELOAD_FONTS", bad = rocket_bad_font },
  }
  local function rocket_bad_preconnect(text)
    local doc = rocket_json(text)
    if type(doc) ~= "table" then return nil end
    if not doc.obj then return false end  -- `$results->…` on a non-object is null
    for _, kv in ipairs(doc) do
      local list = ROCKET_LISTS[kv[1]]
      if list then
        local function bad(v) return type(v) == "string" and list.bad(v) end
        local v = kv[2]
        if type(v) == "string" then
          if bad(v) then return v, list.tag end
        elseif type(v) == "table" and v.lit == nil and v.num == nil then
          for _, e in ipairs(v) do
            local ev = v.obj and e[2] or e
            if bad(ev) then return ev, list.tag end
          end
        end
      end
    end
    return false
  end

  local ROCKET_FIELDS = { action = true, rocket_beacon_nonce = true, url = true,
                          is_mobile = true, status = true, results = true }
  local ROCKET_SHORT_MAX = 4096
  local function results_runs_to_end(body, headers, v)
    if php_media_type(php_content_type(headers)) == "multipart/form-data" then
      if v == "" then return body:find("\r?\n\r?\n$") ~= nil end
      if body:sub(-#v) == v then return true end
      local bnd = php_mp_boundary(php_content_type(headers)) or ""
      for _, close in ipairs({ "\r\n--" .. bnd .. "--\r\n", "\n--" .. bnd .. "--\n" }) do
        for k = 1, #close do
          local t = close:sub(1, k)
          if #body > #t and body:sub(-#t) == t and body:sub(-#t - #v, -#t - 1) == v then return true end
        end
      end
      return false
    end
    local last = body:match("^.*&(.*)$") or body
    local key = last:match("^([^=]*)=") or ""
    if key:find("[%%+]") then key = _form_unescape(key) end
    if key:find("[%z %.%[]") then key = php_var_name(key) end
    return key == "results"
  end
  local function rocket_cut_tag(method, body, headers)
    if body == "" then return "OVERSIZE" end
    local all = _M.php_request_fields(method, "", body, headers)
    local res = all.results
    if not res or #res ~= 1 then return "OVERSIZE" end
    for name, t in pairs(all) do
      if not ROCKET_FIELDS[name] then return "OVERSIZE" end
      if name ~= "results" then
        for _, v in ipairs(t) do
          if #v > ROCKET_SHORT_MAX then return "OVERSIZE" end
        end
      end
    end
    if not res[1]:find('^{"') then return "OVERSIZE" end
    if not results_runs_to_end(body, headers, res[1]) then return "OVERSIZE" end
    return nil
  end

  function _M.detect_cve_wp_rocket_beacon(method, args, body, headers, _nab, get_fields, body_unread)
    if method ~= "post" then return nil end
    if body_unread then return nil end
    if not field_gate_open(method, args, body, headers, _nab, "rocket_beacon", true) then
      return nil
    end
    local f = request_fields(method, args, body, headers, get_fields)
    if not any_value(f, "action", function(v) return v == "rocket_beacon" end) then
      return nil
    end
    for _, v in ipairs(f.results or {}) do
      local r, rtag = rocket_bad_preconnect((v:gsub("\r", "")))
      if r then return rtag, r end
    end
    if body_was_cut(body or "", headers) then return rocket_cut_tag(method, body or "", headers) end
    return nil
  end
end

do -- own scope: the main chunk is at LuaJIT's 200-local limit
local RM_FIELDS = {}
for f in ([[pagenum pagenumber currentpage currentpagenumber totalpages
  contentpagenum idx index postindex commentindex count counter itemcount ctr
  depth currentdepth from total thispagetotal totalcount totalcount_1
  startertotalcount topindexfrom topindexto bottomindexfrom iteration
  loopiteration resultsperpage screennameindex subchannelsperrow cols monthnum
  timenow eventstartdate]]):gmatch("%S+") do RM_FIELDS[f] = true end

local function strip_comments(p)
  local i = p:find("/*", 1, true)
  if not i then return p end
  local out, from = {}, 1
  while i do
    out[#out + 1] = p:sub(from, i - 1)
    if i > 1 and p:byte(i - 1) == 46 then out[#out + 1] = "." end
    local _, e = p:find("*/", i + 2, true)
    if not e then return table.concat(out) end
    from = e + 1
    i = p:find("/*", from, true)
  end
  out[#out + 1] = p:sub(from)
  return table.concat(out)
end

local function calls_built_name(p)
  if not p:find("[%^|&]") or not p:find(")(", 1, true)
     or not p:find("%.[(%-+.]") then
    return false
  end
  local op, join, n = {}, {}, 0
  local i = p:find("[()%^|&.]")
  while i do
    local c = p:byte(i)
    if c == 40 then                                      -- (
      n = n + 1
      op[n], join[n] = false, false
    elseif c == 41 then                                  -- )
      if n > 0 then
        local o, j = op[n], join[n]
        if o and j and p:byte(i + 1) == 40 then return true end
        n = n - 1
        if n > 0 then op[n], join[n] = op[n] or o, join[n] or j end
      end
    elseif n > 0 then
      if c ~= 46 then op[n] = true
      elseif p:find("^%.[(%-+.]", i) then join[n] = true end
    end
    i = p:find("[()%^|&.]", i + 1)
  end
  return false
end

local function rm_number_field(k)
  if RM_FIELDS[lower(php_var_name(k))] then return true end
  local i = k:find("[", 1, true)
  while i do
    local e = k:find("]", i + 1, true)
    if not e then return false end
    if e - i <= 32 and RM_FIELDS[lower(k:sub(i + 1, e - 1))] then return true end
    i = k:find("[", e + 1, true)
  end
  return false
end

function _M.detect_cve_vbulletin_runmaths(uri, method, args, body, headers, _nab, body_unread)
  uri = uri or ""
  local lpath = lower(uri)
  if lpath:find("%", 1, true) then lpath = lower(url_decode_once(lpath)) end
  local route = lpath:find("/ajax/render[^/]*/[^/]") ~= nil
  if not route and not has(lpath, "ajax/render")
     and not field_gate_open(method, args, body, headers, _nab, "ajax/render", true) then
    return nil
  end
  local tag
  local function field(k, v, _, enc)
    if enc and v:find("[%%+]") then v = _form_unescape(v) end
    if not route and lower(v):find("^ajax/render[^/]*/[^/]") and php_var_name(k) == "routestring" then
      route = true
      return
    end
    if tag == "PAGE_FIELD" or not v:find("[%^|&(]") then return end
    local p = strip_comments((v:gsub("[^%+%-%*=/%(%)%d%^<>&|%.]", "")))
    if (p:find("[%^|&]") or p:find(")(", 1, true) or p:find(".(", 1, true)) and rm_number_field(k) then
      tag = "PAGE_FIELD"
    elseif not tag and calls_built_name(p) then
      tag = "PAYLOAD"
    end
  end
  local amp = uri:find("&", 1, true)
  if amp then each_form_pair(uri:sub(amp + 1), "args", field) end
  each_request_field(method, args, body, headers, field)
  if not route then return nil end
  if tag then return tag end
  if method == "post" and not body_unread and body_was_cut(body or "", headers) then
    return "OVERSIZE"
  end
  return nil
end
end

function _M.detect_cve_tatsu_font_upload(uri, method, args, body, headers, cookie, _nab, get_fields)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  local cut = body_was_cut(body or "", headers)
  if not cut and not field_gate_open(method, args, body, headers, _nab, "add_custom_font", true) then return nil end
  local f = request_fields(method, args, body, headers, get_fields)
  local hit = false
  for _, a in ipairs(f.action or {}) do
    if a == "add_custom_font" then hit = true; break end
  end
  local anon = not has(lower(cookie or ""), "wordpress_logged_in_")
  if not hit then
    if cut and anon and #(f.action or {}) == 0 and det.detect_upload_archive_php(body, headers) then
      return "CUT_PHP_IN_ZIP"
    end
    return nil
  end
  if det.detect_upload_archive_php(body, headers) then return "PHP_IN_ZIP" end
  if anon then return "ANON" end
  return nil
end

do
  local FORM = { customizer = true, customizer_session = true }
  local PAGE = { p = true, option = true }

  local function joomla_base64(v)
    v = v:gsub("[^%w+/]", "")
    if #v % 4 == 1 then v = v:sub(1, -2) end
    return ngx.decode_base64(v .. ("="):rep(-#v % 4))
  end

  local function cmd_filter(v) return (v:gsub("[^%w_%.%-]", ""):gsub("^%.+", "")) end

  local function names(values, want, any_case)
    for _, v in ipairs(values or {}) do
      if cmd_filter(any_case and lower(v) or v) == want then return true end
    end
    return false
  end

  local SESSION_COOKIE = "%f[%x]" .. ("%x"):rep(32) .. "="
  local function admin_page(uri, f, headers, cookie)
    local path = lower(uri) .. "/"
    local at = path:find("/administrator/", 1, true)
    if at and not has(path:sub(1, at), ".php/") then
      return has(lower(header_string(headers["accept"] or headers["Accept"])), "text/html")
        or cookie:find(SESSION_COOKIE) ~= nil
    end
    at = path:find("/wp-admin/", 1, true)
    return at ~= nil and not has(path:sub(1, at), ".php/") and not names(f.option, "com_ajax", true)
  end

  local BLANK, SHORT = "[^ \t\r\n,:]", { b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }
  local MAX_DEPTH, MAX_LEVELS = 600, 16  -- PHP stops at 512
  local function json_string(s, i)  -- i: past the opening quote
    local out, n = {}, 0
    while true do
      local j = s:find('["\\]', i)
      out[n + 1] = s:sub(i, (j or 0) - 1)
      if not j then return table.concat(out), #s + 1 end
      if s:byte(j) == 34 then return table.concat(out), j + 1 end
      local c = s:sub(j + 1, j + 1)
      if c == "u" then
        local h = s:match("^%x%x%x%x", j + 2)
        local b = h and tonumber(h, 16) or 128
        out[n + 2], i = b < 128 and string.char(b) or "?", j + 6
      else
        out[n + 2], i = SHORT[c] or c, j + 2
      end
      n = n + 2
    end
  end
  local function json_value(s, i, depth)
    i = s:find(BLANK, i)
    if not i or depth > MAX_DEPTH then return nil, #s + 1 end
    local c = s:sub(i, i)
    if c == '"' then return json_string(s, i + 1) end
    if c ~= "{" and c ~= "[" then
      local e = s:match('^[^%s,:"%[%]{}]+()', i)
      if not e then return nil, #s + 1 end
      return s:sub(i, e - 1), e
    end
    local keys, vals, n = {}, {}, 0
    i = i + 1
    while true do
      i = s:find(BLANK, i)
      if not i then break end
      local at, k = s:sub(i, i), tostring(n)
      if at == "}" or at == "]" then return { keys, vals, c == "{" }, i + 1 end
      if c == "{" then
        if at ~= '"' then break end
        k, i = json_string(s, i + 1)
      end
      local v
      v, i = json_value(s, i, depth + 1)
      if v == nil then break end
      n = n + 1
      keys[n], vals[n] = k, v
    end
    return { keys, vals, c == "{" }, #s + 1
  end

  local ANY = {}
  local function calls(v, up2, up1, key, level, more)
    if type(v) == "string" then
      if v == "call" then return (key == "name" or key == ANY) and (up2 == "directives" or up2 == ANY) end
      if v:find('^[ \t\r\n]*[%[{"]') then more[#more + 1] = { v, up2, up1, key, level + 1 } end
      return false
    end
    for n, k in ipairs(v[1]) do
      if calls(v[2][n], up1, key, k, level, more) then return true end
    end
    return false
  end

  local function place(p)
    if p[3] then return ANY, ANY, ANY end
    local a, b, c
    for _, part in ipairs(p[2]) do
      if type(part) ~= "string" or part:find("^%-?%d[%d.eE+-]*$") then
        a, b, c = b, c, "0"
      else
        for word in (part .. "."):gmatch("([^.]*)%.") do a, b, c = b, c, word end
      end
    end
    return a, b, c
  end

  local function names_call(raw)
    if not has(raw, "call") and not has(raw, "\\") then return false end
    local root, more = json_value(raw, 1, 1), {}
    if type(root) ~= "table" then return false end
    for n, k in ipairs(root[1]) do
      local v = root[2][n]
      if k == "config" and type(v) == "table" then
        for _, change in ipairs(v[2]) do
          local a, b, c
          if type(change) == "table" then
            for m, ck in ipairs(change[1]) do
              local p = change[2][m]
              if ck == "path" and type(p) == "table" then a, b, c = place(p) end
            end
            for m, ck in ipairs(change[1]) do
              if ck ~= "path" and calls(change[2][m], a, b, c, 0, more) then return true end
            end
          end
        end
      elseif calls(v, nil, nil, k, 0, more) then
        return true
      end
    end
    local n = 1
    while more[n] do
      local text, up2, up1, key, level = unpack(more[n], 1, 5)
      if level > MAX_LEVELS then return true end
      if calls(json_value(text, 1, 1) or "", up2, up1, key, level, more) then return true end
      more[n], n = false, n + 1
    end
    return false
  end

  function _M.detect_cve_yootheme_customizer(uri, method, args, body, headers, cookie, _nab)
    args, body, headers, cookie = args or "", body or "", headers or {}, cookie or ""
    if method == "post" and field_gate_open(method, args, body, headers, _nab, "customizer") then
      local f = _M.php_request_fields(method, "", body, headers, FORM)
      local php = false
      for _, v in ipairs(f.customizer or {}) do
        local d = joomla_base64(v)
        if d and d:find("^[ \t\r\n]*{") then  -- JSON's blanks: %s takes more than the reader does
          if names_call(d) then return "CALL" end
          d = util.json_unescape_ascii(d)
          php = php or d:find("[^%w+/]PD9waHA") ~= nil
        end
      end
      if php then return "PHP" end
      for _, v in ipairs(f.customizer_session or {}) do
        if cmd_filter(v):find("^%w+_0+_%x+$") then return "GUEST_TOKEN" end
      end
    end
    local in_args = has(args, "p=") or has(args, "%70")
    local in_body = method == "post" and body ~= "" and (not _nab or has(_nab, "customizer") or _nab:find("&[ +]*p=") ~= nil)
    if in_args or in_body then
      local f = _M.php_request_fields(method, args, in_body and body or "", headers, PAGE)
      if names(f.p, "customizer") and not admin_page(uri or "", f, headers, cookie)
         and not has(cookie, "joomla_user_state=logged_in") then
        return "TOKEN"
      end
    end
    return nil
  end
end

local MP_OOM_MAX_PART_HEADERS    = 16
local MP_OOM_MAX_EMPTY_FILES     = 128
local MP_OOM_MAX_NESTING         = 16
local MP_OOM_MAX_FIELD_NESTING   = 32
_M.MP_OOM_LIMITS = {
  part_headers  = MP_OOM_MAX_PART_HEADERS,
  empty_files   = MP_OOM_MAX_EMPTY_FILES,
  nesting       = MP_OOM_MAX_NESTING,
  field_nesting = MP_OOM_MAX_FIELD_NESTING,
}

local function mp_oom_structure(b, ct_raw)
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return nil end
  local n, empty_files, tag = #b, 0, nil
  local left = 2 * n + 8192  -- header bytes read
  mp_boundary_lines(b, bnd, function(hs)
    local p, has_cd, name, filename, lines = mp_part_head(b, hs, n, MP_OOM_MAX_PART_HEADERS + 1)
    if lines > MP_OOM_MAX_PART_HEADERS then tag = "PART_HEADERS"; return true end
    left = left - (p - hs)
    if left < 0 then tag = "OVERLAP"; return true end
    if not has_cd then return false end
    local _, depth = (name or ""):gsub("%[", "")
    if depth > (filename and MP_OOM_MAX_NESTING or MP_OOM_MAX_FIELD_NESTING) then tag = "NESTING"; return true end
    if filename == "" then
      empty_files = empty_files + 1
      if empty_files >= MP_OOM_MAX_EMPTY_FILES then tag = "EMPTY_FILES"; return true end
    end
    return false
  end)
  return tag
end

function _M.detect_cve_php_multipart_oom(method, body, headers)
  if method ~= "post" or not body or body == "" then return nil end
  local ct_raw = php_content_type(headers or {})
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
  local tag = mp_oom_structure(body, ct_raw)
  if tag then return tag end
  local _, over = each_multipart_field(body, ct_raw, nil, nil)
  return over and "OVERLAP" or nil
end

function _M.detect_cve_php_multipart_no_length(method, headers, no_length)
  if method ~= "post" or not no_length then return nil end
  if php_media_type(php_content_type(headers or {})) ~= "multipart/form-data" then return nil end
  return "NO_CL"
end

local function php2shell_boundary(v)
  if v:find("^b7kqpoc61%d$") or v:find("^uctxpoc20%d%d$") then return true end
  local dashes = v:match("^(%-*)nphp61[89]")
  if dashes and #dashes <= 70 then return true end
  local pre = v:match("^([%-%w_.]*)php2shell")
  return pre ~= nil and #pre <= 80
end

function _M.detect_cve_php2shell_tool(headers)
  headers = headers or {}
  local ua = lower(header_string(headers["user-agent"] or headers["User-Agent"]) or "")
  if ua:find("^php2shell%-") then return "TOOL_UA" end
  local ct = lower(php_content_type(headers))
  if not (ct:find("poc", 1, true) or ct:find("php", 1, true)) then return nil end
  for v in (" " .. ct):gmatch("[;,%s]boundary%s*=%s*\"?([^\";,%s]*)") do
    if php2shell_boundary(v) then return "TOOL_BOUNDARY" end
  end
  return nil
end

local UPLOAD_PROGRESS_NAME = "php_session_upload_progress"

local function url_host(s)
  local auth = s and s:match("^%a[%w+.%-]*://([^/?#]*)")
  if not auth or auth == "" then return nil end
  return (lower(strip_host_port((auth:gsub("^.*@", "")))):gsub("%.$", ""))
end

local function hdr_lower(headers, name, canon)
  return lower(header_string(headers[name] or headers[canon]) or "")
end

local function request_host(headers, req_host)
  local host = header_string(headers["host"] or headers["Host"])
  if host == "" then host = req_host or "" end
  return (lower(strip_host_port(host)):gsub("%.$", ""))
end

local function parent(h) return h:match("^[^.]+%.(.+%..+)$") end
local function same_site(a, b)
  if not a or not b then return false end
  if a == b then return true end
  if a:sub(-#b - 1) == "." .. b or b:sub(-#a - 1) == "." .. a then return true end
  local pa = parent(a)
  return pa ~= nil and pa == parent(b)
end

function _M.detect_cve_php_upload_progress(method, body, headers, req_host)
  if method ~= "post" or not body or body == "" then return nil end
  headers = headers or {}
  local ct_raw = php_content_type(headers)
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
  local _, names = php_multipart_parse(body, ct_raw)
  if not names[UPLOAD_PROGRESS_NAME] then return nil end
  local host = request_host(headers, req_host)
  local ref_raw = header_string(headers["referer"] or headers["Referer"])
  local org_raw = header_string(headers["origin"] or headers["Origin"])
  local ref, org = url_host(ref_raw), url_host(org_raw)
  local sfs = hdr_lower(headers, "sec-fetch-site", "Sec-Fetch-Site")
  if host ~= "" then
    if ref == host or org == host then
      if sfs == "same-origin" or sfs == "same-site" then return "SAME_SITE" end
      return "NO_FETCH_METADATA"
    end
    if sfs == "same-site" and (same_site(ref, host) or same_site(org, host)) then return "SAME_SITE" end
    if (sfs == "same-origin" or sfs == "same-site") and not ref and org_raw and lower(org_raw) == "null" then return "SAME_SITE" end
  end
  if ref or org then return "XSITE" end
  return "NO_REFERER"
end

_M.PHP2611 = {}
_M.PHP2611.FCGI_PARAM_NAMES = { "SCRIPT_FILENAME", "PATH_TRANSLATED", "PHP_ADMIN_VALUE", "REMOTE_ADDR" }
function _M.PHP2611.fcgi_param(b)
  for _, nm in ipairs(_M.PHP2611.FCGI_PARAM_NAMES) do
    local len, pos = #nm, 1
    while true do
      local s = b:find(nm, pos, true)
      if not s then break end
      if (s > 2 and b:byte(s - 2) == len and b:byte(s - 1) < 128) or
         (s > 5 and b:byte(s - 5) == len and b:byte(s - 4) >= 128) then
        return true
      end
      pos = s + 1
    end
  end
  return false
end
function _M.PHP2611.fcgi_begin(b)
  local pos = 5
  while true do
    local z = b:find("\0\8", pos, true)
    if not z then return false end
    local s = z - 4 -- the record's first byte
    if s >= 1 and b:byte(s) >= 1 and b:byte(s + 1) == 1 and b:byte(s + 8) == 0 then
      local role = b:byte(s + 9)
      if role and role >= 1 and role <= 3 then
        local nx = s + 16 + b:byte(s + 6)
        local v, t = b:byte(nx), b:byte(nx + 1)
        if v and v >= 1 and t == 4 then return true end
      end
    end
    pos = z + 1
  end
end

function _M.detect_cve_php_fpm_smuggle(body)
  if not body or #body < 10 then return nil end
  if _M.PHP2611.fcgi_begin(body) then return "FCGI_BEGIN_REQUEST" end
  if _M.PHP2611.fcgi_param(body) then return "FCGI_PARAMS" end
  return nil
end

_M.PHP2611.NGINX_DEFAULT_HEADER_LINE = 8192
function _M.detect_cve_php_oversized_auth(headers)
  local raw = (headers or {})["authorization"] or (headers or {})["Authorization"]
  local vals = type(raw) == "table" and raw or { raw }
  for _, v in ipairs(vals) do
    if type(v) == "string" and #"Authorization: " + #v + 2 > _M.PHP2611.NGINX_DEFAULT_HEADER_LINE then
      local tag = lower(v):find("^%s*basic%s") and "BASIC_OVERSIZE" or "OVERSIZE"
      return tag .. ":len=" .. #v
    end
  end
  return nil
end

function _M.detect_cve_php_multipart_desync(method, body, headers)
  if method ~= "post" or not body or not body:find("%S") then return nil end
  headers = headers or {}
  local ct_raw = php_content_type(headers)
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return "NO_BOUNDARY" end
  if #bnd > MP_FILLUNIT - 6 then return "BOUNDARY_TOO_LARGE" end
  local stat = {}
  multipart_parse(body, ct_raw, nil, nil, MP_MAX_FILE_UPLOADS, stat)
  if stat.stop ~= "garbled" then return nil end
  local e = #body
  while e >= stat.at and body:byte(e) <= 32 do e = e - 1 end
  local close = "--" .. bnd .. "--"
  if e - #close + 1 >= stat.at and body:sub(e - #close + 1, e) == close then
    e = e - #close
    while e >= stat.at and body:byte(e) <= 32 do e = e - 1 end
  end
  if body_was_cut(body, headers) then return "GARBLED_STOP:rest=trunc" end
  local rest = e - stat.at + 1
  if rest <= 0 then return nil end
  if rest > MP_FILLUNIT then return "GARBLED_STOP:rest=" .. rest end
  return "GARBLED_STOP_SMALL:rest=" .. rest
end

-- What CFM's check() made of them, with every one of these rules at a mode that ends nothing: the
-- tag of each that hits, by id. `ev`: what 10034 and 10036 write into their evidence line.
function _M.check(c)
  local method, uri, raw, args, body = lower(c.method), c.uri, c.raw_uri, c.args, c.body
  local headers, cookie, unread = c.headers, c.cookie, c.body_unread == true
  local post = method == "post" and body ~= ""
  local out, ev, memo = {}, {}, {}
  local fields, nab
  local function get_fields()
    fields = fields or _M.php_request_fields(method, args, body, headers, _M.PHP_FIELDS_WANT)
    return fields
  end
  do -- get_norm_ab
    local budget = body_budget(headers)
    local b = cap(body, budget)
    if b ~= "" and b:find("\\", 1, true) then
      local ct = lower(header_string(headers["content-type"] or headers["Content-Type"]))
      if ct:find("json", 1, true) or b:find("^%s*[%[{]") then b = util.json_unescape_ascii(b) end
    end
    nab = normalize(cap(args, math.max(budget, CFG.uri_scan_len)) .. "&" .. b)
  end
  if post then
    out[10021] = _M.detect_cve_php_multipart_oom(method, body, headers)
    out[10024] = _M.detect_cve_php_upload_progress(method, body, headers, c.host)
    out[10008] = _M.detect_cve_fusion_builder(uri, method, args, body)
    out[10009] = _M.detect_cve_kirki_forgot_password(uri, method, args, body)
    out[10010] = _M.detect_cve_gf_multi_uploader(uri, method, args, body)
    out[10014] = _M.detect_cve_sppagebuilder_upload(uri, method, args, body, headers)
    out[10001] = _M.detect_cve_simple_file_list_upload(uri, method, args, body, headers)
    out[10002] = _M.detect_cve_joomla_jce_profile_import(uri, method, args, body, headers)
    out[10003] = _M.detect_cve_ninja_forms_fu_upload(uri, method, args, body, headers)
    out[10016] = _M.detect_cve_elementor_pro_form_upload(uri, method, args, body, headers)
    out[10044] = _M.detect_cve_tatsu_font_upload(uri, method, args, body, headers, cookie, nab, get_fields)
    out[10031] = _M.detect_cve_php_fpm_smuggle(body)
    out[10033] = _M.detect_cve_php_multipart_desync(method, body, headers)
  end
  out[10027] = _M.detect_cve_magento_polyshell(uri, raw, method, args, body, headers, memo)
  if _M.wp2shell_batch_request(method, uri, args, body, headers, get_fields) then
    local core = _M.wp2shell_core_route(method, uri, args, body, headers, get_fields)
    local tag = _M.detect_cve_wp2shell(nab)
      or _M.detect_cve_wp2shell_shape(method, args, body, headers, cookie, nab, unread, core)
    if tag == "OVERSIZE" or tag == "OVERSIZE:WP_LOGGED_IN" then
      out[10042] = tag
    else
      out[10011] = tag
      if tag and core then out[10042] = _M.wp2shell_oversize(method, args, body, headers, cookie, unread) end
    end
  end
  out[10045] = _M.detect_cve_yootheme_customizer(uri, method, args, body, headers, cookie, nab)
  out[10038] = _M.detect_cve_magento_cosmicsting(uri, raw, method, args, body, headers, unread, memo)
  local sess = _M.detect_cve_magento_sessionreaper(uri, method, body, headers, unread)
  if sess == "OTHER_ROUTE" then out[10040], sess = sess, nil end
  sess = sess or _M.detect_cve_magento_sessionreaper_api(uri, raw, method, args, body, headers, unread, memo)
  if sess then out[(sess == "SESSION_FILE" or sess == "OVERSIZE") and 10039 or 10041] = sess end
  out[10030] = _M.detect_cve_drupal_render_callback(method, args, body, headers)
  out[10023] = _M.detect_cve_php2shell_tool(headers)
  if cookie ~= "" then out[10004] = _M.detect_cve_litespeed_privesc(cookie) end
  out[10025] = _M.detect_cve_pixelyoursite_xss(cookie, headers)
  out[10005] = _M.detect_cve_revslider(method, args, body, cookie)
  out[10006] = _M.detect_cve_w3tc(uri, method, headers, body)
  out[10007] = _M.detect_cve_post_smtp(uri, args, cookie)
  out[10012] = _M.detect_cve_woocommerce_payments(headers)
  out[10013] = _M.detect_cve_gravity_smtp(uri, args, cookie)
  out[10017] = _M.detect_cve_wp_pagename_traversal(uri, method, args, body, headers, nab, get_fields)
  out[10029] = _M.detect_cve_fabrik_listfilter_eval(uri, method, args, body, headers, nab)
  local tag, more = _M.detect_cve_translatepress_reset_preview(method, args, body, headers, cookie, nab, get_fields)
  if tag then out[more and 10020 or 10018] = tag end
  out[10019] = _M.detect_cve_translatepress_id_lookup(method, args, body, headers, cookie, nab, get_fields)
  out[10037] = _M.detect_cve_joomla_api_public(uri, args, headers)
  tag, more, ev[10036] = _M.detect_cve_sneeit_callback(method, args, body, headers, nab, get_fields)
  out[10036] = tag
  out[10022] = _M.detect_cve_php_multipart_no_length(method, headers, c.no_body_length == true)
  out[10034], ev[10034] = _M.detect_cve_wp_rocket_beacon(method, args, body, headers, nab, get_fields, unread)
  out[10043] = _M.detect_cve_vbulletin_runmaths(uri, method, args, body, headers, nab, unread)
  out[10028] = _M.detect_cve_magento_polyshell_unseen(uri, raw, method, args, body, headers, unread, memo)
    or _M.detect_cve_magento_polyshell_elsewhere(uri, raw, method, args, body, headers, unread, memo)
  out[10026] = _M.detect_cve_pixelyoursite_session_xss(raw, headers, args)
  out[10032] = _M.detect_cve_php_oversized_auth(headers)
  return out, ev
end
return _M
