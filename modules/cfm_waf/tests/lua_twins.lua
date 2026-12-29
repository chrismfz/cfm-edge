-- The other side of tests/transforms.rs, tests/checks.rs, tests/hidden.rs, tests/score.rs,
-- tests/names.rs, tests/request.rs, tests/heads.rs, tests/query.rs, tests/body.rs,
-- tests/body_cfm.rs, tests/requests.rs, tests/clients.rs, tests/odd_uploads.rs and
-- tests/upload_cfm.rs: CFM's own functions, for the
-- transforms and checks that are twins of them, or what they were (frozen_request.lua,
-- frozen_body.lua, frozen_upload.lua). Run by them with LuaJIT:
--   luajit lua_twins.lua <a checkout of chrismfz/cfm>
-- One `<name>\t<hex>` a line in, the value in hex (`nil`: none) out; a check's
-- answer is 1 or 0, a rule's its tag.
-- what nginx's does: up to the first `=`, none of a byte that is no digit or of a digit
-- left alone
local digit = {}
for i = 1, 64 do
  digit[("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"):byte(i)] = i - 1
end
local function decode_base64(s)
  s = s:match("^[^=]*")
  if #s % 4 == 1 then return nil end
  local out, bits, n = {}, 0, 0
  for i = 1, #s do
    local d = digit[s:byte(i)]
    if not d then return nil end
    bits, n = bits * 64 + d, n + 6
    if n >= 8 then
      n = n - 8
      local low = 2 ^ n
      out[#out + 1] = string.char(math.floor(bits / low))
      bits = bits % low
    end
  end
  return table.concat(out)
end
_G.ngx = {
  now = function() return 0 end,
  log = function() end,
  decode_base64 = function(s) return decode_base64(s) end,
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
-- the detectors CFM has no more (`up.`, `gone.` and `frozen.` below)
local here = arg[0]:match("^(.*/)")
local up = assert(loadfile(here .. "frozen_upload.lua"))(det, inner)
local short_echo = inner(up.detect_upload_content, "has_php_short_echo")
local open_tag_loose = inner(up.detect_upload_content, "php_open_tag_loose")
local deep = up.detect_upload_content_deep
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
    return up.detect_upload_content(s, FORM) or "nil"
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
-- rules 431 and 436 (tests/hidden.rs): each is one function of CFM's
local hidden = {
  { "php_char_pool", up.detect_php_char_pool_obfuscation },
  { "php_decode_chain", up.detect_php_decode_chain },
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
checks.rule_403 = request(up.detect_upload_obfuscation)
checks.rule_404 = request(up.detect_php_webshell_body)
checks.rule_405 = request(up.detect_script_obfuscation)
checks.rule_412 = request(up.detect_polyglot_upload)
checks.rule_417 = request(function(b, h) return up.detect_php_webshell_body(b, h, 32768) end)
checks.rule_439 = request(up.detect_php_numeric_xor_obfuscation)
-- rules 401 and 414 (tests/names.rs): the kind of name, not the name
local function kind(f, head)
  return request(function(b, h)
    local tag = f(b, h)
    return tag and head .. tag:match("^[%w_]+:([^:]*)"):upper():gsub("[^%w]", "_"):gsub("^_", "")
  end)
end
checks.rule_401 = kind(up.detect_upload_filename, "UPLOAD_FNAME_")
checks.rule_414 = request(function(b, h) return (up.detect_upload_archive_php(b, h) or "nil"):match("^[^:]*") end)
-- rules 104, 336, 410, 413, 602 and 612 (tests/request.rs) on a request without its
-- body: method, path, host and then each header's name and value, its length and a :
-- in front of each. CFM has these no more, nor those of `frozen.` below: frozen_request.lua
local frozen = dofile(here .. "frozen_request.lua")
-- and those on the start of a body: `gone.` below
local gone = assert(loadfile(here .. "frozen_body.lua"))(det, inner)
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
checks.rule_104 = asked(function(m, uri, host) return frozen.detect_secret_file_path(m:lower(), uri, host) end)
checks.rule_336 = asked(function(_, _, _, h) return frozen.detect_scanner_ua(h) end)
checks.rule_410 = asked(function(_, uri)
  local tag, known = frozen.detect_webshell_path(uri)
  return not known and tag
end)
checks.rule_413 = asked(function(_, uri)
  local tag, known = frozen.detect_webshell_path(uri)
  return known and tag
end)
checks.rule_602 = asked(function(_, _, _, h) return frozen.detect_ip_host(u.header_string(h.host)) and "IP_HOST" end)
checks.rule_612 = asked(function(m, uri, _, h) return frozen.detect_fetch_metadata_missing(h, m, uri) end)
-- the rest of phase 3's step A (tests/heads.rs): method, path, the path as sent, query,
-- then the headers, read as above
local function headed(f)
  return function(s)
    local method, uri, raw, query, rest
    local function next_one(at)
      local n, e = s:match("^(%d+):()", at)
      return s:sub(e, e + n - 1), e + n
    end
    local at = 1
    method, at = next_one(at)
    uri, at = next_one(at)
    raw, at = next_one(at)
    query, at = next_one(at)
    rest = s:sub(at)
    return asked(function(_, _, _, h) return f(h, method, uri, raw, query) end)("0:0:0:" .. rest)
  end
end
checks.rule_102 = headed(function(_, _, uri) return frozen.detect_long_path_segment(uri) end)
checks.rule_103 = headed(function(_, _, _, raw) return frozen.detect_raw_path_dotdot(raw) end)
checks.rule_201 = headed(function(h, m, uri, _, query)
  local score, tag = frozen.detect_bad_ua_scored(h, uri, m, query)
  return score > 0 and tag .. ":score=" .. score
end)
checks.rule_202 = headed(frozen.detect_quoted_ua)
checks.rule_308 = headed(function(h, _, uri) return frozen.detect_shellshock(h, uri) end)
checks.rule_321 = headed(frozen.detect_proxy_header_sqli)
checks.rule_411 = headed(function(h, m, uri) return frozen.detect_webshell_ping(m, h, uri) end)
checks.rule_603 = headed(function(h, m, uri) return frozen.detect_header_vulns(h, uri, m) end)
checks.rule_604 = headed(frozen.detect_content_type_anomaly)
checks.rule_607 = headed(function(_, m) return (select(2, frozen.detect_exploit_method(m))) end)
checks.rule_608 = headed(frozen.detect_smuggling_cl)
checks.rule_609 = headed(frozen.detect_header_flood)
checks.rule_613 = headed(function(h) return frozen.detect_content_type_repeated(h) and "CT_REPEATED" end)
checks.rule_10012 = headed(det.detect_cve_woocommerce_payments)
checks.rule_10023 = headed(det.detect_cve_php2shell_tool)
checks.rule_10032 = headed(det.detect_cve_php_oversized_auth)
-- step B, on the query (tests/query.rs): each as CFM's check() calls it
local det_cap = 2048
local function args2k(q) return u.normalize(u.cap(q, det_cap)) end
checks.rule_101 = headed(function(_, _, uri, _, q) return frozen.detect_traversal(uri, q) and "TRAVERSAL" end)
checks.rule_302 = headed(function(_, _, uri, _, q)
  return frozen.detect_xss(uri, q, u.scan_str(u.strip_data_uri(uri), q)) and "XSS"
end)
checks.rule_306 = headed(function(_, _, _, _, q)
  return frozen.detect_php_serialize(q, u.normalize(u.cap(q, math.max(det_cap, u.uri_scan_cap()))))
end)
checks.rule_310 = headed(function(_, _, uri, _, q) return frozen.detect_cmd_param_key(q, args2k(q), uri) end)
checks.rule_312 = headed(function(_, _, _, _, q) return frozen.detect_cmd_payload(q, args2k(q)) end)
checks.rule_320 = headed(function(_, _, uri, _, q)
  local s = u.scan_str(uri, q)
  if q:find("+", 1, true) and s:find("[;|]") then s = u.scan_str(uri, (q:gsub("%+", " "))) end
  return frozen.detect_rce(uri, q, s) and "RCE"
end)
checks.rule_332 = headed(function(_, _, _, _, q) return frozen.detect_php_code_args(u.cap(q, u.uri_scan_cap())) end)
checks.rule_335 = headed(function(_, _, uri, _, q) return frozen.detect_probe_marker(uri, u.scan_str(uri, q), args2k(q)) end)
checks.rule_339 = headed(function(_, _, _, _, q)
  return frozen.detect_query_shell_redirect(u.normalize(u.cap(q, math.max(det_cap, u.uri_scan_cap()))))
end)
-- these three beside the body's and the clients' rules too (below): as they are recorded
checks.rule_334 = headed(function(_, _, uri, _, q)
  local scan = u.scan_str(uri, q)
  return frozen.detect_sqli_shape(scan, (select(2, gone.sqli_scan_strings(scan, true))))
end)
checks.rule_801 = headed(function(_, _, _, _, q) return frozen.detect_debug_toggles(q, args2k(q)) end)
-- step C (tests/body.rs): as CFM's check() asked these rules, each hit behind its id, in the
-- reason it gave. The query, the body, then the headers.
local REASON = {
  [301] = "WAF_SQLI", [303] = "WAF_JS_PROTO:", [304] = "WAF_B64_INJECT:", [305] = "WAF_PHP_WRAPPER:", [307] = "WAF_XXE:",
  [309] = "WAF_SQLI_LEXICAL", [318] = "WAF_SUPERGLOBAL:", [319] = "WAF_SQLI_UNION_VARIANT",
  [322] = "WAF_RCE:REVERSE_SHELL:", [323] = "WAF_RCE:PERSISTENCE:", [324] = "WAF_RCE:ROOTKIT:", [325] = "WAF_RCE:LOLBIN:",
  [326] = "WAF_RCE:JAVA_DESERIALIZE:", [327] = "WAF_RCE:COINMINER:", [328] = "WAF_CVE:LOG4SHELL:", [330] = "WAF_XSS_BODY:",
  [331] = "WAF_RCE:SHELL_", [601] = "WAF_CTRL_CHARS", [605] = "WAF_CRLF:", [606] = "WAF_HTTP_SMUGGLING:", [701] = "WAF_SSRF:",
  [702] = "WAF_C2:TUNNEL:",
}
function checks.step_c(s)
  local n, e = s:match("^(%d+):()")
  local body, rest = s:sub(e, e + n - 1), s:sub(e + n)
  return headed(function(h, method, uri, _, query)
    local out = {}
    for id, tag in pairs(gone.check({ method = method, uri = uri, args = query, body = body, headers = h, host = "example.gr",
                                      cookie = u.header_string(h.cookie) })) do
      local r = REASON[id]
      if r then out[#out + 1] = id .. "=" .. r .. (r:find("[:_]$") and tag:gsub("%+EXTERNAL", "/1") or "") end
    end
    local scan = u.scan_str(uri, query)
    local shape = frozen.detect_sqli_shape(scan, (select(2, gone.sqli_scan_strings(scan, true))))
    if shape then out[#out + 1] = "334=WAF_SQLI_SHAPE:" .. shape end
    table.sort(out)
    return table.concat(out, " ")
  end)(rest)
end
-- tests/requests.rs: CFM's own check() with these rules alone, every mode the one that ends
-- nothing (329, 333, 338 and 440 as step C). Of each hit the detector's own
-- tag, `/1` where it says one thing more of it, and in hex the value a rule reports.
local waf = require("cfm_waf")
local whole, heard
-- 530 and 531 as CFM's check() called them
local function crawl(h, method, query, field)
  local tag, in_app = frozen.detect_wc_cart_get_crawl(method:lower(), query, h, u.header_string(h.cookie), "example.gr",
    function() return u.normalize(u.cap(query, math.max(u.body_budget(h), u.uri_scan_cap())) .. "&") end, field)
  return tag, in_app
end
checks.rule_530 = headed(function(h, m, _, _, q)
  local tag, app = crawl(h, m, q)
  return tag and tag .. (app and "/1" or "")
end)
checks.rule_531 = headed(function(h, m, _, _, q)
  local tag, app = crawl(h, m, q, "add_to_wishlist")
  return tag and tag .. (app and "/1" or "")
end)
local ends = {}
local function tohex(s) return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) end
local function whole_rules()
  whole = {}
  for k in pairs(waf.get_config()) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  local function on(name, id)
    waf.set_rule("rule_" .. name, "challenge_v2")
    assert(waf.rule_id_for("rule_" .. name) == id, name)
    whole[id] = true
  end
  -- what a detector answers, by the rule it answers for
  local function hear(name, f)
    local run = assert(det[name], name)
    det[name] = function(...)
      local a, b, c = run(...)
      if a then f(a, b, c) end
      return a, b, c
    end
  end
  local function plain(id, rule, name)
    on(rule, id)
    hear("detect_" .. name, function(tag) heard[id] = tag end)
  end
  plain(10004, "cve_litespeed_hash_privesc", "cve_litespeed_privesc")
  plain(10005, "cve_revslider", "cve_revslider")
  plain(10006, "cve_w3tc", "cve_w3tc")
  plain(10007, "cve_post_smtp", "cve_post_smtp")
  plain(10008, "cve_fusion_builder", "cve_fusion_builder")
  plain(10009, "cve_kirki_forgot_password", "cve_kirki_forgot_password")
  plain(10010, "cve_gf_multi_uploader", "cve_gf_multi_uploader")
  -- these two from their reasons
  on("cve_wp2shell", 10011) on("cve_wp2shell_oversize", 10042)
  plain(10013, "cve_gravity_smtp", "cve_gravity_smtp")
  plain(10017, "cve_wp_pagename_traversal", "cve_wp_pagename_traversal")
  on("cve_translatepress_reset_preview", 10018) on("cve_translatepress_reset_preview_authed", 10020)
  hear("detect_cve_translatepress_reset_preview", function(tag) heard[10018], heard[10020] = tag, tag end)
  plain(10019, "cve_translatepress_id_lookup", "cve_translatepress_id_lookup")
  plain(10025, "cve_pixelyoursite_xss", "cve_pixelyoursite_xss")
  plain(10026, "cve_pixelyoursite_session_xss", "cve_pixelyoursite_session_xss")
  plain(10029, "cve_fabrik_listfilter_eval", "cve_fabrik_listfilter_eval")
  plain(10030, "cve_drupal_render_callback", "cve_drupal_render_callback")
  on("cve_wp_rocket_beacon", 10034)
  hear("detect_cve_wp_rocket_beacon", function(tag, ev)
    local v = ev and ev ~= "" and "!" .. tohex(ev:sub(1, 128)) or ""
    heard[10034] = tag .. v
  end)
  on("cve_sneeit_callback", 10036)
  hear("detect_cve_sneeit_callback", function(tag, _, name) heard[10036] = tag .. "!" .. tohex(name:sub(1, 128)) end)
  plain(10037, "cve_joomla_api_public", "cve_joomla_api_public")
  plain(10043, "cve_vbulletin_runmaths", "cve_vbulletin_runmaths")
  -- of these the tag is the end of the reason
  for id, name in pairs({
    [10001] = "simple_file_list_upload", [10002] = "joomla_jce_profile_import", [10003] = "ninja_forms_fu_upload",
    [10014] = "sppagebuilder_upload", [10016] = "elementor_pro_form_upload", [10021] = "php_multipart_oom",
    [10022] = "php_multipart_no_length", [10024] = "php_upload_progress", [10027] = "magento_polyshell",
    [10028] = "magento_polyshell_unseen", [10031] = "php_fpm_smuggle", [10033] = "php_multipart_desync",
    [10038] = "magento_cosmicsting", [10039] = "magento_sessionreaper", [10040] = "magento_sessionreaper_elsewhere",
    [10041] = "magento_sessionreaper_held", [10044] = "tatsu_font_upload",
    [10045] = "yootheme_customizer",
  }) do
    on("cve_" .. name, id)
    ends[id] = true
  end
end
function checks.requests(s)
  if not whole then whole_rules() end
  heard = {}
  local at, is, body = 1, nil, nil
  for i = 1, 2 do
    local n, e = s:match("^(%d+):()", at)
    at = e + n
    if i == 1 then is = s:sub(e, at - 1) else body = s:sub(e, at - 1) end
  end
  return headed(function(h, method, uri, raw, query)
    local c = { method = method, uri = uri, raw_uri = raw, args = query, body = body, headers = h, host = "example.gr",
                ip = "192.0.2.1", cookie = u.header_string(h.cookie), body_unread = is == "unread",
                no_body_length = is == "unmeasured" }
    local _, _, _, _, hits = waf.check(c)
    local out = {}
    for _, x in ipairs(hits or {}) do
      local id = x.waf_rule_id
      assert(whole[id], id)
      if id == 10011 or id == 10042 then heard[id] = x.reason:match(":BATCH_(.*)$"):gsub(":", "_") end
      -- a rule asked in two ways (10028) can say two things: the first is its answer
      local said = heard[id]
      if ends[id] and not said then
        heard[id] = x.reason:match("^WAF_CVE:CVE_[%d_]+:[%u_]+:(.*)$"):gsub(":rest=trunc$", "_TRUNC"):gsub(":rest=", "/")
      end
      if not (ends[id] and said) then out[#out + 1] = id .. "=" .. heard[id] end
    end
    local others = gone.check(c)
    for _, id in ipairs({ 329, 333, 338, 440 }) do
      if others[id] then out[#out + 1] = id .. "=" .. others[id] end
    end
    local cart, app = crawl(h, method, query)
    if cart then out[#out + 1] = "530=" .. cart .. (app and "/1" or "") end
    table.sort(out)
    return table.concat(out, " ")
  end)(s:sub(at))
end
-- tests/body_cfm.rs: a request as `requests` reads it, and what all of frozen_body.lua says of it
-- before CFM's own gates; of 510 and 511 the number the engine has (1: the call WordPress
-- makes, 2: it says it is Jetpack's)
function checks.body_cfm(s)
  local v, at = {}, 1
  for i = 1, 2 do
    local n, e = s:match("^(%d+):()", at)
    v[i], at = s:sub(e, e + n - 1), e + n
  end
  local body = v[2]
  return headed(function(h, method, uri, _, query)
    local out = {}
    for id, tag in pairs(gone.check({ method = method, uri = uri, args = query, body = body, headers = h, bare = true,
                                      cookie = u.header_string(h.cookie) })) do
      out[#out + 1] = id .. "=" .. tag:gsub("%+EXTERNAL", "/1")
    end
    local tag, real = gone.detect_xmlrpc_probe(uri, method, body, "203.0.113.9", query, h)
    if tag then
      local n = (det.is_known_legit_xmlrpc(uri, query, h, body, "192.0.64.1") and 2 or 0) + (real and 1 or 0)
      out[#out + 1] = (tag == "AUTH_WP_XMLRPC_PINGBACK" and 511 or 510) .. "=" .. tag .. (n > 0 and "/" .. n or "")
    end
    table.sort(out)
    return table.concat(out, " ")
  end)(s:sub(at))
end
-- tests/clients.rs: what a client does at a login and at XML-RPC, what cfm_body says, a proxy
-- without a client. Five values (`unread` or nothing, the client, the connection, `1` where
-- the client is a proxy, cfm_body's line), the body, then as `headed` has them. A counter is
-- over its threshold at once: so what is said is what counts.
local shd = inner(inner(det.detect_auth_burst, "window_count"), "shd")
local counted = {}
shd.incr = function(_, key) counted[#counted + 1] = key return 1e6 end
local function clients(s)
  local v, at = {}, 1
  for i = 1, 6 do
    local n, e = s:match("^(%d+):()", at)
    v[i], at = s:sub(e, e + n - 1), e + n
  end
  local is, ip, peer, proxy, line, body = unpack(v)
  return headed(function(h, method, uri, raw, query)
    local out = {}
    local function say(id, tag, n) if tag then out[#out + 1] = id .. "=" .. tag .. (n > 0 and "/" .. n or "") end end
    local tag = frozen.detect_cf_noclient(ip, peer, "", h, function(a) return a:lower() == ip:lower() and proxy == "1" end)
    if tag then say(337, tag:gsub(":CFW", ""), tag:find(":CFW") and 1 or 0) end
    local facts = up.parse_body_facts(line)
    if facts and method:lower() == "post" and body ~= "" then
      say(418, up.detect_body_facts_past(facts, raw, query), 0)
      say(419, up.detect_body_facts_disguise(facts), 0)
      if facts.glued then say(420, "GLUED", 0) end
    end
    local jetpack = "192.0.64.1"
    assert(det.is_jetpack_ip(jetpack) and not det.is_jetpack_ip("203.0.113.9"))
    if is ~= "unread" then say(501, det.detect_auth_burst("203.0.113.9", nil, uri, method, {}, query, body, h), 0) end
    counted = {}
    tag = det.detect_wp_login_probe(uri, method, h, "203.0.113.9", nil, {})
    say(502, tag, det.detect_wp_login_probe(uri, method, h, "203.0.113.9", nil, nil) and 1 or 0)
    assert((#counted == 1) == (tag == "AUTH_WP_LOGIN_HEAD"))
    local function legit(...) return det.is_known_legit_xmlrpc(uri, query, h, body, jetpack) and 2 or 0 end
    local real
    tag, real = gone.detect_xmlrpc_probe(uri, method, body, "203.0.113.9", query, h)
    say(tag == "AUTH_WP_XMLRPC_PINGBACK" and 511 or 510, tag, legit() + (real and 1 or 0))
    say(512, det.detect_xmlrpc_post_burst("203.0.113.9", nil, uri, method, {}, query, h, body), legit())
    local wish, app = crawl(h, method, query, "add_to_wishlist")
    say(531, wish, app and 1 or 0)
    return table.concat(out, " ")
  end)(s:sub(at))
end
checks.clients = clients
-- tests/upload_cfm.rs: a method, the Content-Type lines and a body, each behind its length and a
-- `:`, and what each rule on a body's bytes said of it: of 401 and 414 the kind of name, of 415 and
-- 426 without the file.
local function lines_of(head)
  local l = {}
  for x in head:gmatch("([^\n]*)\n") do l[#l + 1] = x end
  return #l < 2 and l[1] or l
end
function checks.upload_cfm(s)
  local v, at = {}, 1
  for i = 1, 3 do
    local n, e = s:match("^(%d+):()", at)
    v[i], at = s:sub(e, e + n - 1), e + n
  end
  local m, h, b, out = v[1], { ["content-type"] = lines_of(v[2]) }, v[3], {}
  local function say(id, tag) if tag then out[#out + 1] = id .. "=" .. tag end end
  if m == "POST" or m == "PUT" or m == "PATCH" then
    say(416, (up.detect_php_file_body(b, h) or ""):match("^(.*)_%u+$"))
  end
  if m == "POST" then
    say(401, up.upload_filename_kind((up.detect_upload_filename(b, h))))
    say(402, up.detect_upload_content(b, h))
    say(403, up.detect_upload_obfuscation(b, h))
    local head = up.detect_php_webshell_body(b, h)
    say(404, head)
    say(405, up.detect_script_obfuscation(b, h))
    say(412, up.detect_polyglot_upload(b, h))
    say(414, up.upload_archive_kind(up.detect_upload_archive_php(b, h)))
    say(415, (deep(b, h) or ""):match("^[^:]+"))
    say(417, not head and up.detect_php_webshell_body(b, h, 32768))
    say(426, (up.detect_upload_content_whole(b, h)))
    say(431, up.detect_php_char_pool_obfuscation(b))
    say(434, up.detect_php_superglobal_callable(b))
    say(436, up.detect_php_decode_chain(b))
    local first, hex = up.detect_php_encoded_opener(b)
    say(437, hex)
    say(438, first ~= hex and first)
    say(439, up.detect_php_numeric_xor_obfuscation(b))
  end
  table.sort(out)
  return table.concat(out, " ")
end
-- and what 418 to 420 said of a line of cfm_body's, the path as sent and the query
function checks.facts_cfm(s)
  local v, at = {}, 1
  for i = 1, 3 do
    local n, e = s:match("^(%d+):()", at)
    v[i], at = s:sub(e, e + n - 1), e + n
  end
  local f, out = up.parse_body_facts(v[1]), {}
  if f then
    local past, other = up.detect_body_facts_past(f, v[2], v[3]), up.detect_body_facts_disguise(f)
    if past then out[1] = "418=" .. past end
    if other then out[#out + 1] = "419=" .. other end
    if f.glued then out[#out + 1] = "420=GLUED" end
  end
  return table.concat(out, " ")
end
-- the fields as PHP registers them (tests/fields.rs): each_request_field and
-- each_multipart_field, every pair, then every file with where its content stands
local each_field = inner(det.php_request_fields, "each_request_field")
local each_part = inner(each_field, "each_multipart_field")
local content_type, media_type = inner(each_field, "php_content_type"), inner(each_field, "php_media_type")
function checks.fields(s)
  local all, at = {}, 1
  while at <= #s do
    local n, e = s:match("^(%d+):()", at)
    all[#all + 1], at = s:sub(e, e + n - 1), e + n
  end
  local method, query, body = all[1]:lower(), all[2], all[3]
  local ct = { unpack(all, 4) }
  local h, out = { ["content-type"] = #ct > 1 and ct or ct[1] }, {}
  each_field(method, query, body, h, function(k, v, src, enc)
    if enc then v = u.url_decode_once((v:gsub("%+", " "))) end
    out[#out + 1] = (src == "args" and "q" or "b") .. tohex(k) .. "=" .. tohex(v)
  end)
  local raw = content_type(h)
  if method == "post" and body ~= "" and media_type(raw) == "multipart/form-data" then
    out[#out + 1] = ""
    local files = #out
    local again, over = each_part(body, raw, nil, function(f, name, from, to)
      out[#out + 1] = ("f%s=%s=%d=%d"):format(tohex(f), name and tohex(name) or "-", from - 1, to)
    end)
    out[files] = (again and "1" or "0") .. (over and "1" or "0")
  end
  return table.concat(out, " ")
end
-- the requests CFM keeps with what a real PHP registered of each: how many, and one
local kept
function checks.fields_kept(s)
  kept = kept or dofile(arg[1] .. "/scripts/tests/fixtures/php_request_fields.lua")
  if s == "0" then return tostring(#kept) end
  local c = kept[tonumber(s)]
  local out = { tohex(c.method), tohex(c.query), tohex(c.ct), tohex(c.body) }
  for k, v in pairs(c.want) do out[#out + 1] = tohex(k) .. "=" .. (v == true and "*" or tohex(v)) end
  for _, f in ipairs(c.files) do out[#out + 1] = "f=" .. tohex(f) end
  return table.concat(out, "\t")
end
local fns = {
  lua_normalize = u.normalize,
  json_unescape_ascii = u.json_unescape_ascii,
  remove_sql_comments = u.strip_sql_comments,
}
local byte = {}
for c = 0, 255 do byte[("%02x"):format(c)] = string.char(c) end
for l in io.lines() do
  local name, h = l:match("^(%S+)\t(%x*)$")
  local s = h:gsub("%x%x", byte)
  if checks[name] then
    io.write(checks[name](s), "\n")
  else
    local v = assert(fns[name], name)(s)
    io.write(v and v:gsub(".", function(c) return ("%02x"):format(c:byte()) end) or "nil", "\n")
  end
end
