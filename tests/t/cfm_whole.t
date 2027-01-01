# ngx_cfm (modules/ngx_cfm/src/get.rs, body.rs, post.rs, uploads.rs; cfm_flow's body.rs): requests with a body, and of any method, from the first step to the last where
# the mode is `whole` (NATIVE-FLOW.md, step 5.6). Which bodies are read is cfm_flow's tests' (body_cfm.tsv, which CFM's Lua made); that the real cfm.lua does the same is
# tests/cfm-conf.sh's ("with a body"). This is the way:
#   1     what the site gets, next to what it gets where a Lua reads the body: every way that one can arrive, and sizes around the buffer's;
#   2     a location that streams goes on streaming what is not read, and what is read has a length there;
#   3     bodies that nginx ends: too long, never whole, no number; `Expect: 100-continue`;
#   4     the WAF and a body: each end, what the daemon hears, a body that lies in a file, past what the WAF reads;
#   5     logins: too many of a client who has solved a challenge;
#   6     a challenged form is kept, and comes back: once, to its own visitor, byte for byte; what is not kept;
#   7     one that comes back and has not solved it, or is a login too many, or has something the WAF refuses;
#   8     the login that came back passes once in a window, for cfm-edge and the Lua together;
#   9     uploads: handed over, as what; none of a refused one;
#   10    a visitor who waits for ClamAV: clean, found, no answer in time, another answer than 200, in memory and in a file; what comes of a hit next to it;
#   11    no daemon: an upload passes, and its file goes;
#   12    the client is gone: while it sends; while ClamAV looks or the daemon decides, where what came whole is still delivered; nothing stays, and every place is free again;
#   13    by HTTP/2, side by side;
#   14    what stays cfm.lua's, and finds its body read or not as it was;
#   15    the comparison, where cfm.lua does it;
#   16    a fault of ours (only the ASan build has one to ask for);
#   17    many at once, with pieces that come slowly;
#   18    HTTP/2 and HTTP/3 without a length;
#   19    one connection for many, one behind the other, also after a refusal of a body that nobody read;
#   20    a body that nginx has thrown away (an error_page that leads on to the site);
#   21    the directory of the scans is full;
#   22    a reload while requests wait;
#   23    client_body_in_file_only;
#   24    the 65th who waits for ClamAV is cfm.lua's, before anything was done;
#   25    more questions than connections: nothing is scanned, told or counted twice;
#   26-27 what the node sets for its forms: none, so long, for so long; a worker that was not told;
#   28    no form is lost that cfm.lua would keep: it is left to it;
#   29    a challenged form in which ClamAV finds something is not kept;
#   30    only a GET comes back;
#   31    one that came back and passes unread is counted and said;
#   32    a cleared client's forms are no pages;
#   33    a place for the daemon's word is held while ClamAV takes its time;
#   34    without the WAF a body is read after the daemon's word, which is asked for once;
#   35-36 who came back for a form has its places before it is the POST again, or is cfm.lua's as the GET that it is, and the form is still there;
#   37    nginx ends the reading of a body itself, and an error_page leads on;
#   38    a form that the WAF challenged is kept anew after the wait for ClamAV;
#   39    so is the room for the daemon's mark held;
#   40    what is held is nobody else's;
#   41    what passes without a word of the WAF or the daemon is counted;
#   42-43 what is armed, taken back or over while a request waits is looked at where cfm.lua looks: a deny after the body and the scan; for who comes back for a form its
#         clearance too, after its GET has ended;
#   44    what is held for a mark no telling takes; the last two places are enough for an upload;
#   45    an answer of the daemon that is kept says nothing of a deny that is newer.
use Test::Nginx::Socket 'no_plan';
use Digest::SHA 'sha256', 'sha256_hex';
use FindBin;
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(1);
worker_connections(4096);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $INIT = <<'_EOC_';
local ffi, base = require "ffi", require "resty.core.base"
ffi.cdef [[
    void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget); int cfm_native_status_v1(unsigned char *out, size_t cap);
    void cfm_waf_budgets_v1(const uint32_t *of, size_t n); int cfm_waf_spare_v1(const char *client, size_t len, uint32_t secs);
    void cfm_post_told_v1(int enabled, uint64_t longest, uint64_t secs); int kill(int pid, int sig);
    typedef struct { const unsigned char *data; size_t len; } cfm_post_str_t; int cfm_post_back_v1(void *r, cfm_post_str_t *body, cfm_post_str_t *uri);
    int cfm_ask_start_v1(void *r, void *sem, uint64_t *id); int cfm_ask_tell_v1(const unsigned char *path, size_t path_len, const unsigned char *body, size_t body_len); int cfm_ask_take_v1(uint64_t id, unsigned char *out, size_t cap, size_t *len);
    void cfm_hit_told_v1(uint32_t push_secs, int redirect); int cfm_hit_hold_v1(void *r); int cfm_waf_push_v1(const char *key, size_t len, const char *ip, size_t ip_len, uint32_t secs); int cfm_waf_push_forget_v1(const char *ip, size_t len); int cfm_waf_pushed_v1(void);
    int cfm_waf_node_v1(const char *name, size_t name_len, const char *value, size_t value_len);
    void cfm_hit_said_v1(void *r, int what, const char *text, size_t len, const char *key, size_t key_len, uint32_t secs);
    typedef struct { const unsigned char *data; size_t len; } str_t;
    typedef struct { uint32_t size, reserved; str_t ip, waf, rule, tag; } upload_t; int cfm_upload_v1(void *r, const upload_t *in);
    typedef struct { uint32_t size, max_headers; str_t method, uri, raw_uri, query, host, cookie, body; size_t body_budget; uint32_t body_flags, reserved; size_t body_read;
        str_t client, peer, facts; uint32_t client_flags, reserved2; } in_t;
    typedef struct { uint32_t id, action, ttl, was; str_t reason; } ruling_t;
    typedef struct { uint32_t size, flags; str_t line; const uint32_t *skip; size_t skips; str_t count_as; size_t wide; uint32_t after_challenge, after_high_risk; } how_t;
    typedef struct { uint32_t size, hits, notes, silents, head, cleared, cleared_head, turned, uncounted, failed; const ruling_t *hit; const void *note; const uint32_t *silent; } out_t;
    int cfm_waf_decide_v1(void *r, const in_t *in, const how_t *how, out_t *out);
    int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len, const unsigned char *scope, size_t scope_len,
        const unsigned char *secret, size_t secret_len, int64_t exp, unsigned char *out, size_t cap);
    typedef struct { size_t ctx_index; } realip_t;
    extern realip_t ngx_http_realip_module;
]]
local function give(to, s) to.data, to.len = ffi.cast("const unsigned char *", s), #s end
local keep
-- as cfm.lua: the verdict (the one that cfm-edge has, or its own question); `lie`: one thing of it is not as it should be
function decide(body, lie)
    local v, i, h, o = ngx.var, ffi.new("in_t"), ffi.new("how_t"), ffi.new("out_t")
    i.size, h.size, o.size = ffi.sizeof(i), ffi.sizeof(h), ffi.sizeof(o)
    keep = { ngx.req.get_method(), v.uri, v.request_uri, v.args or "", v.host, v.remote_addr, v.http_cookie or "", body, v.realip_remote_addr, body ~= "" and v.cfm_body_facts or "", body ~= "" and v.cfm_waf_hits or "" }
    i.max_headers, h.after_challenge, h.after_high_risk, h.wide = 1000, 1, 5, 32768
    give(i.method, keep[1]) give(i.uri, keep[2]) give(i.raw_uri, keep[3]) give(i.query, keep[4]) give(i.host, keep[5]) give(i.client, keep[6]) give(h.count_as, keep[6])
    give(i.cookie, keep[7]) give(i.body, keep[8]) give(i.peer, keep[9]) i.body_read, i.body_budget = 32768, lie == "budget" and 7 or (v.http_content_type or ""):find("urlenc", 1, true) and 8192 or (v.http_content_type or ""):find("multi", 1, true) and 16384 or 2048
    if keep[10] ~= "" then give(i.facts, keep[10]) end
    if keep[11] ~= "" then give(h.line, keep[11]) end
    if lie == "flags" then i.body_flags = 4 end
    local rc = ffi.C.cfm_waf_decide_v1(base.get_request(), i, h, o)
    return rc .. " " .. o.hits .. (o.hits > 0 and ":" .. o.hit[0].id .. "/" .. o.hit[0].action or "")
end
function upload(ip, waf, rule, tag)
    local u = ffi.new("upload_t")
    u.size = ffi.sizeof(u)
    keep = { ip, waf, rule, tag }
    give(u.ip, ip) give(u.waf, waf) give(u.rule, rule) give(u.tag, tag)
    return ffi.C.cfm_upload_v1(base.get_request(), u)
end
function hold() return ffi.C.cfm_hit_hold_v1(base.get_request()) end
function said(what, text, key, secs) ffi.C.cfm_hit_said_v1(base.get_request(), what, text, #text, key or "", #(key or ""), secs or 0) end
-- a client that came itself, without a proxy: nothing but loopback can connect here, so what the realip module remembers of the peer goes (`r->ctx`, the third word of a request)
function direct() ffi.cast("void ***", base.get_request())[2][ffi.C.ngx_http_realip_module.ctx_index] = nil end
function cookie(ip, host)
    local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
    return "cfm_clearance=" .. ffi.string(b, ffi.C.cfm_clear_mint_v1(ip, #ip, host, #host, "web", 3, key, #key, ngx.time() + 60, b, 4096))
end
-- one request, its body in the pieces of a table or whole: its status, action, upstream, whose it was; all of the answer; what the site got
function send(method, target, body, h)
    h = h or {}
    local s = assert(ngx.socket.tcp())
    s:settimeout(8000)
    assert(s:connect("127.0.0.1", h.port or ngx.var.server_port))
    local ip, host = h.ip or "203.0.113.9", h.host or "a.example"
    local parts = type(body) == "table" and body or { body }
    local n = 0
    for _, p in ipairs(parts) do n = n + #p end
    local head = method .. " " .. target .. " HTTP/1." .. (h.old and 0 or 1) .. "\r\nHost: " .. host .. "\r\nConnection: close\r\nCF-Connecting-IP: " .. ip .. "\r\n" ..
        (h.cleared and "Cookie: " .. cookie(ip, host) .. "\r\n" or "") .. (h.mode and "X-Mode: " .. h.mode .. "\r\n" or "") ..
        (h.type ~= false and "Content-Type: " .. (h.type or "application/x-www-form-urlencoded") .. "\r\n" or "") ..
        (h.chunked and "Transfer-Encoding: chunked\r\n" or body and h.says ~= false and "Content-Length: " .. (h.says or n) .. "\r\n" or "") .. (h.more or "") .. "\r\n"
    -- a small one comes with the head
    if #parts == 1 and not h.chunked and not h.apart then assert(s:send(head .. parts[1])) else
        assert(s:send(head))
        for _, p in ipairs(parts) do
            if h.wait then ngx.sleep(h.wait) end
            s:send(h.chunked and #p > 0 and ("%x\r\n"):format(#p) .. p .. "\r\n" or p)
        end
        if h.chunked then s:send("0\r\n\r\n") end
    end
    if h.leave then ngx.sleep(h.leave) return s:close() end
    local a, _, rest = s:receive("*a")
    a = a or rest or ""
    s:close()
    local f = function(p) return a:match(p) or "-" end
    return table.concat({ f("^HTTP/1.1 (%d+)"), f("X%-CFM%-Action: (%S+)"), f("X%-Vars: %[([^%]]*)"), a:find("X-Lua", 1, true) and "lua" or "native" }, " "), a, f("site<(.-)>")
end
-- a program that asks this worker: nobody here may wait for it
function sh(cmd)
    local out = os.tmpname()
    os.execute("{ timeout 8 " .. cmd .. "; } >" .. out .. ".part 2>/dev/null </dev/null && mv " .. out .. ".part " .. out .. ".done || mv " .. out .. ".part " .. out .. ".done &")
    for _ = 1, 160 do
        ngx.sleep(0.05)
        local f = io.open(out .. ".done", "rb")
        if f then local a = f:read("*a") f:close() os.remove(out .. ".done") os.remove(out) return a end
    end
    return "no end"
end
-- what lies in a directory of ours
function left_in(dir, name) local p = io.popen("find " .. dir .. " -type f -name '*" .. (name or "") .. "*' | wc -l") local n = p:read("*l") p:close() return n end
PENDING = "/var/lib/cfm/scanner/pending"
function get(target, h) h = h or {} if h.type == nil then h.type = false end return send("GET", target, nil, h) end
function post(target, body, h) return send("POST", target, body, h) end
function policy(mode)
    local f = assert(io.open(root .. "/up.conf", "w"))
    f:write("cfm-uploads 1\ndir " .. root .. "/up\nmax 5000000\nall " .. mode .. "\nend\n") f:close()
end
one_str, other_str = require("ffi").new("cfm_post_str_t[1]"), require("ffi").new("cfm_post_str_t[1]")
-- a form that meets its challenge: where its visitor is to come back to
function kept(target, body, h) h = h or {} h.host = h.host or "chal.example" local l, a = post(target, body, h) return ngx.unescape_uri((a:match("Location: [^\r]+next=([^\r]+)") or "none")), l end
root = ngx.config.prefix() .. "html/w"
os.execute("mkdir -p -m 777 " .. root .. " " .. root .. "/up /var/lib/cfm/scanner/pending; chmod 777 " .. root .. " /var/lib/cfm/scanner/pending")
policy("off")
os.execute("chmod 666 " .. root .. "/up.conf")
function notes()
    local p, l = io.popen("cd " .. root .. "/up && cat *.note 2>/dev/null; ls | grep -c body; rm -f *"), {}
    for x in p:lines() do l[#l + 1] = x end
    p:close()
    return table.concat(l, " "):gsub(string.char(92) .. "/", "/")
end
function form(name, value, file) return "--b\r\nContent-Disposition: form-data; name=\"" .. name .. "\"" .. (file and "; filename=\"" .. file .. "\"" or "") .. "\r\n\r\n" .. value .. "\r\n--b--\r\n" end
FORM = "multipart/form-data; boundary=b"
function told() ngx.sleep(0.05) local d = ngx.shared.seen local t = d:get("told") or "" d:set("told", "") return (t:gsub(string.char(92) .. "/", "/")) end
function counts(names)
    local b, l = ffi.new("unsigned char[16384]"), {}
    local s = require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 16384)))
    for n in names:gmatch("%S+") do l[#l + 1] = n .. "=" .. tostring(s.flow[n] or s.ask[n] or s.post[n]) end
    return table.concat(l, " ")
end
_EOC_
our $TOKEN = "0123456789abcdef0123456789abcdef";
sub file { my ($magic, $rows) = @_; my $about = "1 1700000000"; "$magic $about " . sha256_hex("$about\n$rows") . "\n$rows" }
our $TABLES = do { local (@ARGV, $/) = ("$FindBin::Bin/../front.bin"); <> };
our $NODE = do { my @l = ("s cookie_refresh 1", "s cookie_life 3600", "s cadence 0", "s policies 1", "s site_cache 1", "s micro_cache 1", "t 203.0.113.77"); file("CFMNODE1", join("", map { "$_\n" } @l) . "end " . @l . "\n") };
sub rule { my ($id, $word, $mode, $family, $pos, $say) = @_; $say = defined $say ? qq(, "say": "$say") : "";
    qq({"id": $id, "tag": "T$id", "mode": "$mode", "tags": ["$family"], "cfm": {"pos": $pos$say}, "phase": "request", "where": [{"t": "query"}], "match": [{"op": "pm", "v": ["$word"]}]}) }
our $RULES = '{"version": 1, "window": 32768, "rules": [' . join(", ",
    rule(301, "union", "block", "WAF_SQLI", 60), rule(404, "probe", "logonly", "WAF_BAD_UA", 70), rule(401, "chalone", "logonly", "WAF_ONE", 80), rule(402, "chaltwo", "challenge_v2", "WAF_TWO", 90),
    rule(403, "chalclick", "challenge_click", "WAF_CLICK", 100), rule(320, "shell", "challenge_v2", "WAF_RCE", 110), rule(501, "login", "challenge_v2", "WAF_AUTH_BURST", 40),
    rule(530, "add-to-cart", "logonly", "WAF_CART_CRAWL", 120, "WAF_CART_CRAWL:CRAWLER"), rule(531, "wishlist", "logonly", "WAF_WISHLIST_CRAWL", 130),
    rule(10034, "evid", "logonly", "WAF_CVE", 140),
    map { my ($id, $word, $mode, $family, $pos) = @$_; qq({"id": $id, "tag": "B$id", "mode": "$mode", "tags": ["$family"], "cfm": {"pos": $pos}, "where": [{"t": "field"}], "match": [{"op": "pm", "v": ["$word"]}]}) }
        [416, "xblock", "block", "WAF_BODY", 210], [426, "xlog", "logonly", "WAF_BLOG", 220], [425, "xchal", "challenge_v2", "WAF_BCHAL", 230]) . "]}";
our @FILES = (["t.bin", $TABLES], ["n", $NODE], ["x", file("CFMEXCL1", "e host block 0 1 0 0 0 own.example\nr 404\nend 1\n")], ["c", file("CFMCACHE1", "h pages.example 1 0 60 0\nend 1\n")],
    ["token.lua", "return \"$TOKEN\"\n"], ["rules.json", $RULES], ["init.lua", do { no warnings; our $INIT }]);

our $HTTP = q{
    lua_shared_dict seen 1m;
    set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
    cfm_node $TEST_NGINX_HTML_DIR/n;
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/x;
    cfm_cache_policy $TEST_NGINX_HTML_DIR/c;
    cfm_waf_rules $TEST_NGINX_HTML_DIR/rules.json;
    cfm_throttle on;
    cfm_ask $TEST_NGINX_HTML_DIR/d.sock token=$TEST_NGINX_HTML_DIR/token.lua copies=64k timeout=300ms;
    map $http_x_front $front { default on; }
    map $http_x_mode $middle { default whole; all all; on on; compare compare; off off; }
    map $http_x_post $cfm_post_mode { default on; compare compare; }
    cfm_post 1m;
    cfm_uploads $TEST_NGINX_HTML_DIR/w/up.conf;
    cfm_body_max_uploads 50;
    client_body_buffer_size 64k; client_max_body_size 8m; client_body_timeout 1s;
    client_body_temp_path $TEST_NGINX_HTML_DIR/spool;
    cfm_middle $middle;
    map $http_upgrade $cfm_ws_upgrade { default ""; websocket websocket; }
    init_by_lua_block {
        dofile(ngx.config.prefix() .. "html/init.lua")
    }
    init_worker_by_lua_block {
        local ffi = require "ffi"
        -- (the plain challenge is a node's own)
        ffi.C.cfm_waf_node_v1("401", 3, "challenge", 9)
        ffi.C.cfm_waf_told_v1(1, 1000, 2048)
        ffi.C.cfm_hit_told_v1(60, 1)
        if not post_untold then ffi.C.cfm_post_told_v1(1, post_longest or 524288, post_secs or 90) end
        if not untold then ffi.C.cfm_waf_budgets_v1(ffi.new("uint32_t[6]", 2048, 8192, 32768, 16384, 16384, 32768), 6) end
    }
    server { listen unix:$TEST_NGINX_HTML_DIR/d.sock; client_body_in_file_only off; location / { content_by_lua_block {
        local d, u = ngx.shared.seen, ngx.var.uri
        if u == "/nginx/waf/stats" then return ngx.exit(200) end
        if u == "/nginx/ip" or u == "/nginx/observe" then
            ngx.req.read_body()
            local b = ngx.req.get_body_data()
            if b:find("hang.example", 1, true) then d:incr("hang", 1, 0) ngx.sleep(2) end
            if b:find("slow.example", 1, true) then ngx.sleep(0.15) end
            d:set("told", (d:get("told") or "") .. u:sub(8) .. " " .. b .. "\n")
            d:set("heard", ngx.now())
            ngx.header["Content-Length"] = 0
            return ngx.exit(200)
        end
        if u == "/nginx/upload/scan" then
            ngx.req.read_body()
            local b = ngx.req.get_body_data()
            local j = require("cjson").decode(b)
            local f = io.open(j.body_file, "rb")
            local all = f and f:read("*a") or "no file"
            if f then f:close() end
            if j.already_copied then os.remove(j.body_file) end
            d:set("scan", j.ip .. " " .. j.host .. " " .. j.uri .. " " .. j.method .. " " .. (j.filename or "-") .. " " .. j.waf .. " " .. (j.waf_rule_id or "-") .. " " .. (j.reason or "-") .. " " .. #all .. " "
                .. ngx.md5(all):sub(1, 6) .. " " .. tostring(j.already_copied))
            d:incr("scans", 1, 0)
            if all:find("HANG", 1, true) then ngx.sleep(4.5) end
            if all:find("SLOW", 1, true) then ngx.sleep(0.4) if AFTER then AFTER:post(3) end end
            if all:find("LONG", 1, true) then ngx.sleep(2.3) end
            if all:find("ODD", 1, true) then return ngx.exit(500) end
            b = all:find("EICAR", 1, true) and '{"block":true,"verdict":"infected","signature":"Test.Eicar"}' or '{"block":false,"verdict":"clean"}'
            ngx.header["Content-Length"] = #b ngx.print(b)
            return
        end
        d:incr("n", 1, 0)
        if ngx.var.arg_host == "slowly.example" then ngx.sleep(0.15) elseif ngx.var.arg_host == "crawls.example" then ngx.sleep(1.5) end
        if ngx.var.arg_host == "turns.example" and TURNED then local b = '{"ip_action":"block","vhost_action":"allow","policy_deny":true}' ngx.header["Content-Length"] = #b return ngx.print(b) end
        if ngx.var.arg_host == "policy.example" then local b = '{"ip_action":"block","vhost_action":"allow","policy_deny":true}' ngx.header["Content-Length"] = #b return ngx.print(b) end
        if ngx.var.arg_host == "held.example" then while not RELEASED do ngx.sleep(0.02) end end
        local b = '{"ip_action":"allow","vhost_action":"allow"}'
        if ngx.var.arg_host == "chal.example" or ngx.var.arg_host == CHALLENGED then b = '{"ip_action":"allow","vhost_action":"challenge"}' end
        if ngx.var.arg_host == "block.example" then b = '{"ip_action":"block","vhost_action":"allow"}' end
        ngx.header["Content-Length"] = #b ngx.print(b)
    } } }
    # the site: what it was sent, in one line
    server { listen unix:$TEST_NGINX_HTML_DIR/s.sock; client_body_in_file_only off; client_max_body_size 0; client_body_buffer_size 8m; location / { content_by_lua_block {
        ngx.req.read_body()
        local b, h = ngx.req.get_body_data() or "", ngx.req.get_headers()
        ngx.say("site<", ngx.var.request_method, " ", ngx.var.request_uri, " ", h["content-type"] or "-", " ", h["content-length"] or "-", " ", h["transfer-encoding"] or "-", " ", #b, " ", ngx.md5(b):sub(1, 6), ">")
    } rewrite_by_lua_block { ngx.update_time() ngx.shared.seen:set("called", ngx.now()) ngx.shared.seen:incr("sent", 1, 0) } } }
};
our $SERVER = q{
    set $cfm_upstream "cfm_apache"; set $cfm_pass "-"; set $cfm_lua_ms "-"; set $cfm_micro_why ""; set $cfm_flow ""; set $cfm_origin_conf "1"; set $cfm_middle "";
    set $cfm_cache_skip "1"; set $cfm_cache_gen "0"; set $cfm_force_challenge ""; set $cfm_body_buffered "1"; set $cfm_edge_sc "";
    cfm_clear_guard on; cfm_body on;
    cfm_flow front $front;
    add_header X-Vars "[$cfm_upstream] $cfm_pass." always;
    access_by_lua_block {
        -- cfm.lua: reads the body where this test says so
        if ngx.var.http_x_read then ngx.req.read_body() end
        -- as cfm_post.lua, where a request comes back for its form
        if ngx.var.http_x_back then ngx.req.read_body() ngx.shared.seen:incr("lua_back", require("ffi").C.cfm_post_back_v1(require("resty.core.base").get_request(), one_str, other_str), 0) end
        local b, f = ngx.req.get_body_data() or "", ngx.req.get_body_file()
        if f then f = assert(io.open(f, "rb")) b = f:read(32768) f:close() end
        ngx.header["X-Lua"] = decide(b:sub(1, 32768), ngx.var.http_x_lie)
        if ngx.var.http_x_upload then local w, r, t = ngx.var.http_x_upload:match("(%S+) (%S+) (%S+)") upload(ngx.var.remote_addr, w, r == "-" and "" or r, t == "-" and "" or t) end
    }
    proxy_http_version 1.1;
    # (the server's own is Test::Nginx's)
    location / { client_max_body_size 8m; proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
    location ~ \.php|/stream { client_max_body_size 8m; set $cfm_body_buffered ""; proxy_request_buffering off; proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
};
sub pair { my $d = "/tmp/cfm_whole.$$"; mkdir $d; system(qq(openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=a.example" -keyout $d/k -out $d/c 2>/dev/null)) == 0 or die; my @f = map { local (@ARGV, $/) = ("$d/$_"); [$_ . ".pem", <>] } qw(k c); unlink "$d/k", "$d/c"; rmdir $d; @f }
# the same server by HTTP/3
sub quic { "server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_2 quic; ssl_certificate \$TEST_NGINX_HTML_DIR/c.pem; ssl_certificate_key \$TEST_NGINX_HTML_DIR/k.pem; $main::SERVER }\n" }
sub go { my ($lua) = @_; $main::SERVER . "location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {\n$lua\n} }" }

# the tables with a deny of 203.0.113.9, with one of a country (which nobody here knows of a client: the daemon is to say), and with the client's clearance taken back; `table_is` puts one in
# the place of the other, and workers look once a second
sub seal { my ($b) = @_; substr($b, 16, 8) = pack("Q<", length $b); substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b }
our $DENY = do { my $b = $TABLES; substr($b, 72 + 32 + 1, 1) = "\x02"; substr($b, 72 + 32 + 24, 4) = pack("V", 1); substr($b, 512 + 8, 0) = pack("VVCx3", 0xCB007109, 0, 32); seal($b) };
our $REV = do { my $b = $TABLES; substr($b, 72 + 128 + 1, 1) = "\x02"; substr($b, 72 + 128 + 16, 4) = pack("V", 1); substr($b, 512 + 20, 0) = pack("VV", 0xCB007109, 0); seal($b) };
our $COUNTRY = do { my $b = $TABLES; substr($b, 72 + 32 + 1, 1) = "\x02"; substr($b, 72 + 32 + 16, 4) = pack("V", 1); substr($b, 512 + 8, 0) = pack("a2x2V", "GR", 0); seal($b) };
our @TF = ((grep { $_->[0] ne "init.lua" } @FILES), ["t.deny", $DENY], ["t.rev", $REV], ["t.cc", $COUNTRY], ["init.lua", $INIT . q{
TAB = ngx.config.prefix() .. "html/tab"
os.execute("mkdir -p -m 755 " .. TAB .. "; cd " .. TAB .. "/.. && for f in bin deny rev cc; do cp t.$f tab/t.$f; done; cp t.bin tab/cur; chown -R root:root tab")
function table_is(f) os.execute("cd " .. TAB .. "; cp " .. f .. " new; mv new cur") ngx.sleep(1.3) end
function lit(k, v) return string.char(0, #k) .. k .. string.char(#v % 256) .. v end
function slit(k, v) if #v < 127 then return lit(k, v) end local n = #v - 127 return string.char(0, #k) .. k .. string.char(127, n % 128 + 128, math.floor(n / 128)) .. v end
function fr(t, f, sid, p) return string.char(0, math.floor(#p / 256), #p % 256, t, f, 0, 0, math.floor(sid / 256), sid % 256) .. p end
PRE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" .. fr(4, 0, 0, "")
function h2(path, host, ip, more) local s = ngx.socket.tcp() s:settimeout(1500) assert(s:connect("127.0.0.1", ngx.var.server_port))
  s:send(PRE .. fr(1, 4, 1, lit(":method", "GET") .. slit(":path", path) .. lit(":scheme", "http") .. lit(":authority", host) .. lit("cf-connecting-ip", ip) .. (more or ""))) return s end
function h2end(s) s:send(fr(0, 1, 1, "")) local a, _, rest = s:receive("*a") s:close() a = a or rest or "" return a:match("site<(.-)>") or "no site: " .. #a end
function cookie_for(ip, host, secs)
    local ffi = require "ffi"
    local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
    return "cfm_clearance=" .. ffi.string(b, ffi.C.cfm_clear_mint_v1(ip, #ip, host, #host, "web", 3, key, #key, ngx.time() + secs, b, 4096))
end
}]);
our $H2 = $HTTP =~ s/HTML_DIR\/t.bin/HTML_DIR\/tab\/cur/r =~ s/client_body_timeout 1s/client_body_timeout 10s/r;

run_tests();

__DATA__

=== TEST 1: what the site gets
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local reads = 0
    local function same(what, method, target, body, h)
        h = h or {}
        local l, a, ours = send(method, target, body, h)
        local more = h.more
        h.mode, h.more = "off", (more or "") .. (h.read ~= false and "X-Read: 1\r\n" or "")
        local _, _, theirs = send(method, target, body, h)
        h.mode, h.more = nil, more
        if h.read ~= false then reads = reads + 1 end
        if ours ~= theirs or ours == "-" or not l:find("native", 1, true) then ngx.say(what, ": ", l, " ", ours, " but ", theirs) end
        return ours
    end
    ngx.say(same("a form", "POST", "/a%20b?x=%22", "a=1&b=2"))
    for _, n in ipairs { 1, 900, 32767, 32768, 32769, 65535, 65536, 65537, 81919, 81920, 81921, 200000, 3000000 } do
        local b = ("0123456789abcdef"):rep(math.ceil(n / 16)):sub(1, n)
        for _, t in ipairs { "/x", "/x.php" } do
            same("at once " .. n .. t, "POST", t, b)
            same("apart " .. n .. t, "POST", t, b, { apart = true })
            same("in two " .. n .. t, "POST", t, { b:sub(1, n / 2), b:sub(math.floor(n / 2) + 1) }, { wait = 0.01 })
            same("chunked " .. n .. t, "POST", t, { b:sub(1, n / 3), b:sub(math.floor(n / 3) + 1) }, { chunked = true, wait = n < 100000 and 0.005 or nil })
        end
        if n <= 65536 then same("PUT " .. n, "PUT", "/x", b, { type = "application/json" }) same("DELETE " .. n, "DELETE", "/x", b, { type = "text/plain" }) same("GET " .. n, "GET", "/x", b) end
        same("PUT as it comes " .. n, "PUT", "/stream", b, { type = "image/png", read = false })
    end
    ngx.say(same("nothing", "POST", "/x", ""))
    ngx.say(same("no length", "POST", "/x", nil, { type = false }))
    ngx.say(same("no body", "OPTIONS", "/x", nil, { type = false, read = false }))
    ngx.say(same("HTTP/1.0", "POST", "/x", "abc", { old = true }))
    ngx.say(same("a type alone", "GET", "/x", nil, { read = false }))
    ngx.say(counts("body_read") == "body_read=" .. reads and reads > 120 and "each was read once" or counts("body_read") .. " of " .. reads, ", ", counts("get_failed left_body left_hit"))
    ngx.say(left_in(ngx.config.prefix() .. "html/spool"), " files left")
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 60
--- response_body
POST /a%20b?x=%22 application/x-www-form-urlencoded 7 - 7 ed04c9
POST /x application/x-www-form-urlencoded 0 - 0 d41d8c
POST /x - - - 0 d41d8c
OPTIONS /x - - - 0 d41d8c
POST /x application/x-www-form-urlencoded 3 - 3 900150
GET /x application/x-www-form-urlencoded - - 0 d41d8c
each was read once, get_failed=0 left_body=0 left_hit=0
0 files left
--- no_error_log
[error]



=== TEST 2: what streams
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function see(what, method, target, type, h)
        h = h or {} h.type, h.wait, h.chunked = type, 0.1, h.chunked ~= false
        ngx.update_time()
        local from = ngx.now()
        local l, _, site = send(method, target, { "aa", "bb", "cc" }, h)
        ngx.say(what, ": ", l, " ", site, " ", ngx.shared.seen:get("called") - from < 0.15 and "as it comes" or "when whole")
    end
    see("a picture", "POST", "/stream", "image/png") see("its length", "POST", "/stream", "image/png", { chunked = false })
    see("a program", "POST", "/a.php", "image/png") see("PUT", "PUT", "/stream", "text/plain") see("held back", "POST", "/", "image/png")
    ngx.say(counts("body_read get_site"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
a picture: 200 allow cfm_apache native POST /stream image/png - chunked 6 61a601 as it comes
its length: 200 allow cfm_apache native POST /stream image/png 6 - 6 61a601 as it comes
a program: 200 allow cfm_apache native POST /a.php image/png 6 - 6 61a601 when whole
PUT: 200 allow cfm_apache native PUT /stream text/plain - chunked 6 61a601 as it comes
held back: 200 allow cfm_apache native POST / image/png 6 - 6 61a601 when whole
body_read=1 get_site=5
--- timeout: 10
--- no_error_log
[error]



=== TEST 3: what nginx ends
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    ngx.say((post("/", "a", { says = 9000000 })))
    ngx.say((post("/a.php", { ("x"):rep(8192):rep(600), ("x"):rep(8192):rep(600) }, { chunked = true }):sub(1, 3)))
    ngx.say((post("/", "a=1", { says = 10 })))
    post("/", "a=1", { says = 10, leave = 0 })
    ngx.say((post("/a.php", "zz\r\n", { more = "Transfer-Encoding: chunked\r\n", says = "0" }):sub(1, 3)))
    -- (this one nginx reads, and finds it out at once)
    ngx.say((post("/a.php", "zz\r\n", { more = "Transfer-Encoding: chunked\r\n", says = false }):sub(1, 3)))
    local l, a = post("/", { "a=1", "&b=2" }, { more = "Expect: 100-continue\r\n", wait = 0.05 })
    ngx.say(a:match("^HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200") and "asked for" or a:sub(1, 30), " ", a:match("site<(.-)>"))
    l, a = post("/stream", "a", { type = "image/png", more = "Expect: 100-continue\r\n" })
    ngx.say(a:match("^HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200") and "asked for" or a:sub(1, 30))
    ngx.say(counts("get_failed front_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
413 - cfm_apache native
413
- - - native
400
400
asked for POST / application/x-www-form-urlencoded 7 - 7 ed04c9
asked for
get_failed=0 front_failed=0
--- timeout: 10
--- error_log
client intended to send too large body
client intended to send too large chunked body



=== TEST 4: the WAF and a body
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function see(body, h, t) ngx.say((post(t or "/p?q=1", body, h))) ngx.print(told()) end
    see("a=xblock", { ip = "203.0.113.1", more = "User-Agent: A\r\n" })
    see("a=xlog", { ip = "203.0.113.2" }) see("a=ok", {}) see("a=xchal", { ip = "203.0.113.3", type = "application/x-www-form-urlencoded; x=1" })
    see("a=xchal", { ip = "203.0.113.4", cleared = true }) see("a=1", { ip = "203.0.113.5" }, "/?a=union")
    -- in a file, and in two pieces
    see("b=xblock&a=" .. ("x"):rep(100000), { ip = "203.0.113.6" }) see({ "a=xbl", "ock" }, { ip = "203.0.113.7", chunked = true, wait = 0.01 }) see({ "a=xbl", "ock" }, { ip = "203.0.113.7", wait = 0.01 }, "/x.php")
    ngx.say(counts("hit_done hit_told hit_quiet hit_untold"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
403 block cfm_block native
observe {"ip":"203.0.113.1","host":"a.example","uri":"/p?q=1","method":"POST","status":403,"reason":"WAF_BODY:B416_FORM","waf_rule_id":416,"ua":"A"}
ip {"ip":"203.0.113.1","action":"block","ttl_sec":10,"reason":"WAF_BODY:B416_FORM","host":"a.example","uri":"/p?q=1","method":"POST","waf_rule_id":416,"ua":"A","content_type":"application/x-www-form-urlencoded"}
200 logonly cfm_apache native
ip {"ip":"203.0.113.2","action":"logonly","ttl_sec":600,"reason":"WAF_BLOG:B426","host":"a.example","uri":"/p?q=1","method":"POST","waf_rule_id":426,"content_type":"application/x-www-form-urlencoded"}
200 allow cfm_apache native
303 challenge_resume cfm_challenge_resume native
ip {"ip":"203.0.113.3","action":"challenge_v2","ttl_sec":600,"reason":"WAF_BCHAL:B425","host":"a.example","uri":"/p?q=1","method":"POST","waf_rule_id":425,"content_type":"application/x-www-form-urlencoded; x=1"}
200 logonly_pc cfm_apache native
ip {"ip":"203.0.113.4","action":"logonly","ttl_sec":600,"reason":"WAF_BCHAL:B425","host":"a.example","uri":"/p?q=1","method":"POST","waf_rule_id":425,"content_type":"application/x-www-form-urlencoded"}
403 block cfm_block native
observe {"ip":"203.0.113.5","host":"a.example","uri":"/?a=union","method":"POST","status":403,"reason":"WAF_SQLI:T301","waf_rule_id":301,"ua":""}
ip {"ip":"203.0.113.5","action":"block","ttl_sec":10,"reason":"WAF_SQLI:T301","host":"a.example","uri":"/?a=union","method":"POST","waf_rule_id":301,"content_type":"application/x-www-form-urlencoded"}
403 block cfm_block native
observe {"ip":"203.0.113.6","host":"a.example","uri":"/p?q=1","method":"POST","status":403,"reason":"WAF_BODY:B416_FORM","waf_rule_id":416,"ua":""}
ip {"ip":"203.0.113.6","action":"block","ttl_sec":10,"reason":"WAF_BODY:B416_FORM","host":"a.example","uri":"/p?q=1","method":"POST","waf_rule_id":416,"content_type":"application/x-www-form-urlencoded"}
403 block cfm_block native
observe {"ip":"203.0.113.7","host":"a.example","uri":"/p?q=1","method":"POST","status":403,"reason":"WAF_BODY:B416_FORM","waf_rule_id":416,"ua":""}
ip {"ip":"203.0.113.7","action":"block","ttl_sec":10,"reason":"WAF_BODY:B416_FORM","host":"a.example","uri":"/p?q=1","method":"POST","waf_rule_id":416,"content_type":"application/x-www-form-urlencoded"}
403 block cfm_block native
observe {"ip":"203.0.113.7","host":"a.example","uri":"/x.php","method":"POST","status":403,"reason":"WAF_BODY:B416_FORM","waf_rule_id":416,"ua":""}
hit_done=8 hit_told=7 hit_quiet=1 hit_untold=0
--- no_error_log
[error]



=== TEST 5: too many logins
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    for i = 1, 8 do local l = post("/wp-login.php?a=login", "log=a&pwd=b", { cleared = true }) if i == 1 or i == 8 then ngx.say(l) end end
    ngx.print(told())
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow_cookie cfm_apache native
403 login_capped_pc cfm_block native
ip {"ip":"203.0.113.9","action":"logonly","ttl_sec":600,"reason":"WAF_AUTH_BURST:T501","host":"a.example","uri":"/wp-login.php?a=login","method":"POST","waf_rule_id":501,"content_type":"application/x-www-form-urlencoded"}
observe {"ip":"203.0.113.9","host":"a.example","uri":"/wp-login.php?a=login","method":"POST","status":403,"reason":"WAF_AUTH_BURST:T501","waf_rule_id":501,"ua":""}
--- no_error_log
[error]



=== TEST 6: a form is kept, and comes back
--- http_config eval: $main::HTTP =~ s/client_body_buffer_size 64k/client_body_buffer_size 1m/r
--- config eval
main::go(q{
    local function kept(target, body, h)
        h = h or {} h.host = "chal.example"
        local l, a = post(target, body, h)
        return l, (a:match("Location: ([^\r]+)") or "-"), a
    end
    local function back(to) return ngx.unescape_uri(to:match("next=(.*)")) end
    for _, c in ipairs { { "/a%20b/%CE%B1?x=1&y=%22", "a=1&b=%CE%B1" }, { "/w.php", ("z"):rep(300000) }, { "/w", '{"a":1}', { type = "application/json; charset=x", chunked = true } }, { "/f", form("f", "x\0y", "a.txt"), { type = FORM } } } do
        local l, to, a = kept(c[1], c[2], c[3])
        ngx.say(l, " ", a:match("Cache%-Control: [^\r]+"), " ", (to:gsub("n%x+$", "n..")))
        local b, all, site = get(back(to), { host = "chal.example", cleared = true })
        ngx.say(b, " ", site, " ", site:find(ngx.md5(c[2]):sub(1, 6), 1, true) and "the same" or "another", " ", all:find("Set-Cookie: cfm_clearance", 1, true) and "cookie" or "-")
        -- once
        b, all, site = get(back(to), { host = "chal.example", cleared = true })
        ngx.say("again: ", b, " ", site:match("%S+"))
    end
    local _, to = kept("/o", "a=1")
    ngx.say("another's: ", select(3, get(back(to), { host = "chal.example", cleared = true, ip = "203.0.113.8" })):match("%S+"), " its own: ", select(3, get(back(to), { host = "chal.example", cleared = true })):match("%S+"))
    for _, c in ipairs { { "a picture", "x", { type = "image/png" } }, { "no type", "x", { type = false } }, { "nothing", "" }, { "too long", ("z"):rep(524289) }, { "without a length", ("z"):rep(200000), { chunked = true } }, { "too long without one", ("z"):rep(524289), { chunked = true } } } do ngx.say(c[1], ": ", (kept("/n", c[2], c[3]))) end
    ngx.say("PUT: ", (send("PUT", "/n", "a=1", { host = "chal.example" })))
    ngx.say(counts("body_kept body_back kept back not_theirs get_failed left_form"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
303 challenge_resume cfm_challenge_resume native Cache-Control: no-store /__cfm_challenge?next=%2Fa%2520b%2F%25CE%25B1%3Fx%3D1%26y%3D%2522%26cfm_rt%3Dn..
200 allow_cookie cfm_apache native POST /a%20b/%CE%B1?x=1&y=%22 application/x-www-form-urlencoded 12 - 12 d29cd1 the same cookie
again: 200 allow_cookie cfm_apache native GET
303 challenge_resume cfm_challenge_resume native Cache-Control: no-store /__cfm_challenge?next=%2Fw.php%3Fcfm_rt%3Dn..
200 allow_cookie cfm_apache native POST /w.php application/x-www-form-urlencoded 300000 - 300000 5f441d the same cookie
again: 200 allow_cookie cfm_apache native GET
303 challenge_resume cfm_challenge_resume native Cache-Control: no-store /__cfm_challenge?next=%2Fw%3Fcfm_rt%3Dn..
200 allow_cookie cfm_apache native POST /w application/json; charset=x 7 - 7 bb6cb5 the same cookie
again: 200 allow_cookie cfm_apache native GET
303 challenge_resume cfm_challenge_resume native Cache-Control: no-store /__cfm_challenge?next=%2Ff%3Fcfm_rt%3Dn..
200 allow_cookie cfm_apache native POST /f multipart/form-data; boundary=b 79 - 79 4c629e the same cookie
again: 200 allow_cookie cfm_apache native GET
another's: GET its own: POST
a picture: 200 challenge cfm_challenge native
no type: 200 challenge cfm_challenge native
nothing: 200 challenge cfm_challenge native
too long: 200 challenge cfm_challenge native
without a length: 303 challenge_resume cfm_challenge_resume native
too long without one: 200 challenge cfm_challenge native
PUT: 200 challenge cfm_challenge native
body_kept=6 body_back=5 kept=6 back=5 not_theirs=5 get_failed=0 left_form=0
--- no_error_log
[error]



=== TEST 7: one that comes back and does not pass
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function kept(target, body, host) local _, a = post(target, body, { host = host }) return ngx.unescape_uri((a:match("Location: [^\r]+next=([^\r]+)") or "none")) end
    local function see(to, h) local l, _, site = get(to, h) ngx.say(l, " ", (site:match("%S+"))) end
    -- its vhost challenges, and it has not solved that
    see(kept("/a", "a=1", "chal.example"), { host = "chal.example" })
    -- what the WAF challenged meets that again; then it is refused, and the daemon hears why, once
    local to = kept("/b", "a=xchal", "a.example") told()
    see(to, {}) ngx.print(told())
    to = kept("/b", "a=xchal", "a.example") told()
    see(to, { cleared = true }) ngx.print(told())
    -- what it refuses it refuses of a cleared one too
    to = kept("/b", "a=xblock", "chal.example") ngx.say(to)
    -- its upload was handed over when it was challenged first: not again when it meets that again
    policy("scan")
    local _, x = post("/u?a=chaltwo", form("f", "hello", "a.txt"), { type = FORM }) local one = notes()
    see(ngx.unescape_uri((x:match("Location: [^\r]+next=([^\r]+)") or "none")), {}) ngx.say("handed over: ", #one > 9 and "once" or one, ", ", (notes())) told()
    -- without a token that is one, with another's, and a GET that is none: as they are
    see("/c?cfm_rt=n0123", {}) see("/c?cfm_rt=n00000" .. ("0"):rep(32), {})
    see(kept("/d", "a=1", "chal.example"), { host = "a.example" })
    -- a worker that could not do a hit on it leaves it to cfm.lua, as the GET that it still is
    to = kept("/e", "a=xblock", "a.example") == "none" and kept("/e", "a=1", "chal.example")
    require("ffi").C.cfm_hit_told_v1(0, 1)
    see(to, { host = "chal.example", cleared = true })
    ngx.say(counts("body_kept body_back left_form hit_untold get_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
403 block_replayed cfm_block native -
403 block_replayed cfm_block native -
observe {"ip":"203.0.113.9","host":"a.example","uri":"/b","method":"POST","status":403,"reason":"REPLAYED_POST_RECHALLENGED","waf_rule_id":425,"ua":""}
200 logonly_pc cfm_apache native POST
ip {"ip":"203.0.113.9","action":"logonly","ttl_sec":600,"reason":"WAF_BCHAL:B425","host":"a.example","uri":"/b","method":"POST","waf_rule_id":425,"content_type":"application/x-www-form-urlencoded"}
none
403 block_replayed cfm_block native -
handed over: once, 0
200 - cfm_apache lua GET
200 allow cfm_apache native GET
200 allow cfm_apache native GET
200 - cfm_apache lua GET
body_kept=6 body_back=4 left_form=2 hit_untold=0 get_failed=0
--- grep_error_log eval: qr/\[cfm\] (?:post_resume|block)[^,]*/
--- grep_error_log_out
[cfm] post_resume_applied ip=203.0.113.9 host=chal.example uri=/a by=cfm-edge
[cfm] post_resume_applied ip=203.0.113.9 host=a.example uri=/b by=cfm-edge
[cfm] post_resume_applied ip=203.0.113.9 host=a.example uri=/b by=cfm-edge
[cfm] post_resume_applied ip=203.0.113.9 host=a.example uri=/u?a=chaltwo by=cfm-edge
--- no_error_log
[error]



=== TEST 8: the login that came back
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local ffi = require "ffi"
    local function spare(ip) return ffi.C.cfm_waf_spare_v1(ip, #ip, 20) end
    local function login(ip)
        local _, a = post("/wp-login.php?a=login", "log=a", { host = "chal.example", ip = ip })
        return ngx.unescape_uri((a:match("Location: [^\r]+next=([^\r]+)") or "none"))
    end
    local function flood(ip) for _ = 1, 8 do post("/wp-login.php?a=login", "log=a", { cleared = true, ip = ip }) end end
    local function back(to, ip) local l, _, site = get(to, { host = "chal.example", cleared = true, ip = ip }) return l .. " " .. site:match("%S+") end
    local a, b = login("203.0.113.1"), login("203.0.113.1")
    flood("203.0.113.1") told()
    ngx.say(back(a, "203.0.113.1")) ngx.say(back(b, "203.0.113.1")) ngx.print(told())
    -- the Lua let one through: cfm-edge does not
    local c = login("203.0.113.2")
    flood("203.0.113.2")
    ngx.say(spare("203.0.113.2"), " ", back(c, "203.0.113.2"))
    ngx.say(spare("203.0.113.1"), spare("203.0.113.3"), spare("203.0.113.3"), " ", spare(""), " ", ffi.C.cfm_waf_spare_v1("x", 1, 0))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 logonly_pc cfm_apache native POST
403 login_capped_pc cfm_block native -
observe {"ip":"203.0.113.1","host":"chal.example","uri":"/wp-login.php?a=login","method":"POST","status":403,"reason":"WAF_AUTH_BURST:T501","waf_rule_id":501,"ua":""}
1 403 login_capped_pc cfm_block native -
010 -2 -2
--- no_error_log
[error]



=== TEST 9: uploads
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function see(target, body, h) h = h or {} h.type = h.type or FORM ngx.say((post(target, body, h)), "  ", (notes())) end
    see("/u", form("f", "hello", "a.txt"))
    policy("scan")
    see("/u?x=1", form("f", "hello", "a.txt")) see("/u", form("f", ("z"):rep(200000), "big.bin")) see("/u", form("f", "no file"))
    see("/u", form("f", "hello", "a.txt"), { host = "own.example" }) see("/u?a=probe", form("f", "hello", "a.txt")) see("/u", form("f", "xblock", "a.txt")) see("/u?a=union", form("f", "hello", "a.txt"))
    see("/u?a=chaltwo", form("f", "hello", "a.txt")) see("/u", form("f", "hello", "a.txt"), { type = "text/plain" })
    -- over what the WAF has read in a location that streams: read for the scan all the same
    see("/u.php", form("f", ("z"):rep(1200000), "big.bin"), { more = "X: 1\r\n" }) see("/stream", form("f", ("z"):rep(1200000), "big.bin"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 10
--- response_body
200 allow cfm_apache native  0
200 allow cfm_apache native  {"ip":"203.0.113.9","host":"a.example","uri":"/u?x=1","method":"POST","filename":"a.txt","waf":"none","size":"81"}1
200 allow cfm_apache native  {"ip":"203.0.113.9","host":"a.example","uri":"/u","method":"POST","filename":"big.bin","waf":"none","size":"200078"}1
200 allow cfm_apache native  0
200 allow cfm_apache native  {"ip":"203.0.113.9","host":"own.example","uri":"/u","method":"POST","filename":"a.txt","waf":"partial","size":"81"}1
200 logonly cfm_apache native  {"ip":"203.0.113.9","host":"a.example","uri":"/u?a=probe","method":"POST","filename":"a.txt","reason":"WAF_BAD_UA:T404","waf":"logonly","waf_rule_id":"404","size":"81"}1
200 allow cfm_apache native  {"ip":"203.0.113.9","host":"a.example","uri":"/u","method":"POST","filename":"a.txt","waf":"none","size":"82"}1
403 block cfm_block native  0
303 challenge_resume cfm_challenge_resume native  {"ip":"203.0.113.9","host":"a.example","uri":"/u?a=chaltwo","method":"POST","filename":"a.txt","reason":"WAF_TWO:T402","waf":"challenge_v2","waf_rule_id":"402","size":"81"}1
200 allow cfm_apache native  0
200 allow cfm_apache native  {"ip":"203.0.113.9","host":"a.example","uri":"/u.php","method":"POST","filename":"big.bin","waf":"none","size":"1200078"}1
200 allow cfm_apache native  {"ip":"203.0.113.9","host":"a.example","uri":"/stream","method":"POST","filename":"big.bin","waf":"none","size":"1200078"}1
--- no_error_log
[error]



=== TEST 10: a visitor waits for ClamAV
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local d = ngx.shared.seen
    local function see(target, body, h)
        h = h or {} h.type = h.type or FORM
        d:delete("scan")
        ngx.update_time()
        local from = ngx.now()
        local l, _, site = post(target, body, h)
        ngx.update_time()
        local t = ngx.now() - from
        ngx.say(l, " ", (site:match("%S+")), " ", t < 0.3 and "at once" or t < 1 and "waited" or t > 2.8 and t < 4 and "for its time" or t, "  ", d:get("scan") or "not asked")
    end
    see("/u?x=1", form("f", "hello", "a.txt")) see("/u", form("f", "EICAR", "a b.txt")) see("/u", form("f", "SLOW", "a.txt")) see("/u", form("f", "ODD", "a.txt"))
    see("/u", form("f", ("z"):rep(200000) .. "EICAR", "big.bin")) see("/u", form("f", "EICAR")) see("/u", "EICAR", { type = "text/plain" })
    see("/stream", form("f", ("z"):rep(1200000) .. "EICAR", "big.bin"))
    see("/u?a=probe", form("f", "EICAR", "a.txt")) see("/u?a=chaltwo", form("f", "EICAR", "a.txt")) see("/u?a=union", form("f", "EICAR", "a.txt"))
    told()
    see("/u", form("f", "HANG", "a.txt"))
    see("/acctxfer", form("f", "EICAR", "a.txt"))
    ngx.say(counts("scan_asked scan_found scan_none get_failed untold"), " ", #notes() > 0 and "one handed over" or "none")
    local p = io.popen("sleep 1.5; ls /var/lib/cfm/scanner/pending | grep -c 203_0_113_9") ngx.say(p:read("*l"), " left")
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 20
--- response_body
200 allow cfm_apache native POST at once  203.0.113.9 a.example /u?x=1 POST a.txt none - - 81 2ad151 true
403 clam_block cfm_apache native - at once  203.0.113.9 a.example /u POST a b.txt none - - 83 069972 true
200 allow cfm_apache native POST waited  203.0.113.9 a.example /u POST a.txt none - - 80 baac1d true
200 allow cfm_apache native POST at once  203.0.113.9 a.example /u POST a.txt none - - 79 b5a20d true
403 clam_block cfm_apache native - at once  203.0.113.9 a.example /u POST big.bin none - - 200083 387ec6 nil
200 allow cfm_apache native POST at once  not asked
200 allow cfm_apache native POST at once  not asked
403 clam_block cfm_apache native - at once  203.0.113.9 a.example /stream POST big.bin none - - 1200083 0f568b nil
403 clam_block cfm_apache native - at once  203.0.113.9 a.example /u?a=probe POST a.txt logonly 404 WAF_BAD_UA:T404 81 536473 true
403 clam_block cfm_apache native - at once  203.0.113.9 a.example /u?a=chaltwo POST a.txt challenge_v2 402 WAF_TWO:T402 81 536473 true
403 block cfm_block native - at once  not asked
200 allow cfm_apache native POST for its time  203.0.113.9 a.example /u POST a.txt none - - 80 c503ec true
200 allow cfm_apache native POST at once  not asked
scan_asked=9 scan_found=5 scan_none=2 get_failed=0 untold=0 one handed over
0 left
--- grep_error_log eval: qr/\[cfm\] clam_block [^,]*/
--- grep_error_log_out
[cfm] clam_block ip=203.0.113.9 host=a.example sig=Test.Eicar
[cfm] clam_block ip=203.0.113.9 host=a.example sig=Test.Eicar
[cfm] clam_block ip=203.0.113.9 host=a.example sig=Test.Eicar
[cfm] clam_block ip=203.0.113.9 host=a.example sig=Test.Eicar
[cfm] clam_block ip=203.0.113.9 host=a.example sig=Test.Eicar
--- no_error_log
[error]



=== TEST 11: no daemon
--- http_config eval: $main::HTTP =~ s/listen unix:\S+d.sock;/listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1;/r
--- config eval
main::go(q{
    policy("inline")
    ngx.say((post("/u", form("f", "EICAR", "a.txt"), { type = FORM, ip = "203.0.113.111" }))) ngx.say((post("/u", "a=xblock"))) ngx.say((post("/u", "a=xchal"))) ngx.say((post("/u", "a=1")))
    local p = io.popen("ls /var/lib/cfm/scanner/pending | grep -c 203_0_113_111") ngx.say(p:read("*l"), " left ", counts("scan_asked scan_none get_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow cfm_apache native
403 block cfm_block native
303 challenge_resume cfm_challenge_resume native
200 allow cfm_apache native
0 left scan_asked=1 scan_none=1 get_failed=0



=== TEST 12: the client is gone
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local d = ngx.shared.seen
    local function sent() local n = d:get("sent") or 0 d:set("sent", 0) return n end
    for i = 1, 8 do
        post("/x.php", { ("x"):rep(1000), ("y"):rep(1000) }, { says = 300000, leave = 0.01, wait = 0.005 })
        post("/", { ("x"):rep(1000), ("y"):rep(70000) }, { says = 300000, leave = 0 })
    end
    ngx.sleep(0.2)
    ngx.say("while it sends: ", sent(), " sent on")
    -- what came whole is delivered, though nobody waits for the answer: an order is an order
    for i = 1, 8 do
        post("/u", form("f", "SLOW", "a.txt"), { type = FORM, leave = 0.01 })
        post("/u", form("f", "SLOW" .. ("z"):rep(100000), "a.txt"), { type = FORM, leave = 0.02 })
    end
    ngx.sleep(0.8)
    ngx.say("while it is scanned: ", sent())
    for i = 1, 8 do post("/", "a=1", { host = "slowly.example", leave = 0.01 }) end
    ngx.sleep(0.5)
    ngx.say("while the daemon decides: ", sent())
    for i = 1, 8 do post("/", "a=xchal", { host = "slow.example", ip = "203.0.113." .. 20 + i, leave = 0.01 }) end
    ngx.sleep(0.5) sent()
    for i = 1, 8 do get("/", { host = "slowly.example", leave = 0.01 }) end
    ngx.sleep(0.5)
    ngx.say("a page: ", sent(), ", ", counts("get_failed front_failed scan_asked scan_none"))
    ngx.say(left_in(PENDING, "203_0_113_9"), " in pending, ", left_in(ngx.config.prefix() .. "html/spool"), " in nginx's")
    -- and all places are free: as many wait again as can
    local t, lua = {}, 0
    for i = 1, 64 do t[i] = ngx.thread.spawn(function() return (post("/u", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18.1." .. i })) end) end
    for i = 1, 64 do local _, l = ngx.thread.wait(t[i]) if l ~= "200 allow cfm_apache native" then lua = lua + 1 end end
    ngx.say(lua, " of 64 not, ", counts("left_busy"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 20
--- response_body
while it sends: 0 sent on
while it is scanned: 16
while the daemon decides: 8
a page: 0, get_failed=0 front_failed=0 scan_asked=16 scan_none=0
0 in pending, 0 in nginx's
0 of 64 not, left_busy=0
--- no_error_log
[error]



=== TEST 13: by HTTP/2
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- http2
--- request eval
["POST /?q=1\na=ok", "POST /\na=xblock", "POST /x.php\na=xlog", "POST /b\n" . "z" x 200000, "PUT /stream\nabc", "GET /"]
--- more_headers
CF-Connecting-IP: 203.0.113.9
Host: a.example
Content-Type: application/x-www-form-urlencoded
--- error_code eval
[200, 403, 200, 200, 200, 200]
--- response_headers eval
["X-CFM-Action: allow\n!X-Lua", "X-CFM-Action: block\n!X-Lua", "X-CFM-Action: logonly\n!X-Lua", "X-CFM-Action: allow\n!X-Lua", "X-CFM-Action: allow\n!X-Lua", "X-CFM-Action: allow\n!X-Lua"]
--- no_error_log
[error]



=== TEST 14: cfm.lua's
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function see(body, h, t) local l, _, site = post(t or "/", body, h) ngx.say(l, " ", site, " ", counts("left_body left_form left_test left_waf_settings left_panel left_verdict body_read")) end
    see("a=xblock", { mode = "on" }) see("a=xblock", { mode = "all" }) see("a=xblock", { more = "X-Post: compare\r\n" }) see("a=xblock", { ip = "203.0.113.77" }) see("a=xblock", { host = "cpanel.a.example" })
    ngx.say((get("/?cfm_rt=0123456789abcdef0123456789abcdef"))) ngx.say((get("/?a=probe", { mode = "on" })), " ", counts("left_form left_hit"))
    -- (one that is left finds its body as it was)
    see({ "a=", "1" }, { mode = "all", more = "X-Read: 1\r\n", wait = 0.01 })
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 - cfm_apache lua POST / application/x-www-form-urlencoded 8 - 8 c57c82 left_body=1 left_form=0 left_test=0 left_waf_settings=0 left_panel=0 left_verdict=0 body_read=0
200 - cfm_apache lua POST / application/x-www-form-urlencoded 8 - 8 c57c82 left_body=2 left_form=0 left_test=0 left_waf_settings=0 left_panel=0 left_verdict=0 body_read=0
200 - cfm_apache lua POST / application/x-www-form-urlencoded 8 - 8 c57c82 left_body=3 left_form=0 left_test=0 left_waf_settings=0 left_panel=0 left_verdict=0 body_read=0
200 - cfm_apache lua POST / application/x-www-form-urlencoded 8 - 8 c57c82 left_body=3 left_form=0 left_test=1 left_waf_settings=0 left_panel=0 left_verdict=0 body_read=0
200 - cfm_apache lua POST / application/x-www-form-urlencoded 8 - 8 c57c82 left_body=3 left_form=0 left_test=1 left_waf_settings=0 left_panel=1 left_verdict=0 body_read=0
200 - cfm_apache lua
200 - cfm_apache lua left_form=1 left_hit=1
200 - cfm_apache lua POST / application/x-www-form-urlencoded 3 - 3 3872c9 left_body=4 left_form=1 left_test=1 left_waf_settings=0 left_panel=1 left_verdict=0 body_read=0
--- no_error_log
[error]



=== TEST 15: the comparison
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("scan")
    local n = 0
    local function see(what, method, target, body, h)
        h = h or {} h.mode = h.mode or "on"
        send(method, target, body, h)
        ngx.say(what, ": ", counts("body_same body_differ"))
        ngx.sleep(1.01)
    end
    local read = "X-Read: 1\r\n"
    see("read", "POST", "/?a=1", "a=ok", { more = read }) see("compare", "POST", "/x.php", "a=xlog", { mode = "compare", more = read }) see("off", "POST", "/", "a=ok", { mode = "off", more = read })
    see("in a file", "POST", "/", ("z"):rep(40000), { more = read, mode = "all" })
    see("a stream", "POST", "/stream", "abc", { type = "image/png" }) see("no body", "GET", "/", nil, { type = false })
    see("not read", "POST", "/", "a=ok") see("read, and it need not be", "POST", "/stream", "a=ok", { type = "image/png", more = read })
    see("budget", "POST", "/", "a=ok", { more = read .. "X-Lie: budget\r\n" }) see("flags", "POST", "/", "a=ok", { more = read .. "X-Lie: flags\r\n" })
    local f, up = form("f", "hello", "a.txt"), function(u) return { type = FORM, more = read .. "X-Lie: none\r\nX-Upload: " .. u .. "\r\n" } end
    see("handed over", "POST", "/", f, up("none - -")) see("as another", "POST", "/", f, up("partial 1 -"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 30
--- response_body
read: body_same=1 body_differ=0
compare: body_same=2 body_differ=0
off: body_same=2 body_differ=0
in a file: body_same=3 body_differ=0
a stream: body_same=4 body_differ=0
no body: body_same=4 body_differ=0
not read: body_same=4 body_differ=1
read, and it need not be: body_same=4 body_differ=2
budget: body_same=4 body_differ=3
flags: body_same=4 body_differ=4
handed over: body_same=6 body_differ=4
as another: body_same=7 body_differ=5
--- grep_error_log eval: qr/body_differ in=\S+(?=,)/
--- grep_error_log_out
body_differ in=read
body_differ in=read,body,facts,line
body_differ in=budget
body_differ in=flags
body_differ in=scan.waf,scan.rule
--- no_error_log
[error]



=== TEST 16: a fault
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    ngx.say((post("/?cfm_fault=1", "a=xblock"))) ngx.say((post("/?cfm_fault=1", "a=ok"))) ngx.say((post("/x.php?cfm_fault=1", "a=xchal")))
    local l, _, site = post("/?cfm_fault=1", { "a=", "ok" }, { wait = 0.01 })
    ngx.say(l, " ", site)
    ngx.say(counts("get_failed get_failed_refused"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body eval
($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "403 block cfm_block native
200 - cfm_apache native
200 - cfm_apache native
200 - cfm_apache native POST /?cfm_fault=1 application/x-www-form-urlencoded 4 - 4 a293e2
get_failed=4 get_failed_refused=1
" : "403 block cfm_block native
200 allow cfm_apache native
303 challenge_resume cfm_challenge_resume native
200 allow cfm_apache native POST /?cfm_fault=1 application/x-www-form-urlencoded 4 - 4 a293e2
get_failed=0 get_failed_refused=0
"



=== TEST 17: many at once
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local t, bad = {}, 0
    for i = 1, 240 do
        t[i] = ngx.thread.spawn(function()
            local b = ("%d,"):format(i):rep(50 + i * 7)
            local h = { ip = "198.18.0." .. i, wait = (i % 7) / 1000, chunked = i % 3 == 0, host = i % 5 == 0 and "slowly.example" or nil }
            local want = ngx.md5(b):sub(1, 6)
            if i % 4 == 0 then b = form("f", b, "x" .. i) h.type = FORM want = ngx.md5(b):sub(1, 6) end
            local l, _, site = post(i % 2 == 0 and "/a" .. i or "/a" .. i .. ".php", { b:sub(1, 90), b:sub(91, 300), b:sub(301) }, h)
            if l ~= "200 allow cfm_apache native" or not site:find("^POST /a" .. i .. "[ .]") or not site:find(want, 1, true) then bad = bad + 1 if bad < 4 then ngx.say(l, " ", site, " ", want) end end
        end)
    end
    for i = 1, 240 do ngx.thread.wait(t[i]) end
    ngx.say(bad, " wrong ", counts("body_read scan_asked get_failed front_failed left_busy left_verdict"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 30
--- response_body
0 wrong body_read=240 scan_asked=60 get_failed=0 front_failed=0 left_busy=0 left_verdict=0
--- no_error_log
[error]



=== TEST 18: HTTP/2 and HTTP/3 without a length
--- http_config eval: $main::HTTP . main::quic()
--- config eval
"http2 on;" . main::go(q{
    local b = ngx.config.prefix() .. "html/big"
    local f = io.open(b, "w") f:write("a=" .. ("z"):rep(150000) .. "&b=xlog") f:close()
    local function ask(how, scheme, port, target, body)
        local a = sh("sh -c '" .. body .. " | curl -sk -i " .. how .. " --max-time 6 -X POST -T - -H \"CF-Connecting-IP: 203.0.113.9\" -H \"Content-Type: application/x-www-form-urlencoded\" --resolve a.example:" .. port .. ":127.0.0.1 " .. scheme .. "://a.example:" .. port .. target .. "'")
        ngx.say((a:match("^HTTP/(%S+ %d+)") or "-"), " ", a:lower():match("x%-cfm%-action: (%S+)") or "-", " ", a:find("[Xx]%-[Ll]ua") and "lua" or "native", " ", a:match("site<(.-)>") or "-")
    end
    for _, v in ipairs { { "--http2-prior-knowledge", "http", ngx.var.server_port }, { "--http3-only", "https", $TEST_NGINX_RAND_PORT_2 } } do
        ask(v[1], v[2], v[3], "/x?q=1", "printf a=ok") ask(v[1], v[2], v[3], "/x.php", "{ printf a=xbl; sleep 0.1; printf ock; }") ask(v[1], v[2], v[3], "/x.php", "cat " .. b)
    end
    ngx.say(counts("body_read left_body get_failed"))
})
--- user_files eval: [@main::FILES, main::pair()]
--- request
GET /go
--- timeout: 40
--- response_body
2 200 allow native POST /x?q=1 application/x-www-form-urlencoded 4 - 4 a293e2
2 403 block native -
2 200 allow native POST /x.php application/x-www-form-urlencoded 150009 - 150009 d6a90b
3 200 allow native POST /x?q=1 application/x-www-form-urlencoded 4 - 4 a293e2
3 403 block native -
3 200 allow native POST /x.php application/x-www-form-urlencoded 150009 - 150009 d6a90b
body_read=6 left_body=0 get_failed=0
--- no_error_log
[error]



=== TEST 19: one connection for many
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function head(method, target, type, body, more) return method .. " " .. target .. " HTTP/1.1\r\nHost: a.example\r\nCF-Connecting-IP: 203.0.113.9\r\n" .. (type and "Content-Type: " .. type .. "\r\n" or "") ..
        (body and "Content-Length: " .. #body .. "\r\n" or "") .. (more or "") .. "\r\n" end
    local FORM_ = "application/x-www-form-urlencoded"
    local function answer(s)
        local l, h = assert(s:receive("*l")), {}
        while true do local x = assert(s:receive("*l")) if x == "" then break end local k, v = x:match("^(%S+): (.*)") h[k:lower()] = v end
        local b = ""
        if h["transfer-encoding"] then while true do local n = tonumber(s:receive("*l"), 16) local c = s:receive(n + 2) if n == 0 then break end b = b .. c:sub(1, n) end else b = s:receive(tonumber(h["content-length"])) end
        ngx.say(l:match(" (%d+)"), " ", h["x-cfm-action"] or "-", " ", h["x-lua"] and "lua" or "native", " ", b:match("site<(.-)>") or "-")
    end
    local function con() local s = assert(ngx.socket.tcp()) s:settimeout(4000) assert(s:connect("127.0.0.1", ngx.var.server_port)) return s end
    local s, big = con(), ("y"):rep(200000)
    -- one after the other, in memory and in a file; then all at once
    for _, b in ipairs { "a=1", big } do assert(s:send(head("POST", "/x", FORM_, b) .. b)) answer(s) end
    assert(s:send(head("POST", "/one", FORM_, "a=1") .. "a=1" .. head("POST", "/two.php", FORM_, big) .. big .. head("GET", "/three") .. head("POST", "/four", FORM_, "a=xblock") .. "a=xblock" .. head("POST", "/five", FORM_, "b=2") .. "b=2"))
    for _ = 1, 5 do answer(s) end
    -- a refusal of what nobody read: what comes of it is no request
    assert(s:send(head("POST", "/stream?a=union", "image/png", big) .. big .. head("GET", "/after")))
    answer(s) answer(s)
    -- the same with a wait for the daemon, and what comes next is there already
    assert(s:send(head("POST", "/w", FORM_, "a=1"):gsub("a.example", "slowly.example") .. "a=1" .. head("GET", "/behind")))
    answer(s) answer(s)
    s:close()
    ngx.say(counts("get_failed front_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow native POST /x application/x-www-form-urlencoded 3 - 3 3872c9
200 allow native POST /x application/x-www-form-urlencoded 200000 - 200000 a2e537
200 allow native POST /one application/x-www-form-urlencoded 3 - 3 3872c9
200 allow native POST /two.php application/x-www-form-urlencoded 200000 - 200000 a2e537
200 allow native GET /three - - - 0 d41d8c
403 block native -
200 allow native POST /five application/x-www-form-urlencoded 3 - 3 19bf94
403 block native -
200 allow native GET /after - - - 0 d41d8c
200 allow native POST /w application/x-www-form-urlencoded 3 - 3 3872c9
200 allow native GET /behind - - - 0 d41d8c
get_failed=0 front_failed=0
--- timeout: 15
--- no_error_log
[error]



=== TEST 20: a body that nginx has thrown away
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    for _, mode in ipairs { "off", "scan", "inline" } do
        policy(mode)
        for _, t in ipairs { FORM, "application/x-www-form-urlencoded", "image/png" } do
            -- all of it is there when nginx throws it away; or it comes later, and there is none
            for _, wait in ipairs { 0, 0.05 } do
                local l, _, site = post("/small", form("f", ("z"):rep(5000), "a.txt"), { type = t, apart = wait > 0, wait = wait })
                ngx.say(mode, " ", l, " ", (site:gsub(" .* (%d+) %x+$", " %1")))
            end
        end
    end
    ngx.say((post("/small", ("z"):rep(5000), { host = "chal.example", apart = true, wait = 0.05 })))
    ngx.say((get("/")), " ", counts("get_failed front_failed scan_asked"), " ", (notes()))
}) . q{
    location /small { client_max_body_size 1k; error_page 413 = @large; proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
    location @large { proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
}
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body eval
CORE::join("", map { my $m = $_; map { "$m 200 allow cfm_apache native POST 0\n" } 1 .. 6 } qw(off scan inline)) . "200 challenge cfm_challenge native
200 allow cfm_apache native get_failed=0 front_failed=0 scan_asked=0 0
"
--- error_log
client intended to send too large body



=== TEST 21: pending cannot be written, or is full
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local ffi, IP = require "ffi", "203.0.113.121"
    pcall(ffi.cdef, "typedef struct { unsigned long soft, hard; } rlimit_t; int getrlimit(int, rlimit_t *); int setrlimit(int, const rlimit_t *); void *signal(int, void *);")
    local function see(body) local l = post("/u", body, { type = FORM, ip = IP }) return l end
    -- no file may be longer than 20 bytes, as on a disk with room for no more: the log has nothing of it meanwhile
    local r = ffi.new("rlimit_t")
    ffi.C.getrlimit(1, r)
    local was = r.soft
    ffi.C.signal(25, ffi.cast("void *", 1))
    r.soft = 20 ffi.C.setrlimit(1, r)
    local l = see(form("f", "EICAR", "a.txt"))
    r.soft = was ffi.C.setrlimit(1, r)
    ngx.say(l, " ", left_in(PENDING, "203_0_113_121"), " left ", counts("scan_asked get_failed"))
    ngx.say(see(form("f", "EICAR", "a.txt")))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow cfm_apache native 0 left scan_asked=0 get_failed=0
403 clam_block cfm_apache native



=== TEST 22: a reload while they wait
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local t = {}
    for i = 1, 6 do
        t[i] = ngx.thread.spawn(function()
            local l, _, site = post("/u" .. i, form("f", i % 2 == 0 and "SLOW" or "SLOW EICAR", "a.txt"), { type = FORM, ip = "198.18.2." .. i })
            return l .. " " .. site:match("%S+")
        end)
    end
    t[7] = ngx.thread.spawn(function() local l, _, site = post("/in", { "a=1", "&b=2" }, { wait = 0.3 }) return l .. " " .. site:match("%S+") end)
    ngx.sleep(0.15)
    local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid")) require("ffi").C.kill(tonumber(f:read("*l")), 1) f:close()
    for i = 1, 7 do local _, l = ngx.thread.wait(t[i]) ngx.say(l) end
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
403 clam_block cfm_apache native -
200 allow cfm_apache native POST
403 clam_block cfm_apache native -
200 allow cfm_apache native POST
403 clam_block cfm_apache native -
200 allow cfm_apache native POST
200 allow cfm_apache native POST
--- timeout: 10
--- no_error_log
[error]



=== TEST 23: every body in a file
--- http_config eval: $main::HTTP =~ s/client_body_buffer_size 64k/client_body_in_file_only clean; client_body_buffer_size 64k/r
--- config eval
main::go(q{
    policy("inline")
    local function see(t, b, h) local l, _, site = post(t, b, h) ngx.say(l, " ", (site:match("^%S+ %S+")), " ", site:match("(%d+) %x+$")) end
    see("/a", "a=ok") see("/a", "a=xblock") see("/a.php", ("z"):rep(300000)) see("/f", "a=1", { host = "chal.example" }) see("/u", form("f", "EICAR", "a.txt"), { type = FORM }) see("/u", form("f", "hello", "a.txt"), { type = FORM })
    ngx.sleep(0.2)
    ngx.say(ngx.shared.seen:get("scan"):match("%S+ %S+$"), " ", counts("body_lost scan_asked left_no_place"), " ", left_in(ngx.config.prefix() .. "html/spool"), " left")
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow cfm_apache native POST /a 4
403 block cfm_block native nil nil
200 allow cfm_apache native POST /a.php 300000
200 challenge cfm_challenge native POST /f 3
403 clam_block cfm_apache native nil nil
200 allow cfm_apache native POST /u 81
2ad151 nil body_lost=0 scan_asked=2 left_no_place=0 0 left
--- no_error_log
[error]



=== TEST 24: more who wait for ClamAV than may
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local t, native, lua, bad = {}, 0, 0, 0
    for i = 1, 90 do t[i] = ngx.thread.spawn(function() return (post("/u?a=probe", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18.3." .. i })) end) end
    for i = 1, 90 do
        local _, l = ngx.thread.wait(t[i])
        if l == "200 logonly cfm_apache native" then native = native + 1 elseif l:find("lua", 1, true) then lua = lua + 1 else bad = bad + 1 end
    end
    ngx.say(native, " ", lua, " ", bad, " ", counts("left_busy scan_asked scan_none hit_done unasked get_failed"), " scans=", ngx.shared.seen:get("scans"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 15
--- response_body
64 26 0 left_busy=26 scan_asked=64 scan_none=0 hit_done=64 unasked=0 get_failed=0 scans=64
--- no_error_log
[error]



=== TEST 25: more questions than connections, and nothing twice
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=10s/r
--- config eval
main::go(q{
    policy("scan")
    local t, native, lua, bad = {}, 0, 0, 0
    -- each is scanned, told of, and waits for the daemon's word; more of them than places
    for i = 1, 700 do
        t[i] = ngx.thread.spawn(function()
            return (post("/u?a=probe", form("f", "hello", "a.txt"), { type = FORM, host = "held.example", ip = "198.18." .. 10 + math.floor(i / 250) .. "." .. i % 250 + 1, more = "X-Upload: none - -\r\nX-Read: 1\r\n" }))
        end)
    end
    -- the daemon says nothing until some had no place
    for _ = 1, 500 do if counts("left_busy") ~= "left_busy=0" then break end ngx.sleep(0.02) end
    RELEASED = true
    for i = 1, 700 do
        local _, l = ngx.thread.wait(t[i])
        if l == "200 logonly cfm_apache native" then native = native + 1 elseif l:find("lua", 1, true) then lua = lua + 1 else bad = bad + 1 if bad < 4 then ngx.say(l) end end
    end
    ngx.sleep(0.3)
    local _, n = told():gsub("\n", "")
    local p = io.popen("ls " .. root .. "/up | grep -c note") local handed = tonumber(p:read("*l")) p:close()
    ngx.say(native + lua, " ", bad, " ", native > 200 and lua > 0 and "by both" or native .. " " .. lua, " ", handed == 700 and "each handed over once" or handed, " ",
        counts("left_busy") == "left_busy=" .. lua and "left before anything" or counts("left_busy") .. " " .. lua, " ", counts("hit_done") == "hit_done=" .. native and "each done once" or counts("hit_done"), " ", counts("unasked get_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 30
--- response_body
700 0 by both each handed over once left before anything each done once unasked=0 get_failed=0
--- no_error_log
[error]



=== TEST 26: what the node sets for its forms
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local C = require("ffi").C
    local function see(body, h) h = h or {} h.host = "chal.example" local l, a = post("/f", body, h) return l, ngx.unescape_uri((a:match("Location: [^\r]+next=([^\r]+)") or "none")) end
    local function back(to) local l, _, site = get(to, { host = "chal.example", cleared = true }) return l .. " " .. site:match("%S+") end
    local _, to = see("a=1")
    -- none are kept: the GET that comes for one is cfm.lua's, which takes it for a GET
    C.cfm_post_told_v1(0, 524288, 90)
    ngx.say((see("a=1")), ", ", back(to))
    -- so long, and for so long
    C.cfm_post_told_v1(1, 10, 1)
    ngx.say((see("a=12345678")), ", ", (see("a=123456789")))
    _, to = see("a=1") ngx.say("at once: ", back(to))
    _, to = see("a=1") ngx.sleep(1.1) ngx.say("too late: ", back(to))
    ngx.say(counts("body_lost left_no_place get_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 challenge cfm_challenge native, 200 - cfm_apache lua GET
303 challenge_resume cfm_challenge_resume native, 200 challenge cfm_challenge native
at once: 200 allow_cookie cfm_apache native POST
too late: 200 allow_cookie cfm_apache native GET
body_lost=0 left_no_place=0 get_failed=0
--- no_error_log
[error]



=== TEST 27: a worker that was not told them
--- http_config eval: $main::HTTP =~ s/init_worker_by_lua_block \{/init_worker_by_lua_block { post_untold = true /r
--- config eval
main::go(q{
    ngx.say((post("/", "a=1"))) ngx.say((get("/"))) ngx.say((get("/?cfm_rt=n00000" .. ("0"):rep(32)))) ngx.say(counts("left_waf_settings left_form"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 - cfm_apache lua
200 allow cfm_apache native
200 - cfm_apache lua
left_waf_settings=1 left_form=1
--- no_error_log
[error]



=== TEST 28: a form that cfm.lua could keep, and this could not
--- http_config eval: $main::HTTP =~ s/init_worker_by_lua_block \{/init_worker_by_lua_block { post_longest = 2000000 /r =~ s/client_body_buffer_size 64k/client_body_buffer_size 2m/r
--- config eval
main::go(q{
    local function see(what, body, h, t)
        h = h or {} h.host = h.host or "chal.example" h.more = "X-Read: 1\r\n" .. (h.more or "")
        local l, _, site = post(t or "/f", body, h)
        ngx.say(what, ": ", l, " ", site:match("(%d+) %x+$") or "-", " ", counts("left_no_place body_lost body_kept"))
    end
    see("two types", "a=1", { more = "Content-Type: text/plain\r\n" })
    see("a URL without a path", "a=1", nil, "http://chal.example?f=1")
    -- what the store has no place for, by the daemon's word and by the WAF's: 1m of it has a large one of half a megabyte at the most
    see("too long", ("z"):rep(600000)) see("too long for the WAF's too", "b=xchal&a=" .. ("z"):rep(600000), { host = "a.example" })
    see("it fits", ("z"):rep(500000)) see("of a cleared one", ("z"):rep(600000), { cleared = true }) see("a picture", ("z"):rep(600000), { type = "image/png" })
    -- without the WAF nobody looks before the daemon's word; what the WAF would challenge passes of a cleared one
    CHALLENGED = "nowaf.example"
    see("no WAF", ("z"):rep(600000), { host = "nowaf.example" }) see("cleared, and a hit", ("z"):rep(600000), { cleared = true }, "/f?a=chaltwo")
    see("no form", "a=1", { type = "image/png", more = "Content-Type: text/plain\r\n" })
})
--- user_files eval: [(map { $_->[0] eq "x" ? ["x", main::file("CFMEXCL1", "e host all 0 0 0 0 0 nowaf.example\nend 1\n")] : $_ } @main::FILES)]
--- request
GET /go
--- timeout: 10
--- response_body
two types: 200 - cfm_apache lua 3 left_no_place=1 body_lost=0 body_kept=0
a URL without a path: 200 - cfm_apache lua 3 left_no_place=2 body_lost=0 body_kept=0
too long: 200 - cfm_apache lua 600000 left_no_place=3 body_lost=0 body_kept=0
too long for the WAF's too: 200 - cfm_apache lua 600010 left_no_place=4 body_lost=0 body_kept=0
it fits: 303 challenge_resume cfm_challenge_resume native - left_no_place=4 body_lost=0 body_kept=1
of a cleared one: 200 allow_cookie cfm_apache native 600000 left_no_place=4 body_lost=0 body_kept=1
a picture: 200 challenge cfm_challenge native 600000 left_no_place=4 body_lost=0 body_kept=1
no WAF: 200 - cfm_apache lua 600000 left_no_place=5 body_lost=0 body_kept=1
cleared, and a hit: 200 logonly_pc cfm_apache native 600000 left_no_place=5 body_lost=0 body_kept=1
no form: 200 - cfm_apache lua 3 left_no_place=6 body_lost=0 body_kept=1
--- no_error_log
[error]



=== TEST 29: a challenged form with something in it
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    -- kept before ClamAV has looked, and gone when that refuses it
    ngx.say((post("/u?a=chaltwo", form("f", "EICAR", "a.txt"), { type = FORM })), " ", counts("body_kept kept waiting"))
    ngx.say((post("/u?a=chaltwo", form("f", "hello", "a.txt"), { type = FORM })), " ", counts("body_kept kept waiting"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
403 clam_block cfm_apache native body_kept=0 kept=1 waiting=0
303 challenge_resume cfm_challenge_resume native body_kept=1 kept=2 waiting=1
--- no_error_log
[error]



=== TEST 30: only a GET comes back
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local rt = "cfm_rt=n00000" .. ("0"):rep(32)
    local function see(...) local l, _, site = send(...) ngx.say(l, " ", site, " ", counts("left_form body_read")) end
    see("POST", "/stream?" .. rt, { "aa", "bb" }, { type = "image/png", chunked = true, wait = 0.01 }) see("PUT", "/stream?cfm_rt=x", "aa", { type = "image/png" }) see("POST", "/?" .. rt, "a=1")
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow cfm_apache native POST /stream?cfm_rt=n0000000000000000000000000000000000000 image/png - chunked 4 5e3942 left_form=0 body_read=0
200 allow cfm_apache native PUT /stream?cfm_rt=x image/png 2 - 2 4124bc left_form=0 body_read=0
200 allow cfm_apache native POST /?cfm_rt=n0000000000000000000000000000000000000 application/x-www-form-urlencoded 3 - 3 3872c9 left_form=0 body_read=1
--- no_error_log
[error]



=== TEST 31: one that came back and passes unread
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    for i = 1, 2 do
        local _, a = post("/f?cfm_fault=back", "a=xlog", { host = "chal.example" })
        local l, _, site = get(ngx.unescape_uri((a:match("Location: [^\r]+next=([^\r]+)") or "none")), { host = "chal.example", cleared = true })
        ngx.say(l, " ", site:match("%S+"), " ", counts("back_unread get_failed front_failed"))
    end
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body eval
($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "200 waf_no_verdict cfm_apache native POST back_unread=1 get_failed=0 front_failed=0
200 waf_no_verdict cfm_apache native POST back_unread=2 get_failed=0 front_failed=0
" : "200 logonly cfm_apache native POST back_unread=0 get_failed=0 front_failed=0
200 logonly cfm_apache native POST back_unread=0 get_failed=0 front_failed=0
"
--- grep_error_log eval: qr/a form that came back from its challenge passes/
--- grep_error_log_out eval
($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "a form that came back from its challenge passes\n" : ""



=== TEST 32: how fast a cleared client goes from page to page
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local h = { cleared = true, more = "Accept: text/html\r\n" }
    for _ = 1, 32 do post("/", "a=1", h) end
    ngx.say(counts("get_site"))
    for _ = 1, 32 do get("/", h) end
    ngx.say(counts("get_site"))
})
--- user_files eval: [$main::FILES[0], ["n", main::file("CFMNODE1", "s cookie_refresh 1\ns cookie_life 3600\ns cadence 1\ns policies 1\ns site_cache 1\ns micro_cache 1\nend 6\n")], @main::FILES[2 .. $#main::FILES]]
--- request
GET /go
--- response_body
get_site=32
get_site=64
--- grep_error_log eval: qr/post_clearance_burst .*? navs=\d+/
--- grep_error_log_out
post_clearance_burst ip=203.0.113.9 host=a.example navs=30
--- no_error_log
[error]



=== TEST 33: a place for the daemon's word, though ClamAV took its time
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=3s/r
--- config eval
main::go(q{
    policy("inline")
    local t, native, other = {}, 0, 0
    for i = 1, 60 do t[i] = ngx.thread.spawn(function() return (post("/u", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18.4." .. i })) end) end
    ngx.sleep(0.1)
    -- others have all connections that are free; and as the 60 get theirs back, more come in the same round of nginx's loop
    AFTER = require("ngx.semaphore").new()
    local rest = {}
    for i = 1, 500 do rest[i] = ngx.thread.spawn(function() get("/", { host = "crawls.example", ip = "198.19." .. math.floor(i / 250) .. "." .. i % 250 + 1 }) end) end
    for i = 501, 680 do
        rest[i] = ngx.thread.spawn(function()
            local s = ngx.socket.tcp() s:settimeout(8000) assert(s:connect("127.0.0.1", ngx.var.server_port))
            AFTER:wait(5)
            s:send("GET / HTTP/1.1\r\nHost: slowly.example\r\nConnection: close\r\nCF-Connecting-IP: 198.19.9." .. i - 500 .. "\r\n\r\n") s:receive("*a") s:close()
        end)
    end
    for i = 1, 60 do local _, l = ngx.thread.wait(t[i]) if l == "200 allow cfm_apache native" then native = native + 1 else other = other + 1 end end
    for i = 1, 680 do ngx.thread.wait(rest[i]) end
    AFTER = nil
    ngx.say(native, " ", other, " ", counts("unasked"), " ", counts("left_busy") ~= "left_busy=0" and "no room for all" or "room")
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 30
--- response_body
60 0 unasked=0 no room for all
--- no_error_log
[error]



=== TEST 34: no WAF, and the body is read when the daemon has said challenge: it is asked once
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    CHALLENGED = "nowaf.example"
    for i = 1, 2 do
        ngx.say((post("/f", { "a=1", "&b=2" }, { host = "nowaf.example", wait = 0.05 })))
        -- what nginx puts in a file nobody keeps
        ngx.say((post("/f", { "a=1", ("z"):rep(70000), ("z"):rep(70000) }, { host = "nowaf.example", wait = 0.05 })))
    end
    ngx.say((post("/f", ("z"):rep(600), { host = "nowaf.example", more = "Content-Type: text/plain\r\n" })))
    ngx.say(counts("body_read body_kept body_lost left_no_place asked"))
})
--- user_files eval: [(map { $_->[0] eq "x" ? ["x", main::file("CFMEXCL1", "e host all 0 0 0 0 0 nowaf.example\nend 1\n")] : $_ } @main::FILES)]
--- request
GET /go
--- response_body
303 challenge_resume cfm_challenge_resume native
200 challenge cfm_challenge native
303 challenge_resume cfm_challenge_resume native
200 challenge cfm_challenge native
200 - cfm_apache lua
body_read=4 body_kept=2 body_lost=0 left_no_place=1 asked=4
--- grep_error_log eval: qr/\[cfm\] challenge ip[^,]*/
--- grep_error_log_out
[cfm] challenge ip=203.0.113.9 host=nowaf.example
[cfm] challenge ip=203.0.113.9 host=nowaf.example
--- no_error_log
[error]



=== TEST 35: who came back for a form, and ended its GET only when others had every connection to the daemon
--- http_config eval: $main::HTTP =~ s/HTML_DIR\/d.sock token/HTML_DIR\/w\/d2.sock token/r
--- config eval
"http2 on;" . main::go(q{
    -- a daemon that answers at once, in a process of its own
    local P = ngx.config.prefix() .. "html"
    local f = io.open(P .. "/w/d2.conf", "w")
    f:write("user nobody nogroup; worker_processes 2; pid " .. P .. "/w/d2.pid; error_log " .. P .. "/w/d2.err; events { worker_connections 4000; } http { access_log off; client_body_temp_path " .. P .. "/w/cb; proxy_temp_path " .. P .. "/w/pb; keepalive_requests 100000; map $arg_host $v { default allow; chal.example challenge; } server { listen unix:" .. P .. "/w/d2.sock backlog=4096; location / { default_type application/json; return 200 '{" .. string.char(92) .. '"ip_action' .. string.char(92) .. '":' .. string.char(92) .. '"allow' .. string.char(92) .. '",' .. string.char(92) .. '"vhost_action' .. string.char(92) .. '":' .. string.char(92) .. '"$v' .. string.char(92) .. "\"}'; } } }")
    f:close()
    os.execute("/usr/sbin/cfm-edge -e " .. P .. "/w/d2.err -c " .. P .. "/w/d2.conf >" .. P .. "/w/d2.out 2>&1 </dev/null &")
    local up
    for _ = 1, 100 do
        ngx.sleep(0.05)
        local there = os.execute("test -S " .. P .. "/w/d2.sock")
        if there == 0 or there == true then up = true ngx.sleep(0.1) break end
    end
    if not up then local f = io.open(P .. "/w/d2.out") ngx.say("the daemon did not start: ", f and f:read("*a")) end
    local function lit(k, v) return string.char(0, #k) .. k .. string.char(#v) .. v end
    local function fr(t, f, sid, p) return string.char(0, math.floor(#p / 256), #p % 256, t, f, 0, 0, math.floor(sid / 256), sid % 256) .. p end
    local function req(sid, path, host, ip, f, more) return fr(1, f, sid, lit(":method", "GET") .. lit(":path", path) .. lit(":scheme", "http") .. lit(":authority", host) .. lit("cf-connecting-ip", ip) .. (more or "")) end
    local function burst(more)
        local to, c = {}, {}
        for i = 1, 16 do to[i] = kept("/f", "a=1") end
        for i = 1, 6 do c[i] = ngx.socket.tcp() c[i]:settimeout(1500) assert(c[i]:connect("127.0.0.1", ngx.var.server_port)) c[i]:send("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" .. fr(4, 0, 0, "")) end
        for i = 1, 16 do c[6]:send(req(2 * i - 1, to[i], "chal.example", "203.0.113.9", 4, more)) end
        ngx.sleep(0.05)
        for i = 1, 6 do
            local b = {}
            for n = 1, 110 do b[n] = req(2 * n + 31, "/p" .. i .. "x" .. n, "a.example", (more and "198.17." or "198.19.") .. i .. "." .. n, 5) end
            if i == 6 then for q = 1, 16 do b[#b + 1] = fr(0, 1, 2 * q - 1, "") end end
            c[i]:send(table.concat(b))
        end
        ngx.sleep(0.5)
        for i = 1, 6 do c[i]:close() end
        ngx.sleep(0.1)
        return to
    end
    local to = burst()
    ngx.say(counts("unasked body_back"), " ", counts("left_busy") ~= "left_busy=0" and "no room" or "room")
    -- each is still there, and it has not solved its challenge
    local again = 0
    for i = 1, 16 do if get(to[i], { host = "chal.example" }) == "403 block_replayed cfm_block native" then again = again + 1 end end
    ngx.say(again, " refused, ", counts("body_back"))
    -- cfm.lua can put it back itself
    burst(lit("x-back", "1"))
    ngx.say(ngx.shared.seen:get("lua_back"), " put back by the Lua, ", counts("unasked body_back"))
    os.execute("kill $(cat " .. P .. "/w/d2.pid)")
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 20
--- response_body
unasked=0 body_back=0 no room
16 refused, body_back=16
16 put back by the Lua, unasked=0 body_back=16



=== TEST 36: who came back for an upload, and there is no place for its scan
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    policy("inline")
    local to, t = kept("/u", form("f", "EICAR", "a.txt"), { type = FORM, host = "a.example" }), {}
    ngx.say(to)
    to = kept("/u?a=chaltwo", form("f", "hello", "a.txt"), { type = FORM, host = "a.example" })
    for i = 1, 64 do t[i] = ngx.thread.spawn(function() post("/u", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18.5." .. i }) end) end
    ngx.sleep(0.15)
    ngx.say((get(to, { cleared = true })), " ", counts("body_back left_busy"))
    for i = 1, 64 do ngx.thread.wait(t[i]) end
    local l, _, site = get(to, { cleared = true })
    ngx.say(l, " ", site:match("%S+"), " ", counts("body_back scan_asked scan_none"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
none
200 - cfm_apache lua body_back=0 left_busy=1
200 logonly_pc cfm_apache native POST body_back=1 scan_asked=67 scan_none=0
--- no_error_log
[error]



=== TEST 37: nginx ends the reading of a body, and an error_page leads on
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local T = "Transfer-Encoding: chunked\r\nX-Read: 1\r\n"
    local long = { "1f4\r\n" .. ("z"):rep(500) .. "\r\n", "384\r\n" .. ("z"):rep(900) .. "\r\n0\r\n\r\n" }
    local function see(path, body)
        local got = {}
        for _, mode in ipairs { "off", "whole" } do
            ngx.update_time() local from = ngx.now()
            local l, a, site = post(path, body, { says = false, wait = 0.05, mode = mode, more = T })
            ngx.update_time()
            got[#got + 1] = l:match("%S+") .. " " .. site .. " " .. (a:match("\r\n\r\n.*page") and "page, " or "") .. (ngx.now() - from < 1.5 and "at once" or "late")
        end
        ngx.say(path, ": ", got[1] == got[2] and "the same: " or "not the same: " .. got[1] .. " | ", got[2])
    end
    for _, p in ipairs { "/small", "/page", "/plain" } do see(p, long) see(p, { "3\r\na=1\r\n", "zz\r\n" }) end
    -- none of them is left behind when its client has gone: 8 connections, and then again
    local function open()
        for i = 1, 8 do post("/small", i % 2 == 0 and long or { "3\r\na=1\r\n", "zz\r\n" }, { says = false, wait = 0.02, leave = 0.05, more = T }) end
        ngx.sleep(0.5)
        return tonumber(ngx.var.connections_active)
    end
    local a, b = open(), open()
    ngx.say(b <= a and "none is left" or a .. ", then " .. b, " ", counts("get_failed front_failed"))
}) . q{
    location /small { client_max_body_size 1k; error_page 413 400 = @named; proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
    location @named { proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
    location /page { client_max_body_size 1k; error_page 413 400 /error.html; proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
    location = /error.html { internal; cfm_flow off; access_by_lua_block { return } return 200 "a page"; }
    location /plain { client_max_body_size 1k; proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:; }
}
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 40
--- response_body
/small: the same: 200 POST /small application/x-www-form-urlencoded 500 - 500 8b9323 at once
/small: the same: 200 POST /small application/x-www-form-urlencoded 3 - 3 3872c9 at once
/page: the same: 413 - page, at once
/page: the same: 400 - page, at once
/plain: the same: 413 - at once
/plain: the same: 400 - at once
none is left get_failed=0 front_failed=0
--- error_log
client intended to send too large chunked body



=== TEST 38: a form that the WAF challenged is there, however long its visitor waited for ClamAV
--- http_config eval: $main::HTTP =~ s/client_body_buffer_size 64k/client_body_buffer_size 2m/r
--- config eval
main::go(q{
    local C = require("ffi").C
    policy("inline")
    local H = { type = FORM, host = "a.example" }
    local function back(to) local l, _, site = get(to, { cleared = true }) return l .. " " .. site:match("%S+") end
    -- for one second, and it waits 0.4 of it
    C.cfm_post_told_v1(1, 524288, 1)
    local to = kept("/u?a=chaltwo", form("f", "SLOW", "a.txt"), H)
    ngx.sleep(0.75)
    ngx.say("its whole time: ", back(to))
    -- its client sends so many others meanwhile that it is pushed out
    C.cfm_post_told_v1(1, 524288, 90)
    local t = ngx.thread.spawn(function() return kept("/u?a=chaltwo", form("f", "SLOW", "a.txt"), H) end)
    ngx.sleep(0.1)
    for i = 1, 20 do post("/f", "a=" .. i, { host = "chal.example" }) end
    local _, it = ngx.thread.wait(t)
    ngx.say("pushed out: ", back(it), " ", counts("body_lost"))
    -- others have its room, and it is too long for what is left
    t = ngx.thread.spawn(function() return post("/u?a=chaltwo", form("f", "SLOW" .. ("z"):rep(400000), "a.txt"), H) end)
    ngx.sleep(0.1)
    for i = 1, 14 do post("/f", ("z"):rep(60000), { host = "chal.example", ip = "198.18.6." .. i }) end
    local _, l = ngx.thread.wait(t)
    ngx.say("no room: ", l, " ", counts("body_lost left_no_place get_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 15
--- response_body
its whole time: 200 logonly_pc cfm_apache native POST
pushed out: 200 logonly_pc cfm_apache native POST body_lost=0
no room: 200 challenge cfm_challenge native body_lost=1 left_no_place=0 get_failed=0
--- grep_error_log eval: qr/a form met a challenge and could not be kept/
--- grep_error_log_out
a form met a challenge and could not be kept
--- no_error_log
[error]



=== TEST 39: the daemon's mark of who the WAF challenged, after ClamAV took its time
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=4s/r
--- config eval
main::go(q{
    policy("inline")
    local t, u = {}, {}
    for i = 1, 4 do u[i] = ngx.thread.spawn(function() return (post("/u?a=chaltwo", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18.7." .. i })) end) end
    ngx.sleep(0.1)
    -- others want all marks that there are, and the daemon takes two seconds for each
    for i = 1, 200 do t[i] = ngx.thread.spawn(function() return (get("/?a=chaltwo", { host = "hang.example", ip = "198.18.8." .. i })) end) end
    for i = 1, 4 do local _, l = ngx.thread.wait(u[i]) ngx.say(l) end
    local native = 0
    for i = 1, 200 do local _, l = ngx.thread.wait(t[i]) if l:find("native", 1, true) then native = native + 1 end end
    local _, n = told():gsub("198.18.7.", "")
    ngx.say(native, " others, ", n, " marked, ", counts("hit_untold left_busy"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 15
--- response_body
303 challenge_resume cfm_challenge_resume native
303 challenge_resume cfm_challenge_resume native
303 challenge_resume cfm_challenge_resume native
303 challenge_resume cfm_challenge_resume native
124 others, 4 marked, hit_untold=0 left_busy=76
--- no_error_log
[error]



=== TEST 40: what is held is nobody else's: the Lua's own questions, and what the daemon is told
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=4s/r
--- config eval
main::go(q{
    policy("inline")
    for _, who in ipairs { "the Lua", "cleared ones" } do
        local t, rest, native, full = {}, {}, 0, 0
        for i = 1, 60 do t[i] = ngx.thread.spawn(function() return (post("/u", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18." .. (who == "the Lua" and 9 or 10) .. "." .. i })) end) end
        ngx.sleep(0.1)
        for i = 1, 380 do rest[i] = ngx.thread.spawn(function() get("/", { host = "crawls.example", ip = "198.1" .. (who == "the Lua" and 8 or 9) .. "." .. 20 + math.floor(i / 250) .. "." .. i % 250 + 1 }) end) end
        AFTER = require("ngx.semaphore").new()
        for i = 381, 580 do
            rest[i] = ngx.thread.spawn(function()
                local s, ip, head = ngx.socket.tcp(), "198.17." .. (who == "the Lua" and 1 or 2) .. "." .. i - 380
                s:settimeout(8000) assert(s:connect("127.0.0.1", ngx.var.server_port))
                -- in the same round of nginx's loop in which the scans end. The daemon is told of each of the cleared ones, which need no word
                AFTER:wait(5)
                if who == "the Lua" then head = "GET /ask HTTP/1.1\r\nHost: crawls.example\r\n"
                else head = "GET /?a=probe HTTP/1.1\r\nHost: hang.example\r\nCookie: " .. cookie(ip, "hang.example") .. "\r\n" end
                s:send(head .. "Connection: close\r\nCF-Connecting-IP: " .. ip .. "\r\n\r\n")
                local a = s:receive("*a") or ""
                s:close()
                if a:find("asked -8", 1, true) then full = full + 1 end
            end)
        end
        for i = 1, 60 do local _, l = ngx.thread.wait(t[i]) if l == "200 allow cfm_apache native" then native = native + 1 end end
        for i = 1, 580 do ngx.thread.wait(rest[i]) end
        ngx.say(who, ": ", native, " ", counts("unasked hit_untold get_failed"), " ", (who ~= "the Lua" or full > 0) and "some had none" or "all had one")
        AFTER = nil
    end
}) . q{
    location = /ask { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        local sem, id, len, buf = require("ngx.semaphore").new(), ffi.new("uint64_t[1]"), ffi.new("size_t[1]"), ffi.new("unsigned char[4096]")
        local rc = ffi.C.cfm_ask_start_v1(require("resty.core.base").get_request(), sem.sem, id)
        local n = ffi.new("uint64_t", id[0])
        if rc == 0 then sem:wait(5) end
        ngx.say("asked ", ffi.C.cfm_ask_take_v1(n, buf, 4096, len))
    } }
}
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 30
--- response_body
the Lua: 60 unasked=0 hit_untold=0 get_failed=0 some had none
cleared ones: 60 unasked=0 hit_untold=0 get_failed=0 some had none



=== TEST 41: what passes without a word of the WAF or the daemon is counted
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local to = kept("/f?cfm_fault=none", "a=xlog")
    local l, _, site = get(to, { host = "chal.example", cleared = true })
    ngx.say(l, " ", site:match("%S+"), " ", counts("back_unread"))
    ngx.say((get("/?cfm_fault=unasked")), " ", counts("unasked"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body eval
($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "200 waf_no_verdict cfm_apache native POST back_unread=1
200 allow cfm_apache native unasked=1
" : "200 logonly cfm_apache native POST back_unread=0
200 allow cfm_apache native unasked=0
"
--- grep_error_log eval: qr/a request passed without the daemon's word/
--- grep_error_log_out eval
($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "a request passed without the daemon's word\n" : ""



=== TEST 42: a deny that is armed, or over, while a request waits
--- http_config eval: $main::H2
--- config eval
main::go(q{
    local function slowly(h) h.wait = 0.5 return ngx.thread.spawn(function() return (post("/f", { "a=", "1", "2", "3", "4", "5" }, h)) end) end
    local function scanned(h) h.type = FORM return ngx.thread.spawn(function() return (post("/u", form("f", "LONG", "a.txt"), h)) end) end
    local function see(what, f, t, from, h)
        table_is(from)
        local it = f(h)
        ngx.sleep(0.2)
        table_is(t)
        local _, l = ngx.thread.wait(it)
        ngx.say(what, ": ", l)
    end
    policy("inline")
    see("its body, cleared", slowly, "t.deny", "t.bin", { cleared = true })
    see("its body, not cleared", slowly, "t.deny", "t.bin", {})
    see("its scan, cleared", scanned, "t.deny", "t.bin", { cleared = true })
    see("its scan, not cleared", scanned, "t.deny", "t.bin", {})
    see("it is over", slowly, "t.bin", "t.deny", {})
    see("the daemon says yes", scanned, "t.cc", "t.bin", { cleared = true, host = "policy.example" })
    see("the daemon says no", scanned, "t.cc", "t.bin", { cleared = true, host = "chal.example" })
    ngx.say(counts("get_failed front_failed unasked left_deny"))
})
--- user_files eval: [@main::TF]
--- request
GET /go
--- timeout: 50
--- response_body
its body, cleared: 403 policy_deny cfm_block_policy native
its body, not cleared: 403 block cfm_block_policy native
its scan, cleared: 403 policy_deny cfm_block_policy native
its scan, not cleared: 403 block cfm_block_policy native
it is over: 200 allow cfm_apache native
the daemon says yes: 403 policy_deny cfm_block_policy native
the daemon says no: 200 allow_cookie cfm_apache native
get_failed=0 front_failed=0 unasked=0 left_deny=0
--- no_error_log
[error]



=== TEST 43: who comes back for a form, and what was good when the GET began is not when it ends
--- http_config eval: $main::H2
--- config eval
"http2 on;" . main::go(q{
    local H, IP = "chal.example", "203.0.113.9"
    local function see(what, t, cookie_, wait)
        local to = kept("/f", "a=1")
        local s = h2(to, H, IP, cookie_ and slit("cookie", cookie_))
        ngx.sleep(0.1)
        if t then table_is(t) end
        if wait then ngx.sleep(wait) end
        ngx.say(what, ": ", (h2end(s):gsub("^GET /f%?cfm_rt=.*", "the GET"):gsub(": %d+$", "")), ", ", counts("body_back get_site get_refused left_revoked"))
        table_is("t.bin")
        return to
    end
    local to = see("taken back", "t.rev", cookie(IP, H))
    -- (it is there for cfm.lua)
    ngx.say("and then: ", (get(to, { host = H, cleared = true })), ", ", counts("body_back get_site"))
    see("denied", "t.deny", cookie(IP, H))
    see("over", nil, cookie_for(IP, H, 2), 3)
    see("never solved", nil, nil)
    see("solved", nil, cookie(IP, H))
})
--- user_files eval: [@main::TF]
--- request
GET /go
--- timeout: 50
--- response_body
taken back: the GET, body_back=0 get_site=0 get_refused=0 left_revoked=1
and then: 200 allow_cookie cfm_apache native, body_back=1 get_site=1
denied: no site, body_back=2 get_site=1 get_refused=1 left_revoked=1
over: no site, body_back=3 get_site=1 get_refused=2 left_revoked=1
never solved: no site, body_back=4 get_site=1 get_refused=3 left_revoked=1
solved: POST /f application/x-www-form-urlencoded 3 - 3 3872c9, body_back=5 get_site=2 get_refused=3 left_revoked=1



=== TEST 44: the Lua tells the daemon a lot, and the room for a mark is held all the same; an upload takes the last two places
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=4s/r
--- config eval
main::go(q{
    policy("inline")
    local t, u = {}, {}
    for i = 1, 4 do u[i] = ngx.thread.spawn(function() return (post("/u?a=chaltwo", form("f", "SLOW", "a.txt"), { type = FORM, ip = "198.18.7." .. i })) end) end
    ngx.sleep(0.1)
    local C, p, b, n = require("ffi").C, "/nginx/ip", '{"ip":"192.0.2.1","host":"hang.example"}', 0
    for i = 1, 300 do if C.cfm_ask_tell_v1(p, #p, b, #b) == 0 then n = n + 1 end end
    for i = 1, 4 do local _, l = ngx.thread.wait(u[i]) ngx.say(l) end
    ngx.say(n, " told by the Lua, ", counts("hit_untold"))
    ngx.sleep(2)
    for i = 1, 510 do t[i] = ngx.thread.spawn(function() get("/", { host = "crawls.example", ip = "198.19." .. math.floor(i / 250) .. "." .. i % 250 + 1 }) end) end
    ngx.sleep(0.4)
    ngx.say((post("/u", form("f", "EICAR", "a.txt"), { type = FORM })), " ", counts("scan_none left_busy"))
    for i = 1, 510 do ngx.thread.wait(t[i]) end
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 20
--- response_body
303 challenge_resume cfm_challenge_resume native
303 challenge_resume cfm_challenge_resume native
303 challenge_resume cfm_challenge_resume native
303 challenge_resume cfm_challenge_resume native
252 told by the Lua, hit_untold=0
403 clam_block cfm_apache native scan_none=0 left_busy=0



=== TEST 45: a deny that only the daemon can tell of is not answered by a word of it that was kept before
--- http_config eval: $main::H2
--- config eval
main::go(q{
    policy("inline")
    local function up(path, cleared)
        return ngx.thread.spawn(function() return (post(path, form("f", cleared and "LONG" or "x", "a.txt"), { type = FORM, host = "turns.example", cleared = cleared })) end)
    end
    local _, l = ngx.thread.wait(up("/u"))
    ngx.say("before: ", l)
    local same, other = up("/u", true), up("/u2", true)
    ngx.sleep(0.2)
    TURNED = true
    table_is("t.cc")
    _, l = ngx.thread.wait(same)
    ngx.say("kept: ", l)
    _, l = ngx.thread.wait(other)
    ngx.say("not kept: ", l)
    ngx.say(counts("get_failed unasked left_deny"))
})
--- user_files eval: [@main::TF]
--- request
GET /go
--- timeout: 50
--- response_body
before: 200 allow cfm_apache native
kept: 403 policy_deny cfm_block_policy native
not kept: 403 policy_deny cfm_block_policy native
get_failed=0 unasked=0 left_deny=0
--- no_error_log
[error]
