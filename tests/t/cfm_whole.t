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
#   12    the client is gone: while it sends, while ClamAV looks, while the daemon decides;
#   13    by HTTP/2, side by side, without a length too;
#   14    what stays cfm.lua's, and finds its body read or not as it was;
#   15    the comparison, where cfm.lua does it;
#   16    a fault of ours (only the ASan build has one to ask for);
#   17    many at once, with pieces that come slowly.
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
    ["token.lua", "return \"$TOKEN\"\n"], ["rules.json", $RULES]);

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
        local ffi, base = require "ffi", require "resty.core.base"
        ffi.cdef [[
            void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget); int cfm_native_status_v1(unsigned char *out, size_t cap);
            void cfm_waf_budgets_v1(const uint32_t *of, size_t n); int cfm_waf_spare_v1(const char *client, size_t len, uint32_t secs);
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
                (h.chunked and "Transfer-Encoding: chunked\r\n" or body and "Content-Length: " .. (h.says or n) .. "\r\n" or "") .. (h.more or "") .. "\r\n"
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
        function get(target, h) h = h or {} if h.type == nil then h.type = false end return send("GET", target, nil, h) end
        function post(target, body, h) return send("POST", target, body, h) end
        function policy(mode)
            local f = assert(io.open(root .. "/up.conf", "w"))
            f:write("cfm-uploads 1\ndir " .. root .. "/up\nmax 5000000\nall " .. mode .. "\nend\n") f:close()
        end
        root = "$TEST_NGINX_HTML_DIR/w"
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
    }
    init_worker_by_lua_block {
        local ffi = require "ffi"
        -- (the plain challenge is a node's own)
        ffi.C.cfm_waf_node_v1("401", 3, "challenge", 9)
        ffi.C.cfm_waf_told_v1(1, 1000, 2048)
        ffi.C.cfm_hit_told_v1(60, 1)
        if not untold then ffi.C.cfm_waf_budgets_v1(ffi.new("uint32_t[6]", 2048, 8192, 32768, 16384, 16384, 32768), 6) end
    }
    server { listen unix:$TEST_NGINX_HTML_DIR/d.sock; location / { content_by_lua_block {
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
            if all:find("HANG", 1, true) then ngx.sleep(4.5) end
            if all:find("SLOW", 1, true) then ngx.sleep(0.4) end
            if all:find("ODD", 1, true) then return ngx.exit(500) end
            b = all:find("EICAR", 1, true) and '{"block":true,"verdict":"infected","signature":"Test.Eicar"}' or '{"block":false,"verdict":"clean"}'
            ngx.header["Content-Length"] = #b ngx.print(b)
            return
        end
        d:incr("n", 1, 0)
        if ngx.var.arg_host == "slowly.example" then ngx.sleep(0.15) end
        local b = '{"ip_action":"allow","vhost_action":"allow"}'
        if ngx.var.arg_host == "chal.example" then b = '{"ip_action":"allow","vhost_action":"challenge"}' end
        if ngx.var.arg_host == "block.example" then b = '{"ip_action":"block","vhost_action":"allow"}' end
        ngx.header["Content-Length"] = #b ngx.print(b)
    } } }
    # the site: what it was sent, in one line
    server { listen unix:$TEST_NGINX_HTML_DIR/s.sock; client_max_body_size 0; client_body_buffer_size 8m; location / { content_by_lua_block {
        ngx.req.read_body()
        local b, h = ngx.req.get_body_data() or "", ngx.req.get_headers()
        ngx.say("site<", ngx.var.request_method, " ", ngx.var.request_uri, " ", h["content-type"] or "-", " ", h["content-length"] or "-", " ", h["transfer-encoding"] or "-", " ", #b, " ", ngx.md5(b):sub(1, 6), ">")
    } rewrite_by_lua_block { ngx.update_time() ngx.shared.seen:set("called", ngx.now()) } } }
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
sub go { my ($lua) = @_; $main::SERVER . "location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {\n$lua\n} }" }

run_tests();

__DATA__

=== TEST 1: what the site gets
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function same(what, method, target, body, h)
        h = h or {}
        local l, a, ours = send(method, target, body, h)
        local more = h.more
        h.mode, h.more = "off", (more or "") .. (h.read ~= false and "X-Read: 1\r\n" or "")
        local _, _, theirs = send(method, target, body, h)
        h.mode, h.more = nil, more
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
    ngx.say(counts("get_failed left_body left_hit body_read") == "get_failed=0 left_body=0 left_hit=0 body_read=" .. counts("body_read"):match("%d+") and "done")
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
done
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
200 - cfm_apache lua GET
200 allow cfm_apache native GET
200 allow cfm_apache native GET
200 - cfm_apache lua GET
body_kept=5 body_back=3 left_form=2 hit_untold=0 get_failed=0
--- grep_error_log eval: qr/\[cfm\] (?:post_resume|block)[^,]*/
--- grep_error_log_out
[cfm] post_resume_applied ip=203.0.113.9 host=chal.example uri=/a by=cfm-edge
[cfm] post_resume_applied ip=203.0.113.9 host=a.example uri=/b by=cfm-edge
[cfm] post_resume_applied ip=203.0.113.9 host=a.example uri=/b by=cfm-edge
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
    for i = 1, 8 do
        post("/x.php", { ("x"):rep(1000), ("y"):rep(1000) }, { says = 300000, leave = 0.01, wait = 0.005 })
        post("/", { ("x"):rep(1000), ("y"):rep(70000) }, { chunked = true, says = 300000, leave = 0 })
        post("/u", form("f", "SLOW", "a.txt"), { type = FORM, leave = 0.01 })
        post("/u", form("f", "SLOW" .. ("z"):rep(100000), "a.txt"), { type = FORM, leave = 0.02 })
        post("/", "a=1", { host = "slowly.example", leave = 0.01 })
        post("/", "a=xchal", { host = "slow.example", ip = "203.0.113." .. 20 + i, leave = 0.01 })
    end
    ngx.sleep(0.8)
    ngx.say((post("/", "a=1")), " ", counts("get_failed front_failed scan_asked"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- timeout: 20
--- response_body
200 allow cfm_apache native get_failed=0 front_failed=0 scan_asked=16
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
