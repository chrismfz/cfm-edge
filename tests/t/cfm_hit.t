# ngx_cfm (modules/ngx_cfm/src/hit.rs, cfm_waf's told.rs): a hit of the WAF on a request without a body, done by cfm-edge where the mode is `all` (NATIVE-FLOW.md, step 5.5).
# What is told and by what key is cfm_waf's tests' (told.tsv, which CFM's Lua made); that the real cfm.lua does the same is tests/cfm-conf.sh's. This is the way:
#   1     the ends of a visitor who has solved nothing: on to the site, a block, a site's own, the three challenges, the crawler's redirect and who does not get it;
#   2     what the daemon hears of each, in which order, and the lines in the log;
#   3     of a cleared client: a challenge that is a block, or only logged, too many logins;
#   4     once in a window: over two workers, over cfm-edge and the Lua, and apart by action; an unblock forgives a client, however its address is written, and its whole /64;
#   5     a challenge waits until the daemon has the mark; one that does not answer holds nobody for long;
#   6     no daemon at all: the WAF's ends are the same;
#   7     who asked is gone while the daemon is told;
#   8     by HTTP/2, side by side on one connection;
#   9     whose hits are cfm.lua's: a mode that is not `all`, a worker that was not told what the node sets, a body, a test address;
#   10    a rule that has something for the log: its line is there once a minute for a client;
#   11    the comparison: cfm.lua did the same, or something else, or said it in another order, or not all of it;
#   12    a daemon that hangs: the challenges that wait for it leave connections for questions, and what has no room is cfm.lua's;
#   13    a fault of ours: one that was to be refused is, any other passes, both counted. Only the ASan build has a fault to ask for (`cfm_fault=`); in any other that is a word like others.
use Test::Nginx::Socket 'no_plan';
use Digest::SHA 'sha256', 'sha256_hex';
use FindBin;
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(1);
add_block_preprocessor(sub { workers($_[0]->name =~ /once in a window/ ? 2 : 1) });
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
    rule(10034, "evid", "logonly", "WAF_CVE", 140)) . "]}";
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
    map $http_x_mode $middle { default all; on on; compare compare; off off; }
    cfm_middle $middle;
    map $http_upgrade $cfm_ws_upgrade { default ""; websocket websocket; }
    init_by_lua_block {
        local ffi, base = require "ffi", require "resty.core.base"
        ffi.cdef [[
            void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget); int cfm_native_status_v1(unsigned char *out, size_t cap);
            void cfm_hit_told_v1(uint32_t push_secs, int redirect); int cfm_hit_hold_v1(void *r); int cfm_waf_push_v1(const char *key, size_t len, const char *ip, size_t ip_len, uint32_t secs); int cfm_waf_push_forget_v1(const char *ip, size_t len); int cfm_waf_pushed_v1(void);
            int cfm_waf_node_v1(const char *name, size_t name_len, const char *value, size_t value_len);
            void cfm_hit_said_v1(void *r, int what, const char *text, size_t len, const char *key, size_t key_len, uint32_t secs);
            typedef struct { const unsigned char *data; size_t len; } str_t;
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
        -- as cfm.lua: the verdict (the one that cfm-edge has, or its own question)
        function decide()
            local i, h, o = ffi.new("in_t"), ffi.new("how_t"), ffi.new("out_t")
            i.size, h.size, o.size = ffi.sizeof(i), ffi.sizeof(h), ffi.sizeof(o)
            keep = { "GET", ngx.var.uri, ngx.var.request_uri, ngx.var.args or "", ngx.var.host, ngx.var.remote_addr }
            i.max_headers, h.after_challenge, h.after_high_risk = 1000, 1, 5
            give(i.method, keep[1]) give(i.uri, keep[2]) give(i.raw_uri, keep[3]) give(i.query, keep[4]) give(i.host, keep[5]) give(i.client, keep[6]) give(h.count_as, keep[6])
            local rc = ffi.C.cfm_waf_decide_v1(base.get_request(), i, h, o)
            return rc .. " " .. o.hits .. (o.hits > 0 and ":" .. o.hit[0].id .. "/" .. o.hit[0].action or "")
        end
        function hold() return ffi.C.cfm_hit_hold_v1(base.get_request()) end
        function said(what, text, key, secs) ffi.C.cfm_hit_said_v1(base.get_request(), what, text, #text, key or "", #(key or ""), secs or 0) end
        -- a client that came itself, without a proxy: nothing but loopback can connect here, so what the realip module remembers of the peer goes (`r->ctx`, the third word of a request)
        function direct() ffi.cast("void ***", base.get_request())[2][ffi.C.ngx_http_realip_module.ctx_index] = nil end
        function cookie(ip, host)
            local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
            return "cfm_clearance=" .. ffi.string(b, ffi.C.cfm_clear_mint_v1(ip, #ip, host, #host, "web", 3, key, #key, ngx.time() + 60, b, 4096))
        end
        -- one request; its status, action, upstream, whose it was, and Location
        function get(target, h)
            local s = assert(ngx.socket.tcp())
            s:settimeout(5000)
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            local ip, host = h.ip or "203.0.113.9", h.host or "a.example"
            local more = (h.cleared and "Cookie: " .. cookie(ip, host) .. "\r\n" or "") .. (h.mode and "X-Mode: " .. h.mode .. "\r\n" or "") .. (h.direct and "X-Direct: 1\r\n" or "") .. (h.more or "")
            assert(s:send("GET " .. target .. " HTTP/1.0\r\nHost: " .. host .. "\r\nCF-Connecting-IP: " .. ip .. "\r\n" .. more .. "\r\n"))
            local a = assert(s:receive("*a"))
            s:close()
            local f = function(p) return a:match(p) or "-" end
            return table.concat({ f("^HTTP/1.1 (%d+)"), f("X%-CFM%-Action: (%S+)"), f("X%-Vars: %[([^%]]*)"), a:find("X-Lua", 1, true) and "lua" or "native" }, " "), a
        end
        function told() ngx.sleep(0.05) local d = ngx.shared.seen local t = d:get("told") or "" d:set("told", "") return (t:gsub(string.char(92) .. "/", "/")) end
        function counts(names)
            local b, l = ffi.new("unsigned char[16384]"), {}
            local s = require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 16384)))
            for n in names:gmatch("%S+") do l[#l + 1] = n .. "=" .. tostring(s.flow[n] or s.ask[n]) end
            return table.concat(l, " ")
        end
    }
    init_worker_by_lua_block {
        local ffi = require "ffi"
        -- (the plain challenge is a node's own)
        ffi.C.cfm_waf_node_v1("401", 3, "challenge", 9)
        ffi.C.cfm_waf_told_v1(1, 1000, 2048)
        if not untold then ffi.C.cfm_hit_told_v1(60, 1) end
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
        d:incr("n", 1, 0)
        local b = '{"ip_action":"allow","vhost_action":"allow"}'
        if ngx.var.arg_host == "block.example" then b = '{"ip_action":"block","vhost_action":"allow"}' end
        ngx.header["Content-Length"] = #b ngx.print(b)
    } } }
};
our $SERVER = q{
    set $cfm_upstream "cfm_apache"; set $cfm_pass "-"; set $cfm_lua_ms "-"; set $cfm_micro_why ""; set $cfm_flow ""; set $cfm_origin_conf "1"; set $cfm_middle "";
    set $cfm_cache_skip "1"; set $cfm_cache_gen "0"; set $cfm_force_challenge ""; set $cfm_body_buffered "1"; set $cfm_edge_sc "";
    cfm_clear_guard on;
    cfm_flow front $front;
    rewrite_by_lua_block { if ngx.var.http_x_direct then direct() end }
    add_header X-Vars "[$cfm_upstream] $cfm_pass." always; add_header X-Pid "[$pid]" always;
    access_by_lua_block { ngx.header["X-Lua"] = decide() }
    location / { content_by_lua_block { ngx.say("page") } }
};
sub go { my ($lua) = @_; $main::SERVER . "location = /go { cfm_flow off; rewrite_by_lua_block { return } access_by_lua_block { return } content_by_lua_block {\n$lua\n} }" }

run_tests();

__DATA__

=== TEST 1: the ends
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function see(target, h, more) local l, a = get(target, h) ngx.say(l, more and " " .. (a:match(more) or "-") or "") end
    see("/?a=probe", {}) see("/?a=probe", { host = "block.example" }) see("/?a=union", {}, "Cache%-Control: ([^\r]+)")
    see("/?a=probe", { host = "own.example" })
    see("/?a=chalone", {}) see("/?a=chaltwo", {}, "Cache%-Control: ([^\r]+)") see("/?a=chalclick", {})
    see("/?a=wishlist", {})
    see("/?add-to-cart=7", {})
    see("//x/y?b=1&add-to-cart=7", { direct = true }, "Location: ([^\r]+)")
    local _, a = get("/?add-to-cart=7", { direct = true })
    ngx.say(a:match("Cache%-Control: [^\r]+"), " ", a:match("Vary: [^\r]+"), " ", a:match("Location: [^\r]+"))
    see("/?add-to-cart=7&a=union", { direct = true })
    ngx.say(counts("hit_done get_site get_challenge get_refused get_failed left_hit"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body eval
"200 logonly cfm_apache native
403 block cfm_block native
403 block cfm_block native private, no-store
403 block cfm_block_rule native
200 challenge cfm_challenge native
200 challenge cfm_challenge native -
200 challenge cfm_challenge native
200 allow cfm_apache native
200 logonly cfm_apache native
301 cart_crawl_redirect cfm_redirect native /x/y?b=1
Cache-Control: no-store Vary: User-Agent Location: /
403 block cfm_block native
hit_done=12 get_site=3 get_challenge=3 get_refused=6 get_failed=0 left_hit=0
"
--- no_error_log
[error]



=== TEST 2: what the daemon hears
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    get("/p?a=probe+union&b=%22", { ip = "203.0.113.1", more = "User-Agent: A/1 \"x\"\r\nReferer: http://r.example/\r\n" }) ngx.print(told())
    get("/?a=probe", { ip = "203.0.113.2", host = "own.example", more = "User-Agent: \r\nUser-Agent: B\r\n" }) ngx.print(told())
    get("/?a=chaltwo", { ip = "203.0.113.3" }) ngx.print(told())
    get("/?a=probe", { ip = "203.0.113.4" }) ngx.print(told())
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
observe {"ip":"203.0.113.1","host":"a.example","uri":"/p?a=probe+union&b=%22","method":"GET","status":403,"reason":"WAF_SQLI:T301","waf_rule_id":301,"ua":"A/1 \"x\""}
ip {"ip":"203.0.113.1","action":"block","ttl_sec":10,"reason":"WAF_SQLI:T301","host":"a.example","uri":"/p?a=probe+union&b=%22","method":"GET","waf_rule_id":301,"ua":"A/1 \"x\"","referer":"http://r.example/"}
ip {"ip":"203.0.113.2","action":"block","ttl_sec":10,"reason":"WAF_BAD_UA:T404","host":"own.example","uri":"/?a=probe","method":"GET","waf_rule_id":404,"ua":"B","site_modes":["404:logonly"]}
ip {"ip":"203.0.113.3","action":"challenge_v2","ttl_sec":600,"reason":"WAF_TWO:T402","host":"a.example","uri":"/?a=chaltwo","method":"GET","waf_rule_id":402}
ip {"ip":"203.0.113.4","action":"logonly","ttl_sec":600,"reason":"WAF_BAD_UA:T404","host":"a.example","uri":"/?a=probe","method":"GET","waf_rule_id":404}
--- grep_error_log eval: qr/\[cfm\] [^,]*/
--- grep_error_log_out
[cfm] waf_block ip=203.0.113.1 host=a.example reason=WAF_SQLI:T301 waf_rule_id=301
[cfm] waf_block ip=203.0.113.2 host=own.example reason=WAF_BAD_UA:T404 waf_rule_id=404
[cfm] waf_challenge_v2 ip=203.0.113.3 host=a.example reason=WAF_TWO:T402 waf_rule_id=402
[cfm] waf_logonly ip=203.0.113.4 host=a.example reason=WAF_BAD_UA:T404 waf_rule_id=404
--- no_error_log
[error]



=== TEST 3: of a cleared client
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local c = { cleared = true }
    for _, a in ipairs { "probe", "chaltwo", "shell", "union" } do
        local l, all = get("/?a=" .. a, c)
        ngx.say(l, " ", all:find("Set-Cookie: cfm_clearance", 1, true) and "cookie" or "-")
    end
    told()
    for i = 1, 8 do local l = get("/?a=login", c) if i == 1 or i == 8 then ngx.say(l) end end
    ngx.print(told())
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 logonly cfm_apache native cookie
200 logonly_pc cfm_apache native cookie
403 block_pc cfm_block native -
403 block cfm_block native -
200 allow_cookie cfm_apache native
403 login_capped_pc cfm_block native
ip {"ip":"203.0.113.9","action":"logonly","ttl_sec":600,"reason":"WAF_AUTH_BURST:T501","host":"a.example","uri":"/?a=login","method":"GET","waf_rule_id":501}
observe {"ip":"203.0.113.9","host":"a.example","uri":"/?a=login","method":"GET","status":403,"reason":"WAF_AUTH_BURST:T501","waf_rule_id":501,"ua":""}
--- grep_error_log eval: qr/\[cfm\] (?:waf_post|login)[^,]*/
--- grep_error_log_out
[cfm] waf_post_clearance_convert ip=203.0.113.9 reason=WAF_TWO:T402 from=challenge_v2 to=logonly
[cfm] waf_post_clearance_convert ip=203.0.113.9 reason=WAF_RCE:T320 from=challenge_v2 to=block
[cfm] waf_post_clearance_convert ip=203.0.113.9 reason=WAF_AUTH_BURST:T501 from=challenge_v2 to=logonly
[cfm] login_capped_pc ip=203.0.113.9 host=a.example reason=WAF_AUTH_BURST:T501 waf_rule_id=501
--- no_error_log
[error]



=== TEST 4: once in a window
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local ffi = require "ffi"
    local function first(key, secs, ip) ip = ip or "203.0.113.9" return ffi.C.cfm_waf_push_v1(key, #key, ip, #ip, secs) end
    local function forget(ip) return ffi.C.cfm_waf_push_forget_v1(ip, #ip) end
    -- until both workers had some
    local pids, had, all = {}, 0, 0
    while all < 2000 and (had < 2 or all < 20) do
        local _, a = get("/?a=probe", {})
        local pid = a:match("X%-Pid: %[(%d+)%]")
        if not pids[pid] then pids[pid], had = true, had + 1 end
        all = all + 1
    end
    local _, n = told():gsub("\n", "")
    ngx.say("by two workers: ", had, " told ", n, " ", counts("hit_told"), " ", counts("hit_quiet") == "hit_quiet=" .. all - 1 and "the others not" or counts("hit_quiet") .. " of " .. all)
    -- the Lua, for a request with a body of the same client
    ngx.say("the Lua: ", first("wafpush|WAF_BAD_UA|logonly|203.0.113.9", 60), " ", first("wafpush|WAF_BAD_UA|logonly|203.0.113.8", 60, "203.0.113.8"))
    get("/?a=probe", { ip = "203.0.113.8" })
    ngx.say("after the Lua: ", told() == "" and "quiet" or "told")
    get("/?a=probe", { host = "own.example" }) get("/?a=union", {}) get("/?a=union", {})
    _, n = told():gsub("ip .%\"ip", "")
    ngx.say("others: ", n)
    ngx.say("its end: ", first("k", 1), first("k", 1), " ", ngx.sleep(1.2) or "", first("k", 1), " ", first("", 1), " ", first("k", 0))
    -- an unblock
    ngx.say("forgiven: ", forget("203.0.113.8"), forget("203.0.113.8"), forget("198.51.100.1"))
    get("/?a=probe", { ip = "203.0.113.8" }) get("/?a=probe", { ip = "203.0.113.8" }) get("/?a=probe", {})
    _, n = told():gsub("203.0.113.8", "")
    ngx.say("then: ", n)
    local a, b, c = first("x|2001:db8::1", 60, "2001:db8::1"), first("x|2001:db8::1", 60, "2001:db8::1"), ffi.C.cfm_waf_pushed_v1()
    ngx.say("a /64: ", a, b, " ", forget("2001:DB8:0:0:5::7"), " ", first("x|2001:db8::1", 60, "2001:db8::1"), " ", c - ffi.C.cfm_waf_pushed_v1())
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
by two workers: 2 told 1 hit_told=1 the others not
the Lua: 0 1
after the Lua: quiet
others: 2
its end: 10 1 -2 -2
forgiven: 100
then: 1
a /64: 10 1 1 0
--- timeout: 10
--- no_error_log
[error]



=== TEST 5: a challenge waits for its mark
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local d, now = ngx.shared.seen, function() ngx.update_time() return ngx.now() end
    local t = now()
    local l = get("/?a=chaltwo", { host = "slow.example" })
    ngx.say(l, " ", now() - t >= 0.14 and "waited" or "did not wait", " ", now() >= (d:get("heard") or 1e12) and "heard first" or "not heard")
    -- a block waits for nobody
    t = now()
    l = get("/?a=union", { host = "slow.example" })
    ngx.say(l, " ", now() - t < 0.1 and "at once" or "waited")
    t = now()
    l = get("/?a=chaltwo", { host = "hang.example", ip = "203.0.113.5" })
    t = now() - t
    ngx.say(l, " ", t >= 0.28 and t < 0.8 and "for its time" or t, " ", d:get("hang"), " ", counts("untold hit_untold"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 challenge cfm_challenge native waited heard first
403 block cfm_block native at once
200 challenge cfm_challenge native for its time 1 untold=1 hit_untold=1
--- no_error_log
[error]



=== TEST 6: no daemon
--- http_config eval: $main::HTTP =~ s/listen unix:\S+;/listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1;/r
--- config eval
main::go(q{
    for _, a in ipairs { "probe", "union", "chaltwo" } do ngx.say((get("/?a=" .. a, {}))) end
    ngx.say(counts("hit_done hit_untold get_failed"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 logonly cfm_apache native
403 block cfm_block native
200 challenge cfm_challenge native
hit_done=3 hit_untold=4 get_failed=0



=== TEST 7: who asked is gone
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    for i = 1, 20 do
        local s = assert(ngx.socket.tcp())
        assert(s:connect("127.0.0.1", ngx.var.server_port))
        assert(s:send("GET /?a=chaltwo HTTP/1.1\r\nHost: slow.example\r\nCF-Connecting-IP: 203.0.113." .. 20 + i .. "\r\n\r\n"))
        ngx.sleep(0.01)
        s:close()
    end
    ngx.sleep(0.4)
    local _, n = told():gsub("\n", "")
    -- (and the worker goes on)
    ngx.say(n, " ", (get("/?a=chaltwo", { ip = "203.0.113.99" })))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
20 200 challenge cfm_challenge native
--- no_error_log
[error]



=== TEST 8: by HTTP/2, side by side
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- http2
--- request eval
["GET /?a=probe", "GET /?a=union", "GET /?a=chaltwo", "GET /?a=chalone"]
--- more_headers
CF-Connecting-IP: 203.0.113.9
Host: slow.example
--- error_code eval
[200, 403, 200, 200]
--- response_headers eval
["X-CFM-Action: logonly\n!X-Lua", "X-CFM-Action: block\n!X-Lua", "X-CFM-Action: challenge\n!X-Lua", "X-CFM-Action: challenge\n!X-Lua"]
--- no_error_log
[error]



=== TEST 9: cfm.lua's
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    ngx.say((get("/?a=probe", { mode = "on" }))) ngx.say((get("/?a=union", { mode = "compare" }))) ngx.say((get("/?a=union", { ip = "203.0.113.77" })))
    ngx.say((get("/?a=union", { more = "Content-Type: text/plain\r\n" })))
    ngx.say(counts("hit_done left_hit left_test left_body"), " ", told() == "" and "nothing told" or "told")
    require("ffi").C.cfm_hit_told_v1(0, 1)
    ngx.say((get("/?a=union", {})))
    ngx.say((get("/", {})))
    ngx.say(counts("hit_done left_hit"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 - cfm_apache lua
200 - cfm_apache lua
200 - cfm_apache lua
200 - cfm_apache lua
hit_done=0 left_hit=1 left_test=1 left_body=1 nothing told
200 - cfm_apache lua
200 allow cfm_apache native
hit_done=0 left_hit=2
--- no_error_log
[error]



=== TEST 10: something for the log
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    for _ = 1, 3 do ngx.say((get("/?a=evid", {}))) end
    get("/?a=evid", { ip = "203.0.113.8" })
    ngx.say(counts("hit_done left_hit"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 logonly cfm_apache native
200 logonly cfm_apache native
200 logonly cfm_apache native
hit_done=4 left_hit=0
--- grep_error_log eval: qr/\[cfm_waf\] evidence .*?value="[^"]*"/
--- grep_error_log_out
[cfm_waf] evidence rule=10034 host="a.example" ip=203.0.113.9 value="a=evid"
[cfm_waf] evidence rule=10034 host="a.example" ip=203.0.113.8 value="a=evid"
--- no_error_log
[error]



=== TEST 11: the comparison
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    local function see(target, h) get(target, h) ngx.say(counts("hit_same hit_differ")) end
    see("/same?a=union", { mode = "on" }) see("/same?a=union", { mode = "compare", ip = "203.0.113.8" }) see("/quiet?a=union", { mode = "on" })
    see("/other?a=union", { mode = "on" }) ngx.sleep(1.1)
    see("/order?a=union", { mode = "on" }) ngx.sleep(1.1)
    see("/less?a=union", { mode = "on" }) ngx.sleep(1.1)
    see("/passes?a=union", { mode = "on" }) ngx.sleep(1.1)
    -- one with a type is compared too (step 5.6), and this does not tell its own; and a mode that compares nothing
    see("/same?a=union", { mode = "on", more = "Content-Type: a/b\r\n" }) see("/same?a=union", { mode = "off" })
}) =~ s/access_by_lua_block \{ ngx.header\["X-Lua"\] = decide\(\) \}/access_by_lua_block {
        ngx.header["X-Lua"] = decide()
        local held, v, u = hold(), ngx.var, ngx.var.uri
        if held ~= 1 then return end
        local ip, target = v.remote_addr, v.request_uri
        v.cfm_middle = v.cfm_middle .. " p c=n w=B"
        ngx.header["X-CFM-Action"], v.cfm_upstream, v.cfm_pass = "block", "cfm_block", ""
        local key = "wafpush|WAF_SQLI#301|block|" .. ip
        local function observe() said(2, '{"ua":"","waf_rule_id":301,"reason":"WAF_SQLI:T301","status":403,"method":"GET","uri":"' .. target .. '","host":"a.example","ip":"' .. ip .. '"}') end
        local push = '{"waf_rule_id":301,"method":"GET","uri":"' .. target:gsub("\/", "\\\\\/") .. '","host":"a.example","reason":"WAF_SQLI:T301","ttl_sec":10,"action":"block","ip":"' .. ip .. '"}'
        if u == "\/order" then said(1, push, key, 60) observe() return ngx.exit(403) end
        observe()
        if u == "\/less" then return ngx.exit(403) end
        if u == "\/quiet" then said(1, "", key, 60) return ngx.exit(403) end
        if u == "\/other" then push, key = push:gsub("sec.:10", 'sec":60'):gsub('"action":"block"', '"action":"logonly","extra":1'), key .. "x" end
        said(1, push, key, u == "\/other" and 61 or 60)
        if u == "\/passes" then ngx.header["X-CFM-Action"], v.cfm_upstream = "allow", "cfm_apache" return end
        ngx.exit(403)
    }/r
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
hit_same=1 hit_differ=0
hit_same=2 hit_differ=0
hit_same=3 hit_differ=0
hit_same=3 hit_differ=1
hit_same=3 hit_differ=2
hit_same=3 hit_differ=3
hit_same=3 hit_differ=4
hit_same=3 hit_differ=5
hit_same=3 hit_differ=5
--- timeout: 15
--- grep_error_log eval: qr/hit_differ in=\S+ rule=\d+/
--- grep_error_log_out
hit_differ in=push.action,push.extra,push.ttl_sec,key,window rule=301
hit_differ in=order,order rule=301
hit_differ in=steps rule=301
hit_differ in=end:block rule=301
hit_differ in=push.content_type rule=301
--- no_error_log
[error]



=== TEST 12: a daemon that hangs
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=3s/r
--- config eval
main::go(q{
    local s, native, lua, bad = {}, 0, 0, 0
    for i = 1, 300 do
        s[i] = assert(ngx.socket.tcp())
        s[i]:settimeout(8000)
        assert(s[i]:connect("127.0.0.1", ngx.var.server_port))
        assert(s[i]:send("GET /?a=chaltwo HTTP/1.0\r\nHost: hang.example\r\nCF-Connecting-IP: 198.18." .. math.floor(i / 250) .. "." .. i % 250 + 1 .. "\r\n\r\n"))
    end
    -- a question has its answer all the same, by cfm-edge
    local l = get("/", {})
    for i = 1, 300 do
        local a = assert(s[i]:receive("*a"))
        if a:find("X-Lua", 1, true) then lua = lua + 1 elseif a:find("X-CFM-Action: challenge", 1, true) then native = native + 1 else bad = bad + 1 end
    end
    ngx.say(l, " ", native + lua, " ", native >= 128 and native < 200 and "some wait" or native, " ", lua > 0 and "some are the Lua's" or "none is the Lua's", " ", bad)
    ngx.say(counts("left_busy") == "left_busy=" .. lua and "counted" or counts("left_busy") .. " " .. lua, " ", counts("hit_done") == "hit_done=" .. native and "once" or counts("hit_done"))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
200 allow cfm_apache native 300 some wait some are the Lua's 0
counted once
--- timeout: 20
--- no_error_log
[error]



=== TEST 13: a fault
--- http_config eval: $main::HTTP
--- config eval
main::go(q{
    ngx.say((get("/?a=union&cfm_fault=1", {}))) ngx.say((get("/?a=probe&cfm_fault=1", { host = "own.example" }))) ngx.say((get("/?a=shell&cfm_fault=1", { cleared = true })))
    ngx.say((get("/?cfm_fault=1", {}))) ngx.say((get("/?a=chaltwo&cfm_fault=1", {})))
    ngx.say(counts("get_failed get_failed_refused"))
    ngx.say((get("/", {})))
})
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body eval
"403 block cfm_block native
403 block cfm_block_rule native
403 block_pc cfm_block native
" . (($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "200 - cfm_apache native
200 - cfm_apache native
get_failed=5 get_failed_refused=3
" : "200 allow cfm_apache native
200 challenge cfm_challenge native
get_failed=0 get_failed_refused=0
") . "200 allow cfm_apache native
"
