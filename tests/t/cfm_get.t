# ngx_cfm (modules/ngx_cfm/src/get.rs, verdict.rs, node.rs): a request without a body, from the first step to the last (NATIVE-FLOW.md, step 5.4).
# The order of the ends is modules/cfm_flow's tests'; that CFM's real config and cfm.lua come to the same is tests/cfm-conf.sh's. This is the way:
#   1     the ends: the site, a block, a rule's, a challenge, one that a location forces, a throttle, an armed deny;
#   2     a cleared client: its cookie anew, and the daemon hears of it once;
#   3     whose requests are cfm.lua's;
#   4     a hit of the WAF is, with the verdict: a login is counted once;
#   5     no daemon: it passes;
#   8     the daemon hears how many requests the WAF looked at;
#   6     who asked is gone;
#   7     many at once, on kept connections;
#   9     more questions than a worker has connections: the others are cfm.lua's, and none passes undecided;
#   10    a deny that is only logged here is the daemon's to decide, for a cleared client.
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
# tests/front.bin with a list of denies: 203.0.113.66
our $TABLES = do { local (@ARGV, $/) = ("$FindBin::Bin/../front.bin"); my $b = <>;
    substr($b, 105, 1) = "\x02"; substr($b, 72 + 32 + 24, 4) = pack("V", 1); substr($b, 512 + 8, 0) = pack("VVCx3", 0xCB007142, 0, 32);
    substr($b, 16, 8) = pack("Q<", length $b); substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b };
our $LOGGED = do { my $b = $TABLES; substr($b, 105, 1) = "\x01"; substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b };
sub node { my ($more) = @_; my @l = ("s cookie_refresh 1", "s cookie_life 3600", "s cadence 0", "s policies 1", "s site_cache 1", "s micro_cache 1", "t 203.0.113.77", @{$more // []});
    file("CFMNODE1", join("", map { "$_\n" } @l) . "end " . @l . "\n") }
sub rule { my ($id, $word, $mode, $family, $pos) = @_; qq({"id": $id, "tag": "T$id", "mode": "$mode", "tags": ["$family"], "cfm": {"pos": $pos}, "phase": "request", )
    . qq("where": [{"t": "query"}], "match": [{"op": "pm", "v": ["$word"]}]}) }
our $RULES = '{"version": 1, "window": 32768, "rules": [' . rule(501, "login", "challenge_v2", "WAF_AUTH_BURST", 40) . ", " . rule(301, "union", "block", "WAF_SQLI", 60) . "]}";
our @FILES = (["t.bin", $TABLES], ["n", node()], ["x", file("CFMEXCL1", "end 0\n")], ["c", file("CFMCACHE1", "h pages.example 1 0 60 0\nend 1\n")],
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
    map $http_x_mode $middle { default on; compare compare; off off; }
    cfm_middle $middle;
    map $http_upgrade $cfm_ws_upgrade { default ""; websocket websocket; }
    init_worker_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget); int cfm_native_status_v1(unsigned char *out, size_t cap);"
        if not untold then ffi.C.cfm_waf_told_v1(1, 1000, 2048) end
    }
    server { listen unix:$TEST_NGINX_HTML_DIR/d.sock; location / { content_by_lua_block {
        local d, h = ngx.shared.seen, ngx.var.arg_host or ""
        if ngx.var.uri == "/nginx/waf/stats" then ngx.req.read_body() d:set("stats", (d:get("stats") or "") .. ngx.req.get_body_data()) return ngx.exit(200) end
        d:incr("n", 1, 0)
        if ngx.var.uri == "/nginx/ok/touch" then ngx.req.read_body() d:set("touch", (d:get("touch") or "") .. ngx.req.get_body_data()) return ngx.exit(200) end
        if h == "slow.example" then ngx.sleep(0.1) elseif h == "full.example" then
            -- until one was not asked: with a time of its own, a slow machine would have its answers before there are too many
            for _ = 1, 400 do if d:get("ran") then break end ngx.sleep(0.01) end
        end
        local b = ({ ["full.example"] = '{"ip_action":"block","vhost_action":"allow"}', ["block.example"] = '{"ip_action":"block","vhost_action":"allow"}', ["rule.example"] = '{"ip_action":"allow","vhost_action":"allow","rule_action":"block","rule_id":"r_1"}',
            ["chal.example"] = '{"ip_action":"allow","vhost_action":"challenge"}',
            ["thr.example"] = '{"ip_action":"allow","vhost_action":"allow","rule_action":"throttle","rule_id":"r_2","throttle_rate":0.2,"throttle_per":"vhost"}' })[h]
            or '{"ip_action":"allow","vhost_action":"allow"}'
        ngx.header["Content-Length"] = #b ngx.print(b)
    } } }
};
our $SERVER = q{
    set $cfm_upstream "cfm_apache"; set $cfm_pass "-"; set $cfm_lua_ms "-"; set $cfm_micro_why ""; set $cfm_flow ""; set $cfm_origin_conf "1"; set $cfm_middle "";
    set $cfm_cache_skip "1"; set $cfm_cache_gen "0"; set $cfm_force_challenge ""; set $cfm_body_buffered "1"; set $cfm_edge_sc "";
    cfm_clear_guard on;
    cfm_flow front $front;
    add_header X-Vars "[$cfm_upstream] $cfm_pass." always;
    access_by_lua_block { ngx.header["X-Lua"] = "ran" ngx.shared.seen:set("ran", 1) }
    location / { content_by_lua_block { ngx.say("page") } }
    location /forced { set $cfm_force_challenge 1; content_by_lua_block { ngx.say("page") } }
    location = /status { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        local b = ffi.new("unsigned char[8192]")
        local s = require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 8192))).flow
        ngx.say(("%d %d %d %d %d asked=%d"):format(s.get_site, s.get_challenge, s.get_refused, s.left_hit, s.get_failed, ngx.shared.seen:get("n") or 0))
        if ngx.var.arg_why then
            local l = {}
            for k, v in pairs(s) do if k:find("^left_") and v > 0 then l[#l + 1] = k:sub(6) .. "=" .. v end end
            table.sort(l) ngx.say(table.concat(l, " "))
        end
    } }
    location = /stats { cfm_flow off; access_by_lua_block { return } content_by_lua_block { ngx.sleep(0.05) ngx.say((ngx.shared.seen:get("stats"):gsub('"hour_unix":%d+', "H"))) } }
    location = /touch { cfm_flow off; access_by_lua_block { return } content_by_lua_block { ngx.sleep(0.05) ngx.say(ngx.shared.seen:get("touch")) } }
};
our $WHO = "CF-Connecting-IP: 203.0.113.9";
sub who { my ($h) = @_; "$main::WHO\nHost: $h" }

run_tests();

__DATA__

=== TEST 1: the ends
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- request eval
["GET /", "GET /", "HEAD /", "GET /", "GET /", "GET /", "GET /forced", ("GET /") x 3, "GET /", "GET /status"]
--- more_headers eval
[main::who("a.example"), main::who("a.example"), main::who("a.example"), main::who("block.example"), main::who("rule.example"), main::who("chal.example"), main::who("a.example"),
 (main::who("thr.example")) x 3, "CF-Connecting-IP: 203.0.113.66\nHost: a.example", ""]
--- error_code eval
[200, 200, 200, 403, 403, 200, 200, 200, 200, 429, 403, 200]
--- response_headers eval
[("!X-Lua\nX-CFM-Action: allow\nX-Vars: [cfm_apache] http://cfm_origin_http.\n!Set-Cookie") x 3, "!X-Lua\nX-CFM-Action: block\nX-Vars: [cfm_block] .\nCache-Control: private, no-store",
 "X-CFM-Action: block\nX-Vars: [cfm_block_rule] .", "!X-Lua\nX-CFM-Action: challenge\nX-Vars: [cfm_challenge] http://cfm_challenge.\n!Cache-Control",
 "!X-Lua\nX-CFM-Action: challenge_forced\nX-Vars: [cfm_challenge] http://cfm_challenge.\nCache-Control: no-store",
 ("!X-Lua\nX-CFM-Action: allow") x 2, "!X-Lua\nX-CFM-Action: throttle\nX-Vars: [cfm_apache] -.", "!X-Lua\nX-CFM-Action: block\nX-Vars: [cfm_block_policy] .", "!X-None"]
--- response_body_like eval
["page", "page", "^\$", "403", "403", "page", "page", "page", "page", "429", "403", qr/^5 2 4 0 0 asked=8$/]
--- no_error_log
[error]



=== TEST 2: a cleared client
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef [[int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len, const unsigned char *scope, size_t scope_len,
            const unsigned char *secret, size_t secret_len, int64_t exp, unsigned char *out, size_t cap);
            int cfm_clear_check_v1(const unsigned char *t, size_t tl, const unsigned char *ip, size_t il, const unsigned char *h, size_t hl, const unsigned char *s, size_t sl, const unsigned char *k, size_t kl, int64_t now);]]
        local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
        local function get(host, ip, path)
            local n = ffi.C.cfm_clear_mint_v1(ip, #ip, "chal.example", 12, "web", 3, key, #key, ngx.time() + 60, b, 4096)
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send("GET " .. (path or "/") .. " HTTP/1.0\r\nHost: " .. host .. "\r\nCF-Connecting-IP: " .. ip .. "\r\nCookie: a=b; cfm_clearance=" .. ffi.string(b, n) .. "\r\n\r\n"))
            local a = assert(s:receive("*a"))
            local t, more = a:match("Set%-Cookie: cfm_clearance=([^;]+)(;[^\r]*)")
            ngx.say(a:match("^HTTP/1.1 (%d+)"), " ", a:match("X%-CFM%-Action: (%S+)"), " ", a:match("X%-Lua") or "native", " ",
                t and ffi.C.cfm_clear_check_v1(t, #t, ip, #ip, host, #host, "web", 3, key, #key, ngx.time() + 3500) or "-", " ", more or "-")
        end
        get("chal.example", "203.0.113.9") get("CHAL.example", "203.0.113.9") get("other.example", "203.0.113.9") get("chal.example", "203.0.113.66")
        get("chal.example", "203.0.113.9", "/forced")
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /go", "GET /touch", "GET /status"]
--- response_body eval
["200 allow_cookie native 0 ; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax\n" x 2 . "200 allow native - -\n403 policy_deny native - -\n"
 . "200 allow_cookie native 0 ; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax\n",
 qq({"ip":"203.0.113.9","host":"chal.example","scope":"web","ttl_sec":3600}\n), "4 0 1 0 0 asked=2\n"]
--- no_error_log
[error]



=== TEST 3: cfm.lua's
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- request eval
["POST /\nx=1", "GET /?cfm_rt=1", "GET /", "GET /", "GET /", "GET /", "GET /", "GET /\nabc", "GET /", "GET /status?why=1"]
--- more_headers eval
[(main::who("a.example")) x 2, main::who("pages.example"), main::who("webmail.a.example"), "CF-Connecting-IP: 203.0.113.77\nHost: a.example", main::who("a.example") . "\nX-Mode: compare",
 main::who("a.example") . "\nX-Mode: off", main::who("a.example"), main::who("a.example") . "\nContent-Type: application/json", ""]
--- response_headers eval
[("X-Lua: ran\n!X-CFM-Action") x 9, "!X-None"]
--- response_body eval
[("page\n") x 9, "0 0 0 0 0 asked=0\nbody=3 form=1 pages=1 panel=1 test=1\n"]



=== TEST 4: a hit of the WAF
--- http_config eval
$main::HTTP . q{
    init_by_lua_block {
        local ffi, base = require "ffi", require "resty.core.base"
        ffi.cdef [[
            typedef struct { const unsigned char *data; size_t len; } str_t;
            typedef struct { uint32_t size, max_headers; str_t method, uri, raw_uri, query, host, cookie, body; size_t body_budget; uint32_t body_flags, reserved; size_t body_read;
                str_t client, peer, facts; uint32_t client_flags, reserved2; } in_t;
            typedef struct { uint32_t id, action, ttl, was; str_t reason; } ruling_t;
            typedef struct { uint32_t size, flags; str_t line; const uint32_t *skip; size_t skips; str_t count_as; size_t wide; uint32_t after_challenge, after_high_risk; } how_t;
            typedef struct { uint32_t size, hits, notes, silents, head, cleared, cleared_head, turned, uncounted, failed; const ruling_t *hit; const void *note; const uint32_t *silent; } out_t;
            int cfm_waf_decide_v1(void *r, const in_t *in, const how_t *how, out_t *out);
        ]]
        local function give(to, s) to.data, to.len = ffi.cast("const unsigned char *", s), #s end
        local keep
        -- as cfm.lua: the same question
        function decide()
            local i, h, o = ffi.new("in_t"), ffi.new("how_t"), ffi.new("out_t")
            i.size, h.size, o.size = ffi.sizeof(i), ffi.sizeof(h), ffi.sizeof(o)
            keep = { "GET", ngx.var.uri, ngx.var.request_uri, ngx.var.args or "", ngx.var.host, ngx.var.remote_addr }
            i.max_headers, h.after_challenge, h.after_high_risk = 1000, 1, 5
            give(i.method, keep[1]) give(i.uri, keep[2]) give(i.raw_uri, keep[3]) give(i.query, keep[4]) give(i.host, keep[5]) give(i.client, keep[6]) give(h.count_as, keep[6])
            local rc = ffi.C.cfm_waf_decide_v1(base.get_request(), i, h, o)
            return rc .. " " .. o.hits .. (o.hits > 0 and ":" .. o.hit[0].id .. "/" .. o.hit[0].action or "")
        end
    }
}
--- config eval
$main::SERVER =~ s/ngx.header\["X-Lua"\] = "ran"/ngx.header["X-Lua"] = decide()/r
--- user_files eval: [@main::FILES]
--- request eval
["GET /?a=b", ("GET /?a=union+login") x 7, "GET /?a=login", "POST /?a=b\nx", "GET /status"]
--- more_headers eval
[(main::who("a.example")) x 10, ""]
--- response_headers eval
# (the eighth login in 20 s is one too many; if each were counted twice, the fourth)
["!X-Lua\nX-CFM-Action: allow", ("X-Lua: 0 1:301/5\n!X-CFM-Action") x 7, "X-Lua: 0 1:501/3", "X-Lua: 0 0", "!X-None"]
--- response_body eval
[("page\n") x 10, "1 0 0 8 0 asked=1\n"]
--- no_error_log
[error]



=== TEST 8: the daemon hears how many requests the WAF looked at
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- request eval
["GET /", "GET /stats"]
--- more_headers eval
[main::who("a.example"), ""]
--- response_body eval
["page\n", qq({"rows":[{H,"host":"","count":1}]}{"rows":[{H,"host":"a.example","count":1}]}\n)]
--- no_error_log
[error]



=== TEST 5: no daemon
--- http_config eval: $main::HTTP =~ s/d\.sock token/none.sock token/r
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- request eval
[("GET /") x 3, "GET /status"]
--- more_headers eval
[(main::who("block.example")) x 3, ""]
--- response_headers eval
[("!X-Lua\nX-CFM-Action: allow") x 3, "!X-None"]
--- response_body eval
[("page\n") x 3, "3 0 0 0 0 asked=0\n"]



=== TEST 6: who asked is gone
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- raw_requests eval
["GET / HTTP/1.1\r\nHost: slow.example\r\n$main::WHO\r\n\r\n", "GET / HTTP/1.1\r\nHost: slow.example\r\n$main::WHO\r\nConnection: close\r\n\r\n",
 "GET /status HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"]
--- abort
--- timeout: 0.05
--- ignore_response
--- wait: 0.3
--- no_error_log
[error]



=== TEST 7: many at once
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local n, bad = 0, 0
        local function one(i)
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            for k = 1, 5 do
                local h = ({ "slow.example", "a.example", "block.example", "chal.example" })[(i + k) % 4 + 1]
                assert(s:send("GET /?" .. i .. "." .. k .. " HTTP/1.1\r\nHost: " .. h .. "\r\nCF-Connecting-IP: 203.0.113.9\r\n\r\n"))
                local line = assert(s:receive("*l"))
                local act, len, chunked
                while true do
                    local l = assert(s:receive("*l"))
                    if l == "" then break end
                    act = l:match("^X%-CFM%-Action: (%S+)") or act
                    len = tonumber(l:match("^Content%-Length: (%d+)")) or len
                    chunked = chunked or l:find("chunked", 1, true)
                end
                if chunked then
                    repeat local c = tonumber(s:receive("*l"), 16) s:receive(c + 2) until c == 0
                else s:receive(len) end
                n = n + 1
                if act ~= ({ ["block.example"] = "block", ["chal.example"] = "challenge" })[h] and act ~= "allow" or h == "block.example" and act ~= "block" then bad = bad + 1 end
            end
        end
        local t = {}
        for i = 1, 60 do t[i] = ngx.thread.spawn(one, i) end
        for i = 1, 60 do local ok, err = ngx.thread.wait(t[i]) if not ok then ngx.say(err) end end
        ngx.say(n, " ", bad)
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /go", "GET /status"]
--- response_body eval
["300 0\n", "150 75 75 0 0 asked=300\n"]
--- timeout: 10
--- no_error_log
[error]



=== TEST 9: more questions than connections
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=8s/r
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local refused, lua, bad = 0, 0, 0
        local s = {}
        for i = 1, 700 do
            s[i] = assert(ngx.socket.tcp())
            s[i]:settimeout(8000)
            assert(s[i]:connect("127.0.0.1", ngx.var.server_port))
            assert(s[i]:send("GET /?" .. i .. " HTTP/1.0\r\nHost: full.example\r\nCF-Connecting-IP: 203.0.113.9\r\n\r\n"))
        end
        for i = 1, 700 do
            local a = assert(s[i]:receive("*a"))
            if a:find("^HTTP/1.1 403") then refused = refused + 1 elseif a:find("X-Lua: ran", 1, true) then lua = lua + 1 else bad = bad + 1 end
        end
        ngx.say(refused + lua, " ", lua > 0 and "some by the Lua" or "none by the Lua", " ", bad)
    } }
}
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body
700 some by the Lua 0
--- timeout: 15
--- no_error_log
[error]



=== TEST 10: a deny that is only logged here
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef [[int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len, const unsigned char *scope, size_t scope_len,
            const unsigned char *secret, size_t secret_len, int64_t exp, unsigned char *out, size_t cap);
            int cfm_clear_check_v1(const unsigned char *t, size_t tl, const unsigned char *ip, size_t il, const unsigned char *h, size_t hl, const unsigned char *s, size_t sl, const unsigned char *k, size_t kl, int64_t now);]]
        local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
        local function get(host, ip, path)
            local n = ffi.C.cfm_clear_mint_v1(ip, #ip, "chal.example", 12, "web", 3, key, #key, ngx.time() + 60, b, 4096)
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send("GET " .. (path or "/") .. " HTTP/1.0\r\nHost: " .. host .. "\r\nCF-Connecting-IP: " .. ip .. "\r\nCookie: a=b; cfm_clearance=" .. ffi.string(b, n) .. "\r\n\r\n"))
            local a = assert(s:receive("*a"))
            local t, more = a:match("Set%-Cookie: cfm_clearance=([^;]+)(;[^\r]*)")
            ngx.say(a:match("^HTTP/1.1 (%d+)"), " ", a:match("X%-CFM%-Action: (%S+)"), " ", a:match("X%-Lua") or "native", " ",
                t and ffi.C.cfm_clear_check_v1(t, #t, ip, #ip, host, #host, "web", 3, key, #key, ngx.time() + 3500) or "-", " ", more or "-")
        end
        get("chal.example", "203.0.113.9") get("chal.example", "203.0.113.66")
    } }
}
--- user_files eval: [["t.bin", $main::LOGGED], @main::FILES[1 .. $#main::FILES]]
--- request eval
["GET /go", "GET /status?why=1"]
--- response_body eval
["200 allow_cookie native 0 ; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax\n200 nil X-Lua - -\n", "1 0 0 0 0 asked=1\ndeny=1\n"]
--- no_error_log
[error]

