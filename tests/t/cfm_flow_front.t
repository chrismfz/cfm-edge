# ngx_cfm (modules/ngx_cfm/src/flow.rs): cfm_flow front $mode (NATIVE-FLOW.md, step 2). The order of its steps is
# modules/cfm_tables/src/front.rs's test, and the same answers as the real cfm.lua are tests/cfm-conf.sh's ("first steps"):
#   1-3   what the directive refuses at -t;
#   4     off, or a mode it does not know: nothing done, the Lua runs;
#   5     compare: the word for each, nothing else changes; the Lua's word is counted;
#   6     on: who passes meets no Lua, with what the Lua would have set; who goes on is said to;
#   7     on: who is refused, and how; the counts;
#   8     a user agent throttled;
#   9     what is left to the Lua whole: cfm_nc, a crawler of a site whose pages may be cached;
#   10    where a WebSocket goes, and a configuration without CFM's upstreams;
#   11    inherited, but not into `off`, `static`, or a location in that; `deny` counts still; a named location asks again;
#   12    a fingerprint's policy: a challenge is said to the Lua, a deny refuses, through a trusted proxy neither;
#   13    a client that leaves while its body is on the way.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use FindBin;
use Digest::SHA qw(sha256_hex);

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
no_root_location();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $BIN = do { local (@ARGV, $/) = ("$FindBin::Bin/../front.bin"); <> };
sub policy { my ($rows) = @_; my $about = "1 1700000000"; "CFMCACHE1 $about " . sha256_hex("$about\n$rows") . "\n$rows" }

our $HTTP = q{
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
    cfm_throttle on;
    geo $cfm_bypass_ip { default 0; 198.51.100.1 1; 198.51.100.2 2; }
    map $http_upgrade $cfm_ws_upgrade { default ""; websocket websocket; }
    map $http_x_mode $mode { default on; ~. $http_x_mode; }
};
our $VARS = q{
    set $cfm_upstream "-"; set $cfm_pass "-"; set $cfm_lua_ms "-"; set $cfm_micro_why "-"; set $cfm_flow "-"; set $cfm_origin_conf "1";
    set $cfm_cache_skip "1"; set $cfm_cache_gen "0";
    set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;
    cfm_flow front $mode;
    add_header X-Vars "[$cfm_flow] $cfm_upstream $cfm_pass $cfm_micro_why" always;
    access_by_lua_block {
        ngx.header["X-Lua"] = "ran"
        local w = ngx.req.get_headers()["X-Say"]
        if w then local ffi = require "ffi" pcall(ffi.cdef, "void cfm_flow_compared_v1(int same);") ffi.C.cfm_flow_compared_v1("=" .. w == ngx.var.cfm_flow and 1 or 0) end
    }
};
our $LOC = $VARS . q{
    location / { content_by_lua_block { ngx.say(ngx.var.cfm_lua_ms:match("^%d+%.0$") and "ms" or ngx.var.cfm_lua_ms) } }
    location = /status { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int cfm_native_status_v1(unsigned char *out, size_t cap);"
        local b = ffi.new("unsigned char[8192]")
        ngx.say((ffi.string(b, ffi.C.cfm_native_status_v1(b, 8192)):match('"flow":(%b{})')))
    } }
};
sub st { my %n = @_; my $s = join ",", map { qq("$_":) . ($n{$_} // 0) } qw(passed went_on bans would_ban ua fp none none_at front_failed left same differ);
    qq({"static":false,"refused":0,"would_refuse":0,"writes":0,"failed":0,"front":true,$s}\n) }
our $WHO = "CF-Connecting-IP: 203.0.113.11";

run_tests();

__DATA__

=== TEST 1: front without a variable
--- config
    cfm_flow front on;
--- must_die
--- error_log
"cfm_flow" directive takes "static" and a named location, "front" and a variable, "panel" with a port and a variable, "solved" and a port, or "off"



=== TEST 2: static for a whole server
--- config
    cfm_flow static @w;
--- must_die
--- error_log
"cfm_flow" directive takes "static" and a named location, "front" and a variable, "panel" with a port and a variable, "solved" and a port, or "off"



=== TEST 3: twice in one place
--- config
    cfm_flow off;
    cfm_flow front $host;
--- must_die
--- error_log
"cfm_flow" directive is duplicate



=== TEST 4: off
--- http_config eval: $main::HTTP
--- config eval: $main::LOC
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
["GET /", "GET /", "GET /status"]
--- more_headers eval
["X-Mode: off\nCF-Connecting-IP: 203.0.113.10", "X-Mode: ONE\nCF-Connecting-IP: 10.1.1.1", ""]
--- response_headers eval
["X-Lua: ran\nX-Vars: [] - - -", "X-Lua: ran\nX-Vars: [] - - -\n!X-CFM-Bypass", "!X-None"]
--- response_body eval
["-\n", "-\n", main::st()]



=== TEST 5: compare
--- http_config eval: $main::HTTP
--- config eval: $main::LOC
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
[("GET /") x 8, "GET /.well-known/x.txt", "GET /?cfm_nc=1", "GET /status"]
--- more_headers eval
[(map { "X-Mode: compare\n$_" }
  "CF-Connecting-IP: 203.0.113.10\nX-Say: ban", "CF-Connecting-IP: 10.1.1.1\nX-Say: alone", "CF-Connecting-IP: 198.51.100.1\nX-Say: crawler",
  "CF-Connecting-IP: 198.51.100.2\nX-Say: crawler", "CF-Connecting-IP: 198.51.100.1\nHost: Locked.example.com.:80\nX-Say: held:",
  "$main::WHO\nUser-Agent: BadBot/2\nX-Say: ua-block", "$main::WHO\nUser-Agent: slowbot\nX-Say: ua-throttle", "$main::WHO\nX-Say: on:",
  "$main::WHO\nX-Say: well-known", "CF-Connecting-IP: 203.0.113.10"), ""]
--- response_headers eval
[(map { "X-Lua: ran\n!X-CFM-Bypass\n!X-CFM-Action\nX-Vars: [$_] - - -" } "=ban", "=alone", "=crawler", "=cdn", "=held:", "=ua-block", "=ua-throttle", "=on:", "=well-known", ""), "!X-None"]
--- response_body eval
[("-\n") x 10, main::st(same => 8, differ => 1, left => 1)]



=== TEST 6: on, who passes and who goes on
--- http_config eval: $main::HTTP
--- config eval: $main::LOC
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
["GET /", "GET /", "GET /", "GET /.well-known/x.txt", "PROPFIND /.well-known/caldav", "GET /.well-known/x.txt?a=1", "GET /", "GET /", "GET /.well-known/x.txt", "GET /", "GET /status"]
--- more_headers eval
["CF-Connecting-IP: 10.1.1.1", "CF-Connecting-IP: 198.51.100.1", "CF-Connecting-IP: 198.51.100.2", $main::WHO, $main::WHO, $main::WHO, $main::WHO,
 "CF-Connecting-IP: 198.51.100.1\nHost: locked.example.com", "$main::WHO\nUpgrade: x, WebSocket", "CF-Connecting-IP: 192.168.3.4", ""]
--- response_headers eval
["!X-Lua\nX-CFM-Bypass: self_ip\nX-Vars: [] cfm_apache http://cfm_origin_http -", ("!X-Lua\n!X-CFM-Bypass\nX-Vars: [] cfm_apache http://cfm_origin_http -") x 2,
 ("!X-Lua\nX-CFM-Bypass: well-known\nX-Vars: [] cfm_apache http://cfm_origin_http -") x 2, ("X-Lua: ran\n!X-CFM-Bypass\nX-Vars: [on:] - - -") x 2,
 "X-Lua: ran\nX-Vars: [held:] - - -", ("X-Lua: ran\nX-Vars: [on:] - - -") x 2, "!X-None"]
--- response_body eval
[("ms\n") x 5, ("-\n") x 5, main::st(passed => 5, went_on => 5)]



=== TEST 7: on, who is refused
--- http_config eval: $main::HTTP
--- config eval: $main::LOC
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
["GET /", "POST /.well-known/x.txt\na=1", "GET /", "GET /status"]
--- more_headers eval
["CF-Connecting-IP: 203.0.113.10", "CF-Connecting-IP: 203.0.113.10\nUser-Agent: badbot", "CF-Connecting-IP: 203.0.113.10\nHost: locked.example.com", ""]
--- error_code eval
[403, 403, 403, 200]
--- response_headers eval
[("!X-Lua\nX-CFM-Action: block\nX-CFM-Edge-Ban: 1\nCache-Control: private, no-store\nX-Vars: [] cfm_block - -") x 3, "!X-None"]
--- response_body_like eval
["403", "403", "403", "^" . quotemeta(main::st(bans => 3)) . "\$"]



=== TEST 8: a user agent throttled, all its clients together
--- http_config eval: $main::HTTP
--- config eval
$main::LOC =~ s/location = .status/location = \/many { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local n = {}
        for i = 1, 25 do
            local s = ngx.socket.tcp()
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            s:send("GET \/ HTTP\/1.0\\r\\nUser-Agent: SlowBot\/1\\r\\nCF-Connecting-IP: 203.0.113." .. 20 + i .. "\\r\\n\\r\\n")
            local a = s:receive("*a")
            local c = a:match("^HTTP\/1.1 (%d+)")
            n[c] = (n[c] or 0) + 1
            if c == "429" then n.last = (a:match("X%-CFM%-UA%-Emergency: %a+") or "") .. " " .. (a:match("Retry%-After: [12]\\r") and "wait" or "") .. " " .. (a:match("private, no%-store") or "") .. (a:match("X%-Lua") or "") end
            s:close()
        end
        ngx.say(n["200"], " ", n["429"], " ", n.last)
    } }
    location = \/status/r
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
["GET /many", "GET /status"]
--- response_body eval
["20 5 X-CFM-UA-Emergency: throttle wait private, no-store\n", main::st(ua => 5, went_on => 20)]



=== TEST 9: left to the Lua whole
--- http_config eval: $main::HTTP . '    cfm_cache_policy $TEST_NGINX_HTML_DIR/p.policy;'
--- config eval: $main::LOC
--- user_files eval
[["t.bin", $main::BIN], ["p.policy", main::policy("h a.test 8 0 60 0\nh b.test 7 1 - 0\nend 2\n")]]
--- request eval
["GET /?a=1&cfm_nc=7", ("GET /") x 4, "GET /status"]
--- more_headers eval
["CF-Connecting-IP: 10.1.1.1", "CF-Connecting-IP: 198.51.100.1\nHost: a.test", "CF-Connecting-IP: 198.51.100.1\nHost: b.test",
 "CF-Connecting-IP: 198.51.100.2\nHost: a.test", "CF-Connecting-IP: 10.1.1.1\nHost: a.test", ""]
--- response_headers eval
[("X-Lua: ran\nX-Vars: [] - - -") x 2, "!X-Lua\nX-Vars: [] cfm_apache http://cfm_origin_http -", "!X-Lua\nX-Vars: [] cfm_apache http://cfm_origin_http cdn",
 "!X-Lua\nX-Vars: [] cfm_apache http://cfm_origin_http self-ip", "!X-None"]
--- response_body eval
["-\n", "-\n", "ms\n", "ms\n", "ms\n", main::st(left => 2, passed => 3)]



=== TEST 10: where it goes
--- http_config eval: $main::HTTP
--- config eval: $main::LOC . 'location /old { set $cfm_origin_conf ""; set $cfm_origin_ka_conf "1"; return 200 "x"; }' =~ s/return 200 "x";/content_by_lua_block { ngx.say("x") }/r
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
["GET /", "GET /old"]
--- more_headers eval
["CF-Connecting-IP: 10.1.1.1\nUpgrade: websocket", "CF-Connecting-IP: 10.1.1.1"]
--- response_headers eval
["!X-Lua\nX-Vars: [] cfm_apache http://127.0.0.1:80 -", "!X-Lua\nX-Vars: [] cfm_apache http://127.0.0.1:80 -"]



=== TEST 11: which locations
--- http_config eval: $main::HTTP
--- config eval
$main::LOC . q{
    location /own { cfm_flow off; content_by_lua_block { ngx.say("own") } location /own/in { content_by_lua_block { ngx.say("in own") } } }
    location /st { cfm_flow static @w; content_by_lua_block { ngx.say("static") } location /st/in { content_by_lua_block { ngx.say("in static") } } }
    location /no { deny all; content_by_lua_block { ngx.say("no") } }
    location @w { content_by_lua_block { ngx.say("writes ", ngx.var.cfm_flow) } }
}
--- user_files eval
[["t.bin", $main::BIN]]
--- request eval
["GET /own", "GET /own/in", "GET /st", "GET /st/in", "GET /no", "POST /st\na", "POST /st\na"]
--- more_headers eval
[("CF-Connecting-IP: 10.1.1.1") x 6, $main::WHO]
--- error_code eval
[200, 200, 200, 200, 403, 200, 200]
--- response_headers eval
["X-Lua: ran\n!X-CFM-Bypass", "X-Lua: ran\n!X-CFM-Bypass", "!X-Lua\n!X-CFM-Bypass", "X-Lua: ran\n!X-CFM-Bypass", "!X-Lua", "!X-Lua\nX-CFM-Bypass: self_ip", "X-Lua: ran\n!X-CFM-Bypass"]
--- response_body_like eval
["^own", "^in own", "^static", "^in static", "403", "^writes \$", "^writes on:\$"]



=== TEST 12: a fingerprint's policy
--- http_config eval
$main::HTTP =~ s/t\.bin/fp.bin interval=100ms/r . q[
    ssl_certificate $TEST_NGINX_CERT_DIR/test.crt; ssl_certificate_key $TEST_NGINX_CERT_DIR/test.key;
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl; listen unix:$TEST_NGINX_HTML_DIR/s ssl;
] . $main::VARS . q[
        location / { content_by_lua_block { ngx.say(ngx.var.cfm_tls_tuple) } } }
]
--- config
    location = /t { content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int chmod(const char *path, unsigned int mode);"
        ffi.cdef "int cfm_tables_fp_v1(const unsigned char *tuple, size_t tuple_len, int64_t now, unsigned char *id);"
        local sha256, str = require "resty.sha256", require "resty.string"
        local dir = ngx.config.prefix() .. "html/"
        local bin = assert(io.open(dir .. "t.bin", "rb")):read("*a")
        local function le(n) local s = "" for _ = 1, 4 do s = s .. string.char(n % 256) n = math.floor(n / 256) end return s end
        -- the file with one policy: its record stands after the lists 0 (8 bytes) and 1 (none)
        local function put(id, act)
            local b = bin
            local n = id and 1 or 0
            local rec = id and (le(tonumber(id, 16)) .. le(0) .. string.char(act, 0, 0, 0)) or ""
            b = b:sub(1, 16) .. le(#bin + #rec) .. b:sub(21, 40) .. ("\0"):rep(32) .. b:sub(73, 72 + 64 + 16) .. le(n) .. b:sub(72 + 64 + 21, 520) .. rec .. b:sub(521)
            local h = sha256:new() h:update(b)
            local f = assert(io.open(dir .. "new", "wb")) f:write(b:sub(1, 40), h:final(), b:sub(73)) f:close()
            assert(ffi.C.chmod(dir .. "new", 420) == 0)
            assert(os.rename(dir .. "new", dir .. "fp.bin"))
            ngx.sleep(0.35)
        end
        local function get(ip)
            local s = ngx.socket.tcp()
            -- (a client of this machine's addresses is left alone; one on a socket has none)
            if ip then assert(s:connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1)) else assert(s:connect("unix:" .. dir .. "s")) end
            assert(s:sslhandshake(false, "example.com", false))
            s:send("GET / HTTP/1.0\r\nHost: example.com\r\n" .. (ip and "CF-Connecting-IP: " .. ip .. "\r\n" or "") .. "X-Mode: " .. (ngx.ctx.mode or "on") .. "\r\n\r\n")
            local a = s:receive("*a") s:close()
            return a:match("^HTTP/1.1 (%d+)") .. " " .. (a:match("X%-Vars: (%b[])") or "") .. " " .. (a:match("X%-CFM%-Action: ([%w_]+)") or "-") .. (a:match("X%-Lua") and " lua" or ""), a:match("\r\n\r\n([^\n]+)\n")
        end
        put()
        local _, tuple = get("203.0.113.11")
        local id = ffi.new("unsigned char[9]")
        ffi.C.cfm_tables_fp_v1(tuple, #tuple, ngx.time(), id)
        id = ffi.string(id)
        for act = 1, 3 do put(id, act) ngx.say(act, " ", (get())) end
        ngx.say("proxied ", (get("203.0.113.11")))
        ngx.ctx.mode = "compare"
        ngx.say("compared ", (get()))
    } }
--- user_files eval
[["t.bin", $main::BIN], ["fp.bin", $main::BIN]]
--- request
GET /t
--- response_body
1 200 [on:challenge] - lua
2 200 [on:challenge_v2] - lua
3 403 [] fp_deny
proxied 200 [on:] - lua
compared 200 [=fp-deny] - lua



=== TEST 13: a client that leaves (CfmEdge fails the case if a worker dies)
--- http_config eval: $main::HTTP
--- config eval: $main::LOC
--- user_files eval
[["t.bin", $main::BIN]]
--- raw_request eval
"POST / HTTP/1.1\r\nHost: a.test\r\nCF-Connecting-IP: 203.0.113.11\r\nContent-Length: 100\r\n\r\nabc"
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 0.3
--- no_error_log
cfm_flow failed
