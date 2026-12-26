# ngx_cfm (modules/ngx_cfm/src/fp.rs) and patches/nginx/0008: $cfm_ja4,
# $cfm_ja4n and $cfm_qtp, from real handshakes of openssl s_client and curl:
#   - on by default; the same with an ssl_client_hello_by_lua block and
#     without (as CFM's panel ports);
#   - the values are those of a JA4 written here anew, from the raw hello;
#   - a resumed connection has another ja4 and the same ja4n;
#   - after a HelloRetryRequest the first hello's values stay;
#   - HTTP/2's streams share them; HTTP/3 has the letter q, and qtp;
#   - plain HTTP, a hello past 8 KB and `cfm_fp off` report nothing (nil in
#     Lua), and the request is served;
#   - cfm_native_status_v1 says on or off.
# What each value is made of is cfm_fp's tests (cargo test) and its fuzzer's.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
no_shuffle();
repeat_each(1);
no_long_string();
our $D = "$ENV{TEST_NGINX_CERT_DIR}";

our $SAY = q{return 200 "ja4=$cfm_ja4 ja4n=$cfm_ja4n qtp=$cfm_qtp ssl=$ssl_protocol/$ssl_session_reused\n";};

# port 1: with the hello block (which keeps the raw hello); port 2: without,
# one curve and early data; port 3: HTTP/3
sub http { my ($opts) = @_;
    "lua_shared_dict h 1m;
    $opts
    ssl_certificate $D/test.crt;
    ssl_certificate_key $D/test.key;
    ssl_session_cache off;
    log_format fp '\$server_protocol|\$cfm_ja4 \$cfm_ja4n \$cfm_qtp';
    access_log logs/fp.log fp;
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl;
        http2 on;
        ssl_client_hello_by_lua_block {
            local ffi = require 'ffi'
            pcall(ffi.cdef, [[
                size_t SSL_client_hello_get0_ciphers(void *s, const unsigned char **out);
                size_t cfm_SSL_client_hello_get0_extensions_raw(void *s, const unsigned char **out);
            ]])
            local s = require('ngx.ssl').get_req_ssl_pointer()
            local p = ffi.new('const unsigned char *[1]')
            local n = tonumber(ffi.C.SSL_client_hello_get0_ciphers(s, p))
            ngx.shared.h:set('ciphers', ffi.string(p[0], n))
            n = tonumber(ffi.C.cfm_SSL_client_hello_get0_extensions_raw(s, p))
            ngx.shared.h:set('exts', ffi.string(p[0], n))
        }
        location / { $SAY }
        location /lua { content_by_lua_block { ngx.say(ngx.var.cfm_ja4 == nil, ngx.var.cfm_ja4n == nil, ngx.var.cfm_qtp == nil) } }
    }
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_2 ssl;
        ssl_ecdh_curve prime256v1;
        ssl_early_data on;
        location / { $SAY }
        location /slow { content_by_lua_block { ngx.sleep(1.5) ngx.say('ja4=', ngx.var.cfm_ja4, ' ja4n=', ngx.var.cfm_ja4n, ' qtp= ssl=', tostring(ngx.worker.exiting())) } }
    }
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_3 quic;
        location / { $SAY }
    }" }

our $FNS = q{
            local n = 0
            -- in the background: this worker answers the handshake
            local function sh(cmd)
                n = n + 1
                local out = os.tmpname()
                os.execute("{ (" .. cmd .. ") >" .. out .. " 2>&1 </dev/null; mv " .. out .. " " .. out .. ".d; } &")
                for _ = 1, 160 do
                    ngx.sleep(0.05)
                    local f = io.open(out .. ".d", "rb")
                    if f then local b = f:read("*a"); f:close(); os.remove(out .. ".d"); return b end
                end
                return "timeout"
            end
            -- one request over a handshake of its own: ja4, ja4n, qtp, ssl
            local function split(b)
                local j, m, q, s = b:match("ja4=(%S*) ja4n=(%S*) qtp=(%S*) ssl=(%S+)")
                if not j then ngx.say("no answer: ", b) ngx.exit(200) end
                return j, m, q, s
            end
            local GET = "printf 'GET / HTTP/1.0\\r\\n\\r\\n'"
            local function ask(port, args)
                return split(sh(GET .. " | timeout 5 openssl s_client -quiet -connect 127.0.0.1:" .. port .. " " .. args))
            end
            local P1, P2, P3 = $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_2, $TEST_NGINX_RAND_PORT_3
            local ARGS = "-servername a.test -alpn http/1.1"
            -- what the log phase read, a line a request
            local function logged()
                local f = assert(io.open(ngx.config.prefix() .. "logs/fp.log"))
                local b = f:read("*a") f:close()
                return b
            end
            local function status()
                local ffi = require "ffi"
                pcall(ffi.cdef, "int cfm_native_status_v1(unsigned char *out, size_t cap);")
                local b = ffi.new("unsigned char[4096]")
                local text = ffi.string(b, ffi.C.cfm_native_status_v1(b, 4096))
                return require("cjson").decode(text).fp.state
            end
            -- the JA4 again, from the hello the block kept (no GREASE in OpenSSL's)
            local function h12(s)
                local d = require("resty.sha256"):new()
                d:update(s)
                return require("resty.string").to_hex(d:final()):sub(1, 12)
            end
            local function ja4(skip)
                local function u16(s, i) return s:byte(i) * 256 + s:byte(i + 1) end
                local h = ngx.shared.h
                local c, e, cs, es, count = h:get("ciphers"), h:get("exts"), {}, {}, 0
                for i = 1, #c, 2 do cs[#cs + 1] = string.format("%04x", u16(c, i)) end
                table.sort(cs)
                local ver, sni, alpn, sa = 0x0303, "i", "00", ""
                local i = 1
                while i < #e do
                    local t, l = u16(e, i), u16(e, i + 2)
                    local d = e:sub(i + 4, i + 3 + l)
                    i = i + 4 + l
                    if not (skip and (t == 41 or t == 42)) then
                        count = count + 1
                        if t ~= 0 and t ~= 16 then es[#es + 1] = string.format("%04x", t) end
                    end
                    if t == 0 then sni = "d" end
                    if t == 16 then local a = d:sub(4, 3 + d:byte(3)); alpn = a:sub(1, 1) .. a:sub(-1) end
                    if t == 43 then for k = 2, #d, 2 do ver = math.max(ver, u16(d, k)) end end
                    if t == 13 then for k = 3, #d, 2 do sa = sa .. (k > 3 and "," or "_") .. string.format("%04x", u16(d, k)) end end
                end
                table.sort(es)
                return string.format("t%s%s%02d%02d%s_%s_%s", ver == 0x0304 and "13" or "12", sni, #cs, count, alpn,
                    h12(table.concat(cs, ",")), h12(table.concat(es, ",") .. sa))
            end
            local function count(j) return tonumber(j:sub(7, 8)) end
};
sub loc { my ($t) = @_; "location = /t { content_by_lua_block { $FNS $t } }" }

run_tests();

__DATA__

=== TEST 1: on by default: the hello's own values, with the hello block and without it
--- http_config eval: ::http("")
--- config eval
::loc(q{
    for _, a in ipairs({ ARGS, ARGS .. " -tls1_2", "-noservername", "-servername a.test -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256" }) do
        local j, m, q, s = ask(P1, a)
        ngx.say(j == ja4(), " ", m == ja4(true), " ", j == m, " [", q, "] ", j:sub(1, 4), " ", s)
        local j2, m2, q2 = ask(P2, a)
        ngx.say(j2 == j, " ", m2 == m, " [", q2, "]")
    end
    ngx.say(status())
})
--- request
GET /t
--- timeout: 60s
--- response_body
true true true [] t13d TLSv1.3/.
true true []
true true true [] t12d TLSv1.2/.
true true []
true true true [] t13i TLSv1.3/.
true true []
true true true [] t12d TLSv1.2/.
true true []
on
--- log_level: info
--- error_log
ngx_cfm: cfm_fp on: reads each ClientHello
--- no_error_log
[error]



=== TEST 2: resumed, with early data, and after a HelloRetryRequest: the first hello's
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local T = os.tmpname()
    local X, H = ARGS .. " -groups P-256", ARGS .. " -groups X25519:P-256"
    local j0, m0, _, s0 = ask(P2, X .. " -sess_out " .. T)
    local j1, m1, _, s1 = ask(P2, X .. " -sess_in " .. T)
    ngx.say(s0, " ", s1, " ", count(j1) - count(j0), " ", m1 == m0, " ", m1 == j0)
    -- X25519's share is of a group the server has not: a second hello
    local r = sh("openssl s_client -msg -connect 127.0.0.1:" .. P2 .. " " .. H .. " 2>&1 | grep -c '>>>.*ClientHello'")
    ngx.say("hellos ", r:match("%d+"))
    local j2, m2, _, s2 = ask(P2, H .. " -sess_out " .. T)
    ngx.say(s2, " ", j2 == m2)
    -- the first has early_data (42) and pre_shared_key (41), the second 41 alone
    local E = os.tmpname()
    local f = io.open(E, "w") f:write("GET / HTTP/1.0\r\n\r\n") f:close()
    local j3, m3, _, s3 = ask(P2, H .. " -sess_in " .. T .. " -early_data " .. E)
    ngx.say(s3, " ", count(j3) - count(j2), " ", m3 == m2)
    os.remove(T) os.remove(E)
})
--- request
GET /t
--- timeout: 60s
--- response_body
TLSv1.3/. TLSv1.3/r 1 true true
hellos 2
TLSv1.3/. true
TLSv1.3/r 2 true
--- no_error_log
[error]



=== TEST 3: HTTP/2: every stream of a connection, a subrequest and a rewrite
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local u = "https://127.0.0.1:" .. P1
    local b = sh("curl -sk --http2 -w '%{http_version} %{num_connects}\\n' " .. u .. "/ " .. u .. "/")
    local v, seen = {}, 0
    for j, m in b:gmatch("ja4=(%S+) ja4n=(%S+)") do seen = seen + 1; v[j .. m] = true end
    ngx.say(seen, " ", next(v) ~= nil and next(v, next(v)) == nil, " ", next(v) == ja4() .. ja4(true))
    for l in b:gmatch("[^\n]+") do if l:match("^2 ") then ngx.say(l) end end
})
--- request
GET /t
--- timeout: 20s
--- response_body
2 true true
2 1
2 0
--- no_error_log
[error]



=== TEST 4: HTTP/3: q, the same letters as over TCP after it, and qtp
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local function get(path)
        return sh("curl -sk --http3-only --max-time 5 --resolve a.test:" .. P3 .. ":127.0.0.1 https://a.test:" .. P3 .. "/" .. path)
    end
    local function h3() return split(get("")) end
    local j, m, q, s = h3()
    local _, m2, q2 = h3()
    ngx.say(j:sub(1, 4), " ", j:sub(9, 10), " ", s:sub(1, 7), " ", #j, " ", j == m)
    ngx.say(q:match("^%d%d_%x+_%x+$") ~= nil, " ", #q, " ", m2 == m, " ", q2 == q)
    local line = "HTTP/3.0|" .. j .. " " .. m .. " " .. q .. "\n"
    ngx.say(logged() == line .. line)
    -- a path past nginx's limit: refused before the request has a protocol,
    -- and logged with the connection's own values
    get(string.rep("x", 60000))
    ngx.sleep(0.5)
    local n, same = 0, 0
    for l in logged():gmatch("[^\n]+") do n = n + 1; if l:sub(1, 2) == "-|" and "HTTP/3.0" .. l:sub(2) .. "\n" == line then same = same + 1 end end
    ngx.say(n, " ", same)
})
--- request
GET /t
--- timeout: 20s
--- response_body
q13d h3 TLSv1.3 36 true
true 28 true true
true
3 1
--- no_error_log
exited on signal



=== TEST 5: plain HTTP, and a hello past 8 KB: not reported, and served
--- http_config eval: ::http("")
--- config eval
::loc(q{
    ngx.say(ngx.var.cfm_ja4 == nil, " ", ngx.var.cfm_ja4n == nil, " ", ngx.var.cfm_qtp == nil)
    local long = {}
    for i = 1, 45 do long[i] = string.rep("x", 200) end
    local j, m, q, s = ask(P1, "-servername a.test -alpn " .. table.concat(long, ",") .. ",http/1.1")
    ngx.say("[", j, m, q, "] ", s)
    ngx.print((sh("curl -sk https://127.0.0.1:" .. P1 .. "/lua")))
})
--- request
GET /t
--- timeout: 20s
--- response_body
true true true
[] TLSv1.3/.
falsefalsetrue
--- no_error_log
[error]



=== TEST 6: hellos that never become a connection: refused by nginx, cut short, no TLS
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local function u16(v) return string.char(math.floor(v / 256), v % 256) end
    local function hello(exts)
        local body = 2 + 32 + 1 + 4 + 2 + 2 + #exts
        return "\22\3\1" .. u16(body + 4) .. "\1\0" .. u16(body) .. "\3\3" .. string.rep("\34", 32) .. "\0\0\2\19\1\1\0" .. u16(#exts) .. exts
    end
    local long = string.rep("a", 256)
    for _, port in ipairs({ P1, P2 }) do
        for _, b in ipairs({
            hello("\0\0\0\2\0\0"),                                              -- no name in server_name
            hello("\0\0" .. u16(261) .. u16(259) .. "\0" .. u16(256) .. long),  -- a name of 256
            hello("\0\43\0\3\2\3\4"),                                           -- no key share: refused
            hello(""):sub(1, -3),                                               -- cut short
            hello("\0\43\0\3\2\3\4"):sub(1, 40),
            "GET / HTTP/1.0\r\n\r\n",
        }) do
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", port))
            assert(s:send(b))
            s:settimeout(200)
            s:receive("*a")
            s:close()
        end
    end
    local j, m = ask(P1, ARGS)
    ngx.say(j == ja4(), " ", m == ja4(true))
})
--- request
GET /t
--- timeout: 20s
--- response_body
true true
--- no_error_log
exited on signal



=== TEST 7: cfm_fp off: no hook, not reported, served
--- http_config eval: ::http("cfm_fp off;")
--- config eval
::loc(q{
    local j, m, q, s = ask(P1, ARGS)
    ngx.say("[", j, m, q, "] ", s, " ", status())
    ngx.print((sh("curl -sk https://127.0.0.1:" .. P1 .. "/lua")))
})
--- request
GET /t
--- timeout: 20s
--- response_body
[] TLSv1.3/. off
truetruetrue
--- log_level: info
--- error_log
ngx_cfm: cfm_fp off: no fingerprints
--- no_error_log
[error]



=== TEST 8: only on or off
--- http_config
    cfm_fp yes;
--- config
--- must_die
--- error_log
invalid value "yes" in "cfm_fp" directive



=== TEST 9: a connection of an old worker, open across a reload
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local j, m = ask(P2, ARGS)
    local ffi = require "ffi"
    pcall(ffi.cdef, "int kill(int pid, int sig);")
    ngx.timer.at(0.6, function()
        local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
        local pid = tonumber(f:read("*l")) f:close()
        ffi.C.kill(pid, 1)
    end)
    local j2, m2, _, exiting = split(sh("printf 'GET /slow HTTP/1.0\\r\\n\\r\\n' | timeout 5 openssl s_client -quiet -connect 127.0.0.1:" .. P2 .. " " .. ARGS))
    ngx.say(exiting, " ", j2 == j, " ", m2 == m)
    -- and one of the new worker
    local j3, m3 = ask(P2, ARGS)
    ngx.say(j3 == j, " ", m3 == m)
})
--- request
GET /t
--- timeout: 20s
--- response_body
true true true
true true
--- no_error_log
[error]
