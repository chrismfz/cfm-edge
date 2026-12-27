# ngx_cfm (modules/ngx_cfm/src/fp.rs): $cfm_tls_tuple, the tuple whose hash is
# CFM's `tls_fp`, against CFM's Lua itself (modules/cfm_fp/tests/cfm_tlsfp.lua,
# frozen) in the same request, to the byte:
#   - TLS 1.2 and 1.3, no ALPN, resumed, early data, a HelloRetryRequest;
#   - a list past its bound, which a client chooses;
#   - each request's own HTTP version on one connection, HTTP/2's streams, HTTP/3;
#   - a hello past 8 KB has a tuple and no JA4;
#   - plain HTTP and `cfm_fp off` have none, as the Lua without TLS.
# The rules themselves, on random lists: modules/cfm_fp/tests/tls.rs.
use Test::Nginx::Socket 'no_plan';
use Cwd 'abs_path';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
no_shuffle();
repeat_each(1);
no_long_string();
our $D = "$ENV{TEST_NGINX_CERT_DIR}";
our $TWIN = abs_path('../modules/cfm_fp/tests/cfm_tlsfp.lua') || die "no cfm_tlsfp.lua";

# what a request says: is it the Lua's, how many times TRUNC, which HTTP
# version, resumed or not, is there a JA4
our $SAY = q{content_by_lua_block {
    local e = ngx.var.cfm_tls_tuple
    local l = twin.value()
    -- the Lua's fields 8 and 9 are the JA4
    local ja4 = ngx.var.cfm_ja4 and "|" .. ngx.var.cfm_ja4 .. "|" .. ngx.var.cfm_ja4n or ""
    local same = e ~= nil and l ~= nil and #e <= 2048 and (e .. ja4 == l or (#(e .. ja4) > 2048 and e == l))
    local http, reused = (e or ""):match("|([^|]*)|([^|]*)$")
    local _, cut = (e or ""):gsub(":TRUNC", "")
    ngx.say(e == nil and l == nil and "none" or same and "same" or "DIFFER " .. tostring(e) .. " " .. tostring(l),
        " trunc=", cut, " ", http or "", " ", reused or "", " ", ngx.var.ssl_protocol or "-", " ja4=", ja4 ~= "" and 1 or 0)
}};

sub http { my ($opts) = @_;
    "$opts
    init_by_lua_block { twin = assert(loadfile('$TWIN'))() }
    ssl_certificate $D/test.crt;
    ssl_certificate_key $D/test.key;
    ssl_session_cache off;
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl;
        http2 on;
        location / { $SAY }
    }
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_2 ssl;
        ssl_ecdh_curve prime256v1;
        ssl_early_data on;
        location / { $SAY }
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
                os.execute("{ (" .. cmd .. ") >" .. out .. " 2>/dev/null </dev/null; mv " .. out .. " " .. out .. ".d; } &")
                for _ = 1, 160 do
                    ngx.sleep(0.05)
                    local f = io.open(out .. ".d", "rb")
                    if f then local b = f:read("*a"); f:close(); os.remove(out .. ".d"); return b end
                end
                return "timeout"
            end
            local P1, P2, P3 = $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_2, $TEST_NGINX_RAND_PORT_3
            local ARGS = "-servername a.test -alpn http/1.1"
            local GET = "printf 'GET / HTTP/1.0\\r\\n\\r\\n'"
            local function ask(port, args, get)
                local b = sh((get or GET) .. " | timeout 5 openssl s_client -quiet -connect 127.0.0.1:" .. port .. " " .. args)
                local out = {}
                for l in b:gmatch("[^\r\n]+") do if l:find("trunc=", 1, true) then out[#out + 1] = l end end
                ngx.say(#out > 0 and table.concat(out, "\n") or "no answer: " .. b)
            end
};
sub loc { my ($t) = @_; "location = /t { content_by_lua_block { $FNS $t } }" }

run_tests();

__DATA__

=== TEST 1: as the Lua: TLS 1.3 and 1.2, no ALPN, no name
--- http_config eval: ::http("")
--- config eval
::loc(q{
    ask(P1, ARGS)
    ask(P1, ARGS .. " -tls1_2")
    ask(P1, "-noservername")
    ask(P2, ARGS .. " -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256")
})
--- request
GET /t
--- timeout: 60s
--- response_body
same trunc=0 HTTP/1.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/1.0 . TLSv1.2 ja4=1
same trunc=0 HTTP/1.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/1.0 . TLSv1.2 ja4=1
--- no_error_log
[error]



=== TEST 2: resumed, with early data, and after a HelloRetryRequest
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local T, E = os.tmpname(), os.tmpname()
    local f = io.open(E, "w") f:write("GET / HTTP/1.0\r\n\r\n") f:close()
    local H = ARGS .. " -groups X25519:P-256"
    ask(P2, H .. " -sess_out " .. T)
    ask(P2, H .. " -sess_in " .. T)
    ask(P2, H .. " -sess_out " .. T)
    ask(P2, H .. " -sess_in " .. T .. " -early_data " .. E)
    os.remove(T) os.remove(E)
})
--- request
GET /t
--- timeout: 60s
--- response_body
same trunc=0 HTTP/1.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/1.0 r TLSv1.3 ja4=1
same trunc=0 HTTP/1.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/1.0 r TLSv1.3 ja4=1
--- no_error_log
[error]



=== TEST 3: each request's own HTTP version, on one connection
--- http_config eval: ::http("")
--- config eval
::loc(q{
    ask(P1, ARGS, "(printf 'GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n'; sleep 0.3; printf 'GET / HTTP/1.10\\r\\nHost: a\\r\\n\\r\\n'; sleep 0.3; printf 'GET / HTTP/1.0\\r\\n\\r\\n')")
    ngx.print((sh("curl -sk --http2 https://127.0.0.1:" .. P1 .. "/ https://127.0.0.1:" .. P1 .. "/")))
    -- not curl: Debian 13's (8.14.1, OpenSSL's QUIC) at times never opens its QPACK
    -- streams, and a second request on the connection then waits for them for ever
    local u = "https://127.0.0.1:" .. P3 .. "/"
    ngx.print((sh("d=$(mktemp -d); timeout 5 gtlsclient -q --exit-on-all-streams-close --download=$d 127.0.0.1 " .. P3
        .. " " .. u .. "a " .. u .. "b >&2; cat $d/a $d/b; rm -r $d")))
})
--- request
GET /t
--- timeout: 20s
--- response_body
same trunc=0 HTTP/1.1 . TLSv1.3 ja4=1
same trunc=0 HTTP/1.10 . TLSv1.3 ja4=1
same trunc=0 HTTP/1.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/2.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/2.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/3.0 . TLSv1.3 ja4=1
same trunc=0 HTTP/3.0 . TLSv1.3 ja4=1
--- no_error_log
[error]



=== TEST 4: a list past its bound: cut as the Lua cuts
--- http_config eval: ::http("")
--- config eval
::loc(q{
    ask(P1, ARGS .. " -tls1_2 -cipher ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    ask(P1, ARGS .. " -cipher ALL:COMPLEMENTOFALL:@SECLEVEL=0")
})
--- request
GET /t
--- timeout: 20s
--- response_body
same trunc=1 HTTP/1.0 . TLSv1.2 ja4=1
same trunc=1 HTTP/1.0 . TLSv1.3 ja4=1
--- no_error_log
[error]



=== TEST 5: a hello past 8 KB: a tuple, and no JA4
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local long = {}
    for i = 1, 45 do long[i] = string.rep("x", 200) end
    ask(P1, "-servername a.test -alpn " .. table.concat(long, ",") .. ",http/1.1")
})
--- request
GET /t
--- timeout: 20s
--- response_body
same trunc=0 HTTP/1.0 . TLSv1.3 ja4=0
--- no_error_log
[error]



=== TEST 6: plain HTTP: none
--- http_config eval: ::http("")
--- config eval: "location = /t { $::SAY }"
--- request
GET /t
--- response_body
none trunc=0   - ja4=0
--- no_error_log
[error]



=== TEST 7: cfm_fp off: not reported, and served
--- http_config eval: ::http("cfm_fp off;")
--- config eval
::loc(q{
    local b = sh(GET .. " | timeout 5 openssl s_client -quiet -connect 127.0.0.1:" .. P1 .. " " .. ARGS)
    ngx.say(b:match("DIFFER nil 1|TLSv1.3|") or b)
})
--- request
GET /t
--- timeout: 20s
--- response_body
DIFFER nil 1|TLSv1.3|
--- no_error_log
[error]
