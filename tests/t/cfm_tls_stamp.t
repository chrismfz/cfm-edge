# ngx_cfm (modules/ngx_cfm/src/stamp.rs): $cfm_tls_stamp, what CFM's daemon is told of a client's connection with a solved challenge, as it
# arrives behind `proxy_set_header X-CFM-TLS $cfm_tls_stamp;`, against CFM's Lua itself (modules/cfm_flow/tests/cfm_tlsfp.lua, frozen) in the same
# request, to the byte:
#   - TLS 1.3 and 1.2, HTTP/1.1, 2 and 3, the second request of a connection, a hello past 8 KB (no JA4 in the middle);
#   - a client's own header never goes on, where there is something to tell and where there is not;
#   - none without TLS, with `cfm_fp off;`, and behind a trusted proxy.
# The rules themselves, on random connections: modules/cfm_flow/tests/stamp.rs.
use Test::Nginx::Socket 'no_plan';
use Cwd 'abs_path';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
no_shuffle();
repeat_each(1);
no_long_string();
our $D = "$ENV{TEST_NGINX_CERT_DIR}";
our $TWIN = abs_path('../modules/cfm_flow/tests/cfm_tlsfp.lua') || die "no cfm_tlsfp.lua";

our $FRONT = q{
        set_by_lua_block $lua { return twin.value(true) or "" }
        location / {
            proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_4;
            proxy_set_header X-CFM-TLS $cfm_tls_stamp;
            proxy_set_header X-Lua $lua;
        }
};
sub http { my ($opts) = @_;
    "$opts
    init_by_lua_block { twin = assert(loadfile('$TWIN'))() }
    ssl_certificate $D/test.crt;
    ssl_certificate_key $D/test.key;
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl; http2 on; $FRONT }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_3 quic; $FRONT }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_2; $FRONT }
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_4;
        location / { content_by_lua_block {
            local h = ngx.req.get_headers()
            local e, l = h['x-cfm-tls'], h['x-lua']
            if type(e) == 'table' then e = 'TWICE ' .. table.concat(e, ' ') end
            local f = {}
            for v in ((e or '') .. '|'):gmatch('([^|]*)|') do f[#f + 1] = v end
            -- which of the fields behind the tuple there are
            local has = {}
            for i, n in pairs({ [8] = 'ja4', [10] = 'h2', [11] = 'rtt', [12] = 'syn' }) do if (f[i] or '') ~= '' then has[#has + 1] = n end end
            table.sort(has)
            ngx.say(e == nil and l == nil and 'none' or e == l and 'same' or 'DIFFER ' .. tostring(e) .. ' ' .. tostring(l),
                ' ', f[6] or '', ' ', table.concat(has, ','))
        } }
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
                return "timeout\n"
            end
            local P1, P2, P3 = $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_2, $TEST_NGINX_RAND_PORT_3
            local MINE = " -H 'X-CFM-TLS: 1|mine' "
};
sub loc { my ($t) = @_; "location = /t { content_by_lua_block { $FNS $t } }" }

run_tests();

__DATA__

=== TEST 1: as the Lua, over every HTTP, and never the client's own
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local u = "https://127.0.0.1:" .. P1 .. "/"
    ngx.print(sh("curl -sk --http1.1" .. MINE .. u .. " " .. u))
    ngx.print(sh("curl -sk --http1.1 --tls-max 1.2" .. MINE .. u))
    ngx.print(sh("curl -sk --http2" .. MINE .. u .. " " .. u))
    u = "https://127.0.0.1:" .. P3 .. "/"
    ngx.print(sh("d=$(mktemp -d); timeout 5 gtlsclient -q --exit-on-all-streams-close --download=$d 127.0.0.1 " .. P3 .. " " .. u .. "a >&2; cat $d/a; rm -r $d"))
})
--- request
GET /t
--- timeout: 30s
--- response_body
same HTTP/1.1 ja4,rtt,syn
same HTTP/1.1 ja4,rtt,syn
same HTTP/1.1 ja4,rtt,syn
same HTTP/2.0 h2,ja4,rtt,syn
same HTTP/2.0 h2,ja4,rtt,syn
same HTTP/3.0 ja4
--- no_error_log
[error]



=== TEST 2: a hello past 8 KB: the fields behind the JA4 keep their places
--- http_config eval: ::http("")
--- config eval
::loc(q{
    local long = {}
    for i = 1, 45 do long[i] = string.rep("x", 200) end
    local b = sh("printf 'GET / HTTP/1.0\\r\\nX-CFM-TLS: 1|mine\\r\\n\\r\\n' | timeout 5 openssl s_client -quiet -connect 127.0.0.1:" .. P1
        .. " -servername a.test -alpn " .. table.concat(long, ",") .. ",http/1.1")
    ngx.say(b:match("\n([^\n]*)\n*$"))
})
--- request
GET /t
--- timeout: 20s
--- response_body
same HTTP/1.0 rtt,syn
--- no_error_log
[error]



=== TEST 3: no TLS: nothing, and not the client's own
--- http_config eval: ::http("")
--- config eval
::loc(q{ ngx.print(sh("curl -s" .. MINE .. "http://127.0.0.1:" .. P2 .. "/")) })
--- request
GET /t
--- response_body
none  
--- no_error_log
[error]



=== TEST 4: behind a trusted proxy the handshake is the proxy's: nothing
--- http_config eval: ::http("set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;")
--- config eval
::loc(q{
    local u = "https://127.0.0.1:" .. P1 .. "/"
    ngx.print(sh("curl -sk --http1.1 -H 'CF-Connecting-IP: 203.0.113.7'" .. MINE .. u))
    ngx.print(sh("curl -sk --http1.1 -H 'CF-Connecting-IP: 127.0.0.1'" .. MINE .. u))
    ngx.print(sh("curl -sk --http1.1" .. MINE .. u))
})
--- request
GET /t
--- timeout: 20s
--- response_body
none  
same HTTP/1.1 ja4,rtt,syn
same HTTP/1.1 ja4,rtt,syn
--- no_error_log
[error]



=== TEST 5: cfm_fp off: nothing, and not the client's own
--- http_config eval: ::http("cfm_fp off;")
--- config eval
::loc(q{ ngx.print(sh("curl -sk --http1.1" .. MINE .. "https://127.0.0.1:" .. P1 .. "/")) })
--- request
GET /t
--- timeout: 20s
--- response_body
none  
--- no_error_log
[error]
