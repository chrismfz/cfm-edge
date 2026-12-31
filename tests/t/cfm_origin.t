# ngx_cfm (modules/ngx_cfm/src/origin.rs): cfm_origin, the site's own web server as an upstream (NATIVE-FLOW.md, "Step 6"):
#   - the request goes to the address that the visitor came to, IPv4 and IPv6, on the directive's port; from a unix socket to 127.0.0.1;
#   - nginx's pool on top: a connection is kept for its address, whatever the host, and for no other; none with keepalive 0;
#   - one that the site closed, or that had its requests, is replaced; a site that does not answer is asked once;
#   - HTTPS with keepalive 0, two sites on one address: each request has its own connection, its own name in the handshake
#     and no session of another (CFM's docs/proxy-performance.md, the 421 of 2026-08);
#   - a request that is sent on a second time; a POST; a kept connection of the visitor;
#   - the directive refuses what it cannot use.
# Where the machine has no IPv6 (a cloud sandbox), the cases ask a third IPv4 address in its place.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use IO::Socket::IP;

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

# [::1], where there is one
our $V6 = IO::Socket::IP->new(LocalHost => '::1', Listen => 1) ? 1 : 0;
our ($SIX, $AS) = $V6 ? ('[::1]', '::1') : ('127.0.0.3', '127.0.0.3');
sub six { my ($t) = @_; $t =~ s/\[::1\]/$::SIX/g; $t =~ s/^::1/$::AS/mg; $t =~ s/^\s*listen \[::\]:.*\n//mg unless $::V6; $t }

# the site: says where it was asked, on which connection, and for which request of that connection
our $SITE = q{
    server {
        listen $TEST_NGINX_RAND_PORT_1;
        listen [::]:$TEST_NGINX_RAND_PORT_1;
        location / { return 200 "$server_addr c$connection r$connection_requests $host $request_method\n"; }
        location = /gone { return 404 "gone c$connection\n"; }
        location = /o/gone2 { if ($connection_requests = 2) { return 444; } return 200 "fresh c$connection r$connection_requests\n"; }
        location = /o/close { keepalive_timeout 0; return 200 "$server_addr c$connection r$connection_requests $host $request_method\n"; }
    }
    init_by_lua_block {
        package.preload["x"] = function()
            local M = {}
            -- a request to this edge at addr; what the site said, its connections numbered as they come
            local seen, n = {}, 0
            function M.get(addr, path, host, more)
                local s = ngx.socket.tcp()
                assert(s:connect(addr, tonumber(ngx.var.server_port)))
                s:send((more or "GET") .. " " .. (path or "/o") .. " HTTP/1.1\r\nHost: " .. (host or "a.test") .. "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                local all = s:receive("*a") or ""
                s:close()
                return (all:match("\r\n\r\n(.*)$") or all):gsub("%s+$", ""):gsub("c(%d+) r", function(c)
                    if not seen[c] then n = n + 1; seen[c] = n end
                    return "c" .. seen[c] .. " r"
                end)
            end
            function M.say(...) ngx.say((M.get(...))) end
            return M
        end
    }
};
sub up { my ($more) = @_; ::six($::SITE) . " upstream site { server 0.0.0.1; cfm_origin \$TEST_NGINX_RAND_PORT_1; $more }" }
our $TO = q{
    listen [::]:$TEST_NGINX_SERVER_PORT;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    location /o { proxy_pass http://site; }
};
sub t { my ($lua) = @_; ::six("$::TO location = /t { content_by_lua_block { local x = require 'x'\n $lua } }") }

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("request", "GET /t") unless defined $b->request || defined $b->must_die;
    $b->set_value("config", "") unless defined $b->config;
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: the address that the visitor came to, on the site's port
--- http_config eval: ::up("keepalive 0;")
--- config eval
::t(q{
    x.say("127.0.0.1"); x.say("127.0.0.2"); x.say("[::1]"); x.say("127.0.0.1")
})
--- response_body eval
::six(q{127.0.0.1 c1 r1 a.test GET
127.0.0.2 c2 r1 a.test GET
::1 c3 r1 a.test GET
127.0.0.1 c4 r1 a.test GET
})



=== TEST 2: a pool: a connection is kept for its address, whatever the host, and for no other address
--- http_config eval: ::up("keepalive 8; keepalive_timeout 3s;")
--- config eval
::t(q{
    x.say("127.0.0.1"); x.say("127.0.0.1", "/o", "b.test"); x.say("127.0.0.2"); x.say("[::1]")
    x.say("127.0.0.1"); x.say("[::1]", "/o", "b.test"); x.say("127.0.0.2")
    x.say("127.0.0.1", "/o", "a.test", "POST"); x.say("127.0.0.1")
})
--- response_body eval
::six(q{127.0.0.1 c1 r1 a.test GET
127.0.0.1 c1 r2 b.test GET
127.0.0.2 c2 r1 a.test GET
::1 c3 r1 a.test GET
127.0.0.1 c1 r3 a.test GET
::1 c3 r2 b.test GET
127.0.0.2 c2 r2 a.test GET
127.0.0.1 c1 r4 a.test POST
127.0.0.1 c1 r5 a.test GET
})



=== TEST 3: with a pool, a connection goes after its time, after its requests, and with the site's `Connection: close`
--- http_config eval: ::up("keepalive 8; keepalive_timeout 300ms; keepalive_requests 2;")
--- config eval
::t(q{
    x.say("127.0.0.1"); x.say("127.0.0.1"); x.say("127.0.0.1")
    ngx.sleep(0.6)
    x.say("127.0.0.1", "/o/close"); x.say("127.0.0.1")
})
--- response_body
127.0.0.1 c1 r1 a.test GET
127.0.0.1 c1 r2 a.test GET
127.0.0.1 c2 r1 a.test GET
127.0.0.1 c3 r1 a.test GET
127.0.0.1 c4 r1 a.test GET



=== TEST 4: a visitor's kept connection: each request goes to the same address
--- http_config eval: ::up("keepalive 8;")
--- config eval
::t(q{
    local s = ngx.socket.tcp()
    assert(s:connect("127.0.0.2", tonumber(ngx.var.server_port)))
    for i = 1, 3 do
        s:send("GET /o" .. i .. " HTTP/1.1\r\nHost: a.test\r\n\r\n")
        local len = 0
        while true do
            local l = assert(s:receive("*l"))
            if l == "" then break end
            len = tonumber(l:match("^Content%-Length: (%d+)")) or len
        end
        ngx.print((s:receive(len):gsub("c%d+", "c")))
    end
})
--- response_body
127.0.0.2 c r1 a.test GET
127.0.0.2 c r2 a.test GET
127.0.0.2 c r3 a.test GET



=== TEST 5: nobody there: one try, and what it was is in the log's variables
--- http_config
    upstream site { server 0.0.0.1; cfm_origin $TEST_NGINX_RAND_PORT_2; keepalive 8; }
    log_format up "$upstream_addr $upstream_status";
    init_by_lua_block { package.preload["x"] = function() return {} end }
--- config eval
::six($::TO) . q{ access_log $TEST_NGINX_HTML_DIR/up.log up;
    location = /t {
        access_log off;
        content_by_lua_block {
            local s = ngx.socket.tcp()
            assert(s:connect("127.0.0.2", tonumber(ngx.var.server_port)))
            s:send("GET /o HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
            ngx.say((s:receive("*l")))
            s:receive("*a")
            ngx.sleep(0.1)
            ngx.print((io.open(ngx.config.prefix() .. "html/up.log"):read("*a"):gsub(":%d+", ":port")))
        }
    }
}
--- user_files eval: [["up.log", ""]]
--- response_body
HTTP/1.1 502 Bad Gateway
127.0.0.2:port 502
--- error_log
connect() failed



=== TEST 6: an answer that sends the request on once more, to the same site
--- http_config eval: ::up("keepalive 8;")
--- config eval
::t(q{ x.say("127.0.0.2", "/gone"); x.say("127.0.0.2") }) . q{
    location = /gone { proxy_intercept_errors on; error_page 404 = @again; proxy_pass http://site; }
    location @again { rewrite ^ /again break; proxy_pass http://site; }
}
--- response_body_like
^127\.0\.0\.2 c1 r[12] a\.test GET
127\.0\.0\.2 c1 r[23] a\.test GET$



=== TEST 7: through a variable, as CFM's cfm_pass
--- http_config eval: ::up("keepalive 8;")
--- config eval
::t(q{ x.say("127.0.0.2", "/v"); x.say("[::1]", "/v"); x.say("127.0.0.2") }) . q{ location = /v { set $pass "http://site"; proxy_pass $pass; } }
--- response_body eval
::six(q{127.0.0.2 c1 r1 a.test GET
::1 c2 r1 a.test GET
127.0.0.2 c1 r2 a.test GET
})



=== TEST 8: a visitor over a unix socket has no address: the site is asked at 127.0.0.1
--- http_config eval
::up("keepalive 0;") . q{ server { listen unix:$TEST_NGINX_HTML_DIR/s.sock; location / { proxy_pass http://site; } } }
--- config
    location = /t { proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:/; proxy_set_header Host a.test; }
--- response_body_like
^127\.0\.0\.1 c\d+ r1 .* GET$



=== TEST 9: HTTPS, two sites on one address, keepalive 0: a connection, a name and a session for each request
--- http_config
    server {
        listen $TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate $TEST_NGINX_CERT_DIR/test.crt;
        ssl_certificate_key $TEST_NGINX_CERT_DIR/test.key;
        ssl_session_cache shared:s:1m;
        return 200 "$ssl_server_name $host c$connection r$connection_requests $ssl_session_reused\n";
    }
    upstream site { server 0.0.0.1; cfm_origin $TEST_NGINX_RAND_PORT_1; keepalive 0; }
--- config
    location /o {
        proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Host $host;
        proxy_ssl_server_name on; proxy_ssl_name $host; proxy_ssl_session_reuse off;
        proxy_pass https://site;
    }
    location = /t {
        content_by_lua_block {
            local seen, bad = {}, 0
            for i = 1, 40 do
                local host = (i % 2 == 0) and "a.test" or "b.test"
                local s = ngx.socket.tcp()
                assert(s:connect("127.0.0.1", tonumber(ngx.var.server_port)))
                s:send("GET /o HTTP/1.1\r\nHost: " .. host .. "\r\nConnection: close\r\n\r\n")
                local sni, got, c, n, reused = (s:receive("*a") or ""):match("\r\n\r\n(%S+) (%S+) c(%d+) r(%d+) (%S+)")
                s:close()
                if sni ~= host or got ~= host or seen[c] or n ~= "1" or reused ~= "." then bad = bad + 1 end
                seen[c or 0] = true
            end
            ngx.say("bad ", bad)
        }
    }
--- response_body
bad 0



=== TEST 10: a port that is none
--- http_config: upstream site { server 0.0.0.1; cfm_origin 70000; }
--- must_die
--- error_log
cfm_origin: a port, 1 to 65535



=== TEST 11: port 0
--- http_config: upstream site { server 0.0.0.1; cfm_origin 0; }
--- must_die
--- error_log
cfm_origin: a port, 1 to 65535



=== TEST 12: next to another balancer
--- http_config: upstream site { server 0.0.0.1; balancer_by_lua_block { } cfm_origin 80; }
--- must_die
--- error_log
cfm_origin: the upstream has a balancer already



=== TEST 13: twice
--- http_config: upstream site { server 0.0.0.1; cfm_origin 80; cfm_origin 81; }
--- must_die
--- error_log
cfm_origin: the upstream has a balancer already



=== TEST 14: another balancer behind it
--- http_config: upstream site { server 0.0.0.1; cfm_origin 80; keepalive 4; least_conn; }
--- must_die
--- error_log
cfm_origin: the upstream "site" has another balancer too



=== TEST 15: Lua behind it
--- http_config: upstream other { server 0.0.0.1; cfm_origin 80; } upstream site { server 0.0.0.1; cfm_origin 443; keepalive 0; balancer_by_lua_block { } }
--- must_die
--- error_log
cfm_origin: the upstream "site" has another balancer too



=== TEST 16: a zone
--- http_config: upstream site { zone z 64k; server 0.0.0.1; cfm_origin 80; keepalive 4; }
--- must_die
--- error_log
cfm_origin: the upstream "site" cannot have a zone



=== TEST 17: keepalive 0, as CFM's: a connection for each request, whatever the site
--- http_config eval: ::up("keepalive 0;")
--- config eval
::t(q{ x.say("127.0.0.1"); x.say("127.0.0.1"); x.say("127.0.0.1", "/o", "b.test") })
--- response_body
127.0.0.1 c1 r1 a.test GET
127.0.0.1 c2 r1 a.test GET
127.0.0.1 c3 r1 b.test GET



=== TEST 18: a pool where the site closes a connection it has just been asked on: another one for a GET
--- http_config eval: ::up("keepalive 8; keepalive_timeout 3s;")
--- config eval
::t(q{ x.say("127.0.0.1"); x.say("127.0.0.1", "/o/gone2") })
--- response_body
127.0.0.1 c1 r1 a.test GET
fresh c2 r1



=== TEST 19: a number with a sign
--- http_config: upstream site { server 0.0.0.1; cfm_origin +80; }
--- must_die
--- error_log
cfm_origin: a port, 1 to 65535



=== TEST 20: outside an upstream
--- http_config: cfm_origin 80;
--- must_die
--- error_log
"cfm_origin" directive is not allowed here
