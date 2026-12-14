# $cfm_tcpfp (patches/nginx/0004): the cases smoke.sh's curl cannot send.
# A keepalive connection keeps its first value (the saved SYN is read once
# at accept); a PROXY protocol listener and a UNIX socket read empty (the
# SYN there is the proxy's, or there is none). The PROXY and UNIX requests
# come from a cosocket in the default server, which is also the control: its
# own TCP connection to a plain listener must carry a SYN.
use Test::Nginx::Socket 'no_plan';

no_shuffle();
repeat_each(1);
no_long_string();

# Every case: a worker crash ([alert] ... exited on signal) or a [crit]
# fails it, not only a warning.
add_block_preprocessor(sub {
    my $block = shift;
    my $nel = $block->no_error_log;
    my @p = defined $nel ? (ref $nel ? @$nel : split /\n/, $nel) : ();
    $block->set_value("no_error_log", [(grep { length } @p), "[alert]", "[crit]"]);
});

our $HttpConfig = <<'_EOC_';
    lua_shared_dict tcpfp 1m;
    init_by_lua_block {
        -- one HTTP/1.0 request to target over a cosocket: its tcpfp=[...]
        function ask(target)
            local sock = ngx.socket.tcp()
            sock:settimeout(2000)
            local ok, err
            if target:sub(1, 5) == "unix:" then
                ok, err = sock:connect(target)
            else
                ok, err = sock:connect("127.0.0.1", tonumber(target:match("%d+$")))
            end
            if not ok then ngx.say("connect: ", err) return end
            local pp = target:sub(1, 3) == "pp:"
                and "PROXY TCP4 192.0.2.7 127.0.0.1 40000 80\r\n" or ""
            sock:send(pp .. "GET /fp HTTP/1.0\r\nHost: t\r\n\r\n")
            local res = sock:receive("*a") or ""
            sock:close()
            ngx.say(res:match("tcpfp=%[[^%]]*%]") or ("no answer: " .. res))
        end
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2 proxy_protocol;
        listen unix:$TEST_NGINX_SERVROOT/html/tcpfp.sock;
        location = /fp { return 200 "tcpfp=[$cfm_tcpfp]"; }
    }
_EOC_

our $Config = <<'_EOC_';
    location = /ask/tcp { content_by_lua_block { ask("tcp:$TEST_NGINX_RAND_PORT_1") } }
    location = /ask/pp { content_by_lua_block { ask("pp:$TEST_NGINX_RAND_PORT_2") } }
    location = /ask/unix { content_by_lua_block { ask("unix:$TEST_NGINX_SERVROOT/html/tcpfp.sock") } }
    location = /t {
        return 200 "ok\n";
        log_by_lua_block {
            local v = ngx.var.cfm_tcpfp
            ngx.log(ngx.WARN, "tcpfp req ", ngx.var.connection_requests, " [", v, "]")
            local d = ngx.shared.tcpfp
            local key = ngx.var.connection
            if ngx.var.connection_requests == "1" then
                d:set(key, v)
            else
                ngx.log(ngx.WARN, d:get(key) == v and "tcpfp kept" or "tcpfp changed")
            end
        }
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: a plain listener: JA4T|ttl|flags from the client's SYN
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /ask/tcp
--- response_body_like chomp
^tcpfp=\[\d+_\d+(-\d+)+_\d+_\d+\|\d+\|[de-]+\]$
--- no_error_log
[error]



=== TEST 2: a PROXY protocol listener reads empty: the SYN there is the proxy's
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /ask/pp
--- response_body
tcpfp=[]
--- no_error_log
[error]



=== TEST 3: a UNIX socket reads empty
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /ask/unix
--- response_body
tcpfp=[]
--- no_error_log
[error]



=== TEST 4: a keepalive connection: the second request reads the first one's value
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
"GET /t HTTP/1.1\r\nHost: t\r\n\r\nGET /t HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
--- ignore_response
--- error_log eval
[qr/tcpfp req 1 \[\d+_\d+(-\d+)+_\d+_\d+\|\d+\|[de-]+\]/, "tcpfp kept"]
--- no_error_log
tcpfp changed
[error]
