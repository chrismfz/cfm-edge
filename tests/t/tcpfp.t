# $cfm_syn and $cfm_tcpfp, the same SYN in two layouts (patches/nginx/0004):
# the cases smoke.sh's curl cannot send.
# A keepalive connection keeps its first value (the saved SYN is read once
# at accept); a PROXY protocol listener and a UNIX socket read empty (the
# SYN there is the proxy's, or there is none). The PROXY and UNIX requests
# come from a cosocket in the default server, which is also the control: its
# own TCP connection to a plain listener must carry a SYN.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();

our $HttpConfig = <<'_EOC_';
    lua_shared_dict tcpfp 1m;
    init_by_lua_block {
        -- one HTTP/1.0 request to target over a cosocket: its syn=[...] tcpfp=[...]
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
            ngx.say(res:match("syn=%[[^%]]*%] tcpfp=%[[^%]]*%]") or ("no answer: " .. res))
        end
    }
    init_worker_by_lua_block {
        -- $cfm_tcpfp written in $cfm_syn's layout
        function relaid(old)
            local win, kinds, mss, ws, ttl, fl =
                old:match("^(%d+)_([%d-]+)_(%d+)_(%d+)|(%d+)|([de-]+)$")
            local name = { ["0"] = "z", ["1"] = "n", ["2"] = "m",
                           ["3"] = "w", ["4"] = "s", ["8"] = "t" }
            local opts = kinds == "00" and "-"
                or kinds:gsub("%d+", function(k) return name[k] or "x" .. k end):gsub("-", "")
            local function known(n) return n == "00" and "-" or n end
            return table.concat({ opts, win, known(mss), known(ws), ttl, fl }, "/")
        end
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2 proxy_protocol;
        listen unix:$TEST_NGINX_SERVROOT/html/tcpfp.sock;
        location = /fp { return 200 "syn=[$cfm_syn] tcpfp=[$cfm_tcpfp]"; }
    }
_EOC_

our $Config = <<'_EOC_';
    location = /ask/tcp { content_by_lua_block { ask("tcp:$TEST_NGINX_RAND_PORT_1") } }
    location = /ask/pp { content_by_lua_block { ask("pp:$TEST_NGINX_RAND_PORT_2") } }
    location = /ask/unix { content_by_lua_block { ask("unix:$TEST_NGINX_SERVROOT/html/tcpfp.sock") } }
    location = /t {
        return 200 "ok\n";
        log_by_lua_block {
            local v = ngx.var.cfm_syn
            ngx.log(ngx.WARN, "syn req ", ngx.var.connection_requests, " [", v, "]")
            local old = ngx.var.cfm_tcpfp
            ngx.log(ngx.WARN, relaid(old) == v and "two layouts, one SYN"
                or "the layouts differ: " .. v .. " " .. old)
            local d = ngx.shared.tcpfp
            local key = ngx.var.connection
            if ngx.var.connection_requests == "1" then
                d:set(key, v)
            else
                ngx.log(ngx.WARN, d:get(key) == v and "syn kept" or "syn changed")
            end
        }
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: a plain listener: the client's SYN, in both layouts
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /ask/tcp
--- response_body_like chomp
^syn=\[([mstnwz]|x\d+)+/\d+/\d+/\d+/\d+/(d|e|de|-)\] tcpfp=\[\d+_\d+(-\d+)+_\d+_\d+\|\d+\|(d|e|de|-)\]$
--- no_error_log
[error]



=== TEST 2: a PROXY protocol listener reads empty: the SYN there is the proxy's
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /ask/pp
--- response_body
syn=[] tcpfp=[]
--- no_error_log
[error]



=== TEST 3: a UNIX socket reads empty
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /ask/unix
--- response_body
syn=[] tcpfp=[]
--- no_error_log
[error]



=== TEST 4: a keepalive connection: the second request reads the first one's value
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
"GET /t HTTP/1.1\r\nHost: t\r\n\r\nGET /t HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
--- ignore_response
--- error_log eval
[qr{syn req 1 \[([mstnwz]|x\d+)+/\d+/\d+/\d+/\d+/(d|e|de|-)\]}, "syn kept", "two layouts, one SYN"]
--- no_error_log
syn changed
the layouts differ
[error]
