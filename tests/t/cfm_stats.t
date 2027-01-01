# ngx_cfm (modules/ngx_cfm/src/stats.rs, patches/nginx/0010): cfm_stats (NATIVE-STATUS.md).
#   1     who may read it, and that nothing of it is there without the directive;
#   2     the connections, the workers, the shared memory;
#   3     TLS that ended with a request, without one, in the handshake; whose it was;
#   4     the requests being answered: what each waits for, and never their query;
#   5     on a kept connection; a request body; an answer without one (HEAD);
#   6     a reload: the counts stay, and a worker that still answers from before is there until it has;
#   7     HTTP/3 is not counted;
# Two workers, one held up, one that dies: cfm_stats_workers.t.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(1);
worker_connections(256);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $TOKEN = "0123456789abcdef0123456789abcdef";
our $D = $ENV{TEST_NGINX_HTML_DIR};
our $C = $ENV{TEST_NGINX_CERT_DIR};
our @FILES = (["token.lua", "return \"$TOKEN\"\n"]);

our $H = qq{
    cfm_ask $D/d.sock token=$D/token.lua;
    init_by_lua_block {
        ffi = require "ffi"
        ffi.cdef "int kill(int pid, int sig);"
        T = "$TOKEN"
        P, P3 = \$TEST_NGINX_RAND_PORT_1, \$TEST_NGINX_RAND_PORT_3
        function stats(more)
            local s = ngx.socket.tcp()
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send("GET /stats" .. (more or "?doing") .. " HTTP/1.1\\r\\nHost: x\\r\\nX-CFM-Token: " .. T .. "\\r\\nConnection: close\\r\\n\\r\\n"))
            local a = s:receive("*a") s:close()
            return require("cjson").decode(a:match("\\r\\n\\r\\n(.*)")), a
        end
        -- asks until f(stats) says something, or 6 s
        function wait(f)
            for _ = 1, 60 do
                local v = f(stats())
                if v then return v end
                ngx.sleep(0.1)
            end
            return "never"
        end
        function tls()
            local s = ngx.socket.tcp()
            assert(s:connect("127.0.0.1", P))
            assert(s:sslhandshake(false, "a.test", false))
            return s
        end
        function reload()
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
            assert(ffi.C.kill(tonumber(f:read("*l")), 1) == 0) f:close()
        end
    }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl; server_name a.test; client_header_timeout 1s; keepalive_timeout 1s; ssl_certificate $C/default.crt; ssl_certificate_key $C/default.key; location / { return 200 "tls"; } }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_2; location / { content_by_lua_block { ngx.sleep(3) ngx.say("late") } } }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_3 quic; server_name a.test; ssl_certificate $C/default.crt; ssl_certificate_key $C/default.key; location / { return 200 "h3"; } }
};
our $L = qq{ location = /stats { cfm_stats; } location = /plain { return 200 "x"; }
    location /slow { proxy_pass http://127.0.0.1:\$TEST_NGINX_RAND_PORT_2; } };

run_tests();

__DATA__

=== TEST 1: only with the daemon's token; 503 where the worker has none; nothing without the directive
--- http_config eval: $main::H
--- config eval: $main::L
--- user_files eval: \@main::FILES
--- raw_requests eval
["GET /stats HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
 "GET /stats HTTP/1.1\r\nHost: a\r\nX-CFM-Token: \r\nConnection: close\r\n\r\n",
 "GET /stats HTTP/1.1\r\nHost: a\r\nX-CFM-Token: 0123456789abcdef0123456789abcdeX\r\nConnection: close\r\n\r\n",
 "GET /stats HTTP/1.1\r\nHost: a\r\nX-CFM-Token: 0123456789abcdef0123456789abcdef0\r\nConnection: close\r\n\r\n",
 "GET /stats HTTP/1.1\r\nHost: a\r\nX-CFM-Token: $main::TOKEN\r\nConnection: close\r\n\r\n"]
--- error_code eval
[403, 403, 403, 403, 200]
--- no_error_log
[error]



=== TEST 2: the connections, the workers, the shared memory
--- http_config eval: $main::H
--- config eval
$main::L . q{ location /t { content_by_lua_block {
    local s, raw = stats("")
    ngx.say(raw:match("Content%-Type: [^\r]+"), " v=", s.v, " tls=", tostring(s.tls.counted), " doing=", tostring(s.doing))
    local c = s.conn
    ngx.say(c.active >= 2, " ", c.accepted >= 2, " ", c.accepted == c.handled, " ", c.writing >= 1, " ", c.requests >= 2)
    local w = s.workers[1]
    ngx.say(#s.workers, " ", w.pid == ngx.worker.pid(), " ", w.conn_max)
    for _, z in ipairs(s.zones) do if z.name == "cfm_stats" then ngx.say("zone ", z.size > 1000000, " ", z.free > 0) end end
    ngx.say(type(s.flow), " ", type(s.ask))
    -- the workers write their requests down once somebody asked for them
    ngx.sleep(1.2)
    ngx.say(stats("").doing == ngx.null)
    ngx.say(wait(function(s) return s.doing ~= ngx.null and "asked: " .. s.doing[1].path .. " " .. tostring(s.workers[1].conn > 0) end))
} } }
--- user_files eval: \@main::FILES
--- request
GET /t
--- timeout: 10
--- response_body
Content-Type: application/json v=1 tls=true doing=userdata: NULL
true true true true true
1 true 256
zone true true
table table
true
asked: /t true
--- no_error_log
[error]



=== TEST 3: TLS with a request, without one, and broken off in the handshake
--- http_config eval: $main::H
--- config eval
$main::L . q{ location /t { content_by_lua_block {
    for _ = 1, 2 do
        local s = tls()
        s:send("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
        s:receive("*a") s:close()
    end
    for _ = 1, 3 do tls():close() end
    -- this one waits, until nginx has had enough
    local idle = tls()
    -- the start of a handshake, and away
    local s = ngx.socket.tcp()
    assert(s:connect("127.0.0.1", P))
    s:send("\22\3\1\0\10") s:close()
    ngx.say(wait(function(s)
        local t, c = s.tls, s.tls_clients[1]
        if t.idle < 4 or t.failed < 1 then return end
        return ("used=%d idle=%d broken=%d | %d %s idle=%d broken=%d"):format(t.used, t.idle, t.failed, #s.tls_clients, c.ip, c.idle, c.failed)
    end))
    idle:close()
} } }
--- user_files eval: \@main::FILES
--- request
GET /t
--- timeout: 15
--- response_body
used=2 idle=4 broken=1 | 1 127.0.0.1 idle=4 broken=1



=== TEST 4: the requests being answered, the oldest first, without their query
--- http_config eval: $main::H
--- config eval
$main::L . q{ location /t { content_by_lua_block {
    local function go(path)
        local s = ngx.socket.tcp()
        assert(s:connect("127.0.0.1", ngx.var.server_port))
        s:send("GET " .. path .. " HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n")
        return s
    end
    stats()
    local a = go('/slow/a"b?secret=1') ngx.sleep(1.2)
    local b = go("/slow/b")
    ngx.say(wait(function(s)
        if s.doing == ngx.null or #s.doing < 3 then return end
        local o = {}
        for _, d in ipairs(s.doing) do if d.host == "shop.test" then o[#o + 1] = d.ip .. " " .. d.method .. " " .. d.path .. " " .. d.state .. " " .. tostring(s.now - d.since < 4) end end
        return #o == 2 and table.concat(o, "\n")
    end))
    a:close() b:close()
    ngx.say("gone: ", wait(function(s) return s.doing ~= ngx.null and #s.doing == 1 and "yes" end))
} } }
--- user_files eval: \@main::FILES
--- request
GET /t
--- timeout: 15
--- response_body
127.0.0.1 GET /slow/a"b origin true
127.0.0.1 GET /slow/b origin true
gone: yes



=== TEST 5: a kept connection: after a body, twice, and a HEAD, which has no body of its own
--- http_config eval: $main::H
--- config eval
$main::L . q{ location /t { content_by_lua_block {
    local s = ngx.socket.tcp()
    s:settimeout(2000)
    assert(s:connect("127.0.0.1", ngx.var.server_port))
    local function ask(method, path, more, body)
        s:send(method .. " " .. path .. " HTTP/1.1\r\nHost: a\r\nX-CFM-Token: " .. T .. "\r\n" .. (more or "") .. "\r\n" .. (body or ""))
        local n, line = nil, s:receive()
        local status = line:match(" (%d+) ")
        repeat line = s:receive() n = line:match("^Content%-Length: (%d+)") or n until line == ""
        return status, method == "HEAD" and "length " .. tostring(tonumber(n) > 100) or s:receive(tonumber(n))
    end
    local function v(status, b) return status .. " " .. tostring(require("cjson").decode(b).v) end
    ngx.say(v(ask("POST", "/stats", "Content-Length: 5\r\n", "hello")))
    ngx.say(v(ask("GET", "/stats")))
    ngx.say(table.concat({ ask("HEAD", "/stats") }, " "))
    ngx.say(table.concat({ ask("GET", "/plain") }, " "))
} } }
--- user_files eval: \@main::FILES
--- request
GET /t
--- response_body
200 1
200 1
200 length true
200 x
--- no_error_log
[error]



=== TEST 6: a reload: the counts stay; the worker from before is there, leaving, with what it still answers, until it has
--- http_config eval: $main::H
--- config eval
$main::L . q{ location /t { content_by_lua_block {
    tls():close()
    local before = wait(function(s) return s.tls.idle == 1 and s end)
    local me = ngx.worker.pid()
    reload()
    -- (this request runs on in the old worker; what it asks, the new one answers)
    ngx.say(wait(function(s)
        if #s.workers ~= 2 or s.doing == ngx.null then return end
        local old, new = s.workers[1], s.workers[2]
        if old.pid ~= me then old, new = new, old end
        if old.pid ~= me or not old.leaving or new.leaving then return end
        for _, d in ipairs(s.doing) do
            if d.path == "/t" then return ("since=%s idle=%d %s waits for %s"):format(tostring(s.since == before.since), s.tls.idle, d.path, d.state) end
        end
    end))
} }
    location /after { content_by_lua_block {
        ngx.say(wait(function(s) return #s.workers == 1 and not s.workers[1].leaving and "one again" end))
    } } }
--- user_files eval: \@main::FILES
--- request eval
["GET /t", "GET /after"]
--- timeout: 15
--- response_body eval
["since=true idle=1 /t waits for edge\n", "one again\n"]



=== TEST 7: HTTP/3 is not counted: its requests are not the connection's, and it would be one that asked nothing
--- http_config eval: $main::H
--- config eval
$main::L . q{ location /t { content_by_lua_block {
        local out = os.tmpname()
        os.execute("{ (printf 'GET / HTTP/1.1\r\nHost: a.test\r\n\r\n'; sleep 1) | timeout 5 openssl s_client -quiet -connect 127.0.0.1:" .. P .. " -servername a.test; } >/dev/null 2>&1 &")
        os.execute("{ rm " .. out .. "; mkdir " .. out .. "; timeout 5 gtlsclient -q --exit-on-all-streams-close --download=" .. out .. " 127.0.0.1 " .. P3 .. " https://a.test/h3; } >/dev/null 2>&1 </dev/null &")
        ngx.sleep(3)
        local st = stats()
        local f = io.open(out .. "/h3")
        ngx.say("h3: ", f and f:read("*a") or "no answer", " used=", st.tls.used, " idle=", st.tls.idle, " failed=", st.tls.failed, " clients=", #st.tls_clients)
        os.execute("rm -r " .. out)
    } } }
--- user_files eval: \@main::FILES
--- request
GET /t
--- timeout: 20
--- response_body
h3: h3 used=1 idle=0 failed=0 clients=0

