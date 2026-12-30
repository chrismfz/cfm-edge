# cfm_log.t: `cfm_log <socket>;` (modules/ngx_cfm/src/log.rs; the line itself and the queue: modules/cfm_log). Run by
# tests/test-nginx.sh. A listener in the worker itself, read when a case asks, stands in for CFM's daemon.
#
# Cases:
#   1  a request's columns, on a kept connection;
#   2  a login's: the answer's headers, the body, the query;
#   3  a body in nginx's own file, one of several buffers, one that was not read;
#   4  no daemon for a while: the lines wait, in order, and none is lost or sent twice;
#   5  a daemon that ends in the middle of the traffic, and one that reads nothing for a while;
#   6  a reload while there is no daemon: what the old worker has goes to the new one;
#   7  a request nginx refuses, and a server without the `set`s: a line, and no warning;
#   8  the counts, the fingerprints' too;
#   9  a daemon that takes each connection and closes it at once;
#   10 to 12  without the directive; what the configuration may say.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();
master_on();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

# got: the lines so far. Without `daemon:read` nobody reads, and without `daemon:start` nobody listens.
our $Http = <<'_EOC_';
    map $http_x $cfm_bypass_ip { default "0"; }
    init_by_lua_block {
        root = "$TEST_NGINX_HTML_DIR"
        ffi = require "ffi"
        ffi.cdef[[
            int symlink(const char *a, const char *b); int unlink(const char *p); int rename(const char *a, const char *b);
            int cfm_native_status_v1(unsigned char *out, size_t cap);
            int socket(int, int, int); int bind(int, const void *, unsigned); int listen(int, int);
            int accept4(int, void *, void *, int); long read(int, void *, size_t); int close(int);
        ]]
        os.execute("chmod 777 " .. root)
        -- A daemon: non-blocking, asked by read_all(). Its connections, and what each brought, whole lines or not.
        daemon = {}
        function daemon:start()
            local path = root .. "/log.sock"
            ffi.C.unlink(path)
            self.fd = ffi.C.socket(1, 2049, 0)
            local a = ffi.new("struct { unsigned short f; char p[108]; }", 1, path)
            assert(ffi.C.bind(self.fd, a, 2 + #path + 1) == 0)
            assert(ffi.C.listen(self.fd, 100) == 0)
            os.execute("chmod 777 " .. path)
            self.conns = {}
        end
        function daemon:stop()
            self:read()
            ffi.C.close(self.fd)
            ffi.C.unlink(root .. "/log.sock")
            for _, c in ipairs(self.conns) do ffi.C.close(c.fd) end
            self.conns = {}
        end
        got = {}
        local buf = ffi.new("char[65536]")
        function daemon:read(most)
            while true do
                local fd = ffi.C.accept4(self.fd, nil, nil, 2048)
                if fd < 0 then break end
                if self.refuses then ffi.C.close(fd) else self.conns[#self.conns + 1] = { fd = fd, rest = "" } end
            end
            for _, c in ipairs(self.conns) do
                while true do
                    local n = tonumber(ffi.C.read(c.fd, buf, 65536))
                    if n <= 0 then break end
                    c.rest = c.rest .. ffi.string(buf, n)
                    local from = 1
                    while true do
                        local to = c.rest:find("\n", from, true)
                        if not to then break end
                        got[#got + 1] = c.rest:sub(from, to - 1)
                        from = to + 1
                    end
                    c.rest = c.rest:sub(from)
                end
            end
        end
        -- until there are n lines, or 5 s
        function daemon:wait(n)
            for _ = 1, 250 do
                self:read()
                if #got >= n then return #got end
                ngx.sleep(0.02)
            end
            return #got
        end
        function status()
            local b = ffi.new("unsigned char[8192]")
            return require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 8192))).log
        end
        -- a request of its own connection to this server; the answer
        function ask(head, body, port)
            local s = ngx.socket.tcp()
            assert(s:connect("127.0.0.1", port or ngx.var.server_port))
            assert(s:send(head .. "\r\n" .. (body and "Content-Length: " .. #body .. "\r\n" or "") .. "Connection: close\r\n\r\n" .. (body or "")))
            local a = s:receive("*a")
            s:close()
            return a
        end
        function get(uri) return ask("GET " .. uri .. " HTTP/1.1\r\nHost: a.test") end
        function column(l, n)
            local i = 0
            for c in (l .. "\t"):gmatch("([^\t]*)\t") do
                if i == n then return c end
                i = i + 1
            end
        end
        -- of each line, these columns
        function columns(...)
            for _, l in ipairs(got) do
                local t = {}
                for _, n in ipairs { ... } do t[#t + 1] = column(l, n) end
                ngx.say(table.concat(t, " | "))
            end
        end
    }
    init_worker_by_lua_block {
        local f = io.open(root .. "/no-daemon")
        if f then f:close() io.open(root .. "/new", "w"):close() else daemon:start() end
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: a request's columns
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    set $cfm_upstream "cfm_apache";
    location = /t {
        content_by_lua_block {
            local s = ngx.socket.tcp()
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            local h = "Host: A.test:80\r\nReferer: http://r/\tx\r\nUser-Agent: Moz illa\r\nCookie: a=1; cfm_x=2; b=3\r\nAccept-Language: el-GR\r\nAccept: text/html\r\n\r\n"
            for _, u in ipairs { "/a%20b?q=1", "/x" } do
                assert(s:send("GET " .. u .. " HTTP/1.1\r\n" .. h))
                s:receiveuntil("\r\n\r\n")()
                s:receive(3)
            end
            ngx.say(daemon:wait(2))
            columns(1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15)
            local ho = ('"ho":"%08x","hn":3'):format(ngx.crc32_long("user-agent,accept-language,accept"))
            for i, l in ipairs(got) do
                local x = column(l, 16):gsub('"tcp":"[^"]+"', "TCP"):gsub('"trt":%d+', "TRT"):gsub(ho:gsub("%-", "%%-"), "HO")
                ngx.say(x)
                assert(math.abs(column(l, 0) - ngx.now()) < 5 and tonumber(column(l, 8)))
            end
        }
    }
    location ~ . { content_by_lua_block { ngx.header.content_length = 3 ngx.print("abc") } }
--- request
GET /t
--- response_body
2
127.0.0.1 | a.test | GET | /a%20b?q=1 | HTTP/1.1 | 200 | 3 | - | http://r/ x | Moz illa | cfm_apache | 0 | - | -
127.0.0.1 | a.test | GET | /x | HTTP/1.1 | 200 | 3 | - | http://r/ x | Moz illa | cfm_apache | 0 | - | -
{"cr":1,TCP,TRT,HO,"ck":2,"al":"el","ac":"h"}
{"cr":2,HO,"ck":2,"al":"el","ac":"h"}
--- no_error_log
[error]
[warn]



=== TEST 2: a login's columns
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    location = /t {
        content_by_lua_block {
            ask("POST /wp-l%6Fgin.php?action=lostpassword&next=/my-account/&na=s HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded", "log=me&pwd=it")
            daemon:wait(1)
            columns(3, 6, 14, 15)
        }
    }
    location ~ . {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.header["Set-Cookie"] = { "wordpress_test_cookie=1", "wordpress_logged_in_x=admin%7C1800000000%7Ctokentoken; path=/" }
            ngx.header["Location"] = "https://b.a.test/wp-admin/?x=1"
            ngx.status = 302
            ngx.print("ok")
        }
    }
--- request
GET /t
--- response_body
POST | 302 | WP_LOGIN;li=1;a=lostpassword;x=1;tc=1;l=/wp-admin/;c=wordpress_test_cookie,wordpress_logged_in_x | b=1;ac=1;aj=0;j=0;f=log,pwd
--- no_error_log
[error]
[warn]



=== TEST 3: a body in a file, in several buffers, not read
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    client_body_buffer_size 40k;
    location = /t {
        content_by_lua_block {
            for _, x in ipairs { { "small", 10 }, { "large", 30000 }, { "file", 60000 }, { "unread", 10 } } do
                ask("POST /contact/" .. x[1] .. " HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded", "x=" .. ("y"):rep(x[2]) .. "&email=a")
            end
            daemon:wait(4)
            columns(4, 15)
        }
    }
    location ~ . {
        content_by_lua_block {
            if ngx.var.uri ~= "/contact/unread" then ngx.req.read_body() end
            ngx.print("ok")
        }
    }
--- request
GET /t
--- response_body
/contact/small | b=1;ac=0;aj=0;j=0;f=email
/contact/large | b=1;ac=0;aj=0;j=0;f=email
/contact/file | b=0;ac=0;aj=0;j=0;f=
/contact/unread | b=0;ac=0;aj=0;j=0;f=
--- no_error_log
[error]



=== TEST 4: no daemon for a while
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    location = /t {
        content_by_lua_block {
            get("/0")
            ngx.say(daemon:wait(1))
            daemon:stop()
            for i = 1, 200 do get("/" .. i) end
            ngx.sleep(0.5)
            local s = status()
            ngx.say("sent ", s.sent, ", away ", s.away_at > 0)
            daemon:start()
            ngx.say(daemon:wait(201))
            ngx.sleep(0.3)
            daemon:read()
            for i, l in ipairs(got) do assert(column(l, 4) == "/" .. i - 1, l) end
            s = status()
            ngx.say(#got, ", sent ", s.sent, ", dropped ", s.dropped, ", failed ", s.failed)
        }
    }
    location ~ . { return 200 "ok"; }
--- request
GET /t
--- response_body
1
sent 1, away true
201
201, sent 201, dropped 0, failed 0
--- error_log
the daemon is not there
the daemon is back
--- no_error_log
[error]
--- timeout: 15



=== TEST 5: a daemon that ends amid the traffic, and one that reads nothing for a while
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    large_client_header_buffers 4 32k;
    location = /t {
        content_by_lua_block {
            local long = ("x"):rep(20000)
            local n = 0
            for round = 1, 4 do
                -- more than the socket holds, and nobody reads it
                for _ = 1, 40 do
                    n = n + 1
                    get("/" .. n .. "?" .. long)
                end
                ngx.sleep(0.25)
                if round < 4 then
                    daemon:stop()
                    daemon:start()
                end
            end
            daemon:wait(n)
            ngx.sleep(0.3)
            daemon:read()
            local last, whole = 0, true
            for _, l in ipairs(got) do
                local i, x = column(l, 4):match("^/(%d+)%?(x+)$")
                whole = whole and #x == 20000 and tonumber(i) == last + 1
                last = tonumber(i)
            end
            local s = status()
            ngx.say(#got, " ", last, " ", whole, ", dropped ", s.dropped, ", failed ", s.failed)
        }
    }
    location ~ . { return 200 "ok"; }
--- request
GET /t
--- response_body
160 160 true, dropped 0, failed 0
--- no_error_log
[error]
--- timeout: 20



=== TEST 6: a reload while there is no daemon: the new worker has what the old one could not send
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    location = /t {
        content_by_lua_block {
            daemon:stop()
            assert(io.open(root .. "/no-daemon", "w")):close()
            for i = 1, 5 do get("/" .. i) end
            ngx.sleep(0.6)
            local sent = status().sent
            local me = assert(io.open(root .. "/old", "w"))
            me:write(ngx.worker.pid())
            me:close()
            local f = assert(io.open("$TEST_NGINX_SERVER_ROOT/logs/nginx.pid"))
            local pid = f:read("*n")
            f:close()
            os.execute("kill -HUP " .. pid)
            for _ = 1, 200 do
                if io.open(root .. "/new") then break end
                ngx.sleep(0.02)
            end
            ngx.sleep(0.3)
            ngx.say("sent ", sent)
        }
    }
    location = /told {
        content_by_lua_block {
            os.remove(root .. "/no-daemon")
            ngx.sleep(0.5)
            daemon:start()
            ngx.say(daemon:wait(6))
            local old = assert(io.open(root .. "/old")):read("*n")
            ngx.say("another worker: ", old ~= ngx.worker.pid())
            columns(4)
            local s = status()
            ngx.say("sent ", s.sent, ", dropped ", s.dropped)
        }
    }
    location ~ . { return 200 "ok"; }
--- request eval
["GET /t", "GET /told"]
--- response_body eval
["sent 0\n", "6\nanother worker: true\n/1\n/2\n/3\n/4\n/5\n/t\nsent 6, dropped 0\n"]
--- no_error_log
[error]
--- timeout: 15



=== TEST 7: a request nginx refuses, and a server without the `set`s
--- http_config eval
$::Http . '
    cfm_log $TEST_NGINX_HTML_DIR/log.sock;
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1; location / { return 200 "ok"; } }
'
--- config
    set $cfm_upstream "cfm_apache";
    set $cfm_micro_why "clearance";
    location = /t {
        content_by_lua_block {
            ask("GET /1 HTTP/1.1\r\nHost: a.test")
            ask("GET /2 HTTP/1.1\r\nHost: a.test\r\nHost: b.test")
            ask("GET /3 HTTP/1.1\r\nHost: a.test", nil, $TEST_NGINX_RAND_PORT_1)
            daemon:wait(3)
            for i, l in ipairs(got) do ngx.say(column(l, 4), " ", column(l, 6), " ", column(l, 12), " ", column(l, 16):match('"cy":"[^"]*"')) end
        }
    }
    location ~ . { return 200 "ok"; }
--- request
GET /t
--- response_body
/1 200 cfm_apache "cy":"clearance"
/2 400 - nil
/3 200 - nil
--- no_error_log
using uninitialized
[error]



=== TEST 8: the counts
--- http_config eval
$::Http . '
    cfm_log $TEST_NGINX_HTML_DIR/log.sock;
    map $server_port $is_panel_listener_port { default "0"; $TEST_NGINX_RAND_PORT_2 "1"; }
    ssl_certificate $TEST_NGINX_CERT_DIR/test.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/test.key;
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl; listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2 ssl; location / { return 200 "ok"; } }
'
--- config
    location = /t {
        content_by_lua_block {
            for _, port in ipairs { $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_2 } do
                local s = ngx.socket.tcp()
                assert(s:connect("127.0.0.1", port))
                assert(s:sslhandshake(nil, "a.test", false))
                for _ = 1, 2 do
                    assert(s:send("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"))
                    s:receiveuntil("\r\n\r\n")()
                    s:receive(2)
                end
                s:close()
            end
            get("/x")
            ngx.say(daemon:wait(7))
            local s = status()
            ngx.say(s.state, " ", s.sent, " ", s.dropped, " ", s.failed, " ", s.away_at, " ", math.abs(s.sent_at - ngx.time()) < 9, " ", s.since > 0)
            for _, k in ipairs { "seen", "none", "panel", "panel_none", "q_seen", "q_none", "none_run", "panel_none_run", "q_none_run" } do
                ngx.print(k, "=", s.fp[k], " ")
            end
            ngx.say()
        }
    }
    location ~ . { return 200 "ok"; }
--- request
GET /t
--- response_body eval
"7\non 7 0 0 0 true true\nseen=2 none=0 panel=1 panel_none=0 q_seen=0 q_none=0 none_run=0 panel_none_run=0 q_none_run=0 \n"
--- no_error_log
[error]



=== TEST 9: a daemon that takes each connection and closes it at once
--- http_config eval
$::Http . 'cfm_log $TEST_NGINX_HTML_DIR/log.sock;'
--- config
    large_client_header_buffers 4 32k;
    location = /t {
        content_by_lua_block {
            daemon.refuses = true
            local on = true
            ngx.timer.every(0.001, function() if on then daemon:read() end end)
            for i = 1, 10 do get("/" .. i) ngx.sleep(0.03) end
            -- and more than is left for the timer
            for i = 11, 40 do get("/" .. i .. "?" .. ("x"):rep(20000)) end
            local s = status()
            ngx.say("sent ", s.sent, ", away ", s.away_at > 0, ", ", #got)
            daemon.refuses, on = false, false
            ngx.say(daemon:wait(40))
            for i, l in ipairs(got) do assert(column(l, 4):match("^/%d+") == "/" .. i, l) end
            ngx.say("dropped ", status().dropped)
        }
    }
    location ~ . { return 200 "ok"; }
--- request
GET /t
--- response_body
sent 0, away true, 0
40
dropped 0
--- error_log
it closes a new connection
--- no_error_log
[error]
--- timeout: 15



=== TEST 10: without the directive
--- http_config eval: $::Http
--- config
    location = /t {
        content_by_lua_block {
            get("/x")
            ngx.sleep(0.3)
            daemon:read()
            ngx.say(status().state, " ", #got)
        }
    }
    location ~ . { return 200 "ok"; }
--- request
GET /t
--- response_body
off 0
--- no_error_log
[error]



=== TEST 11: a path that is none
--- http_config
    cfm_log run/cfm.sock;
--- config
    location ~ . { return 200 "ok"; }
--- must_die
--- error_log
"cfm_log" directive needs an absolute path



=== TEST 12: said twice
--- http_config
    cfm_log /run/a.sock;
    cfm_log /run/a.sock;
--- config
    location ~ . { return 200 "ok"; }
--- must_die
--- error_log
"cfm_log" directive is duplicate
