# ngx_cfm (modules/ngx_cfm/src/ask.rs): cfm_ask (NATIVE-FLOW.md, step 3). What is asked, how an answer is read, kept, and when none is
# asked for are modules/cfm_flow's tests; that it asks what CFM's Lua asks is tests/cfm-conf.sh's ("the daemon"). This is the way:
#   1-5   without it; what the directive refuses at -t;
#   6     an answer, with the token; kept for the next, but no answer that refuses;
#   7     what is no decision: an error, half an answer, too much, a wrong one;
#   8     no daemon; no token;
#   9     one that hangs: the time, then it is left alone, then asked again;
#   10    a connection the daemon closed: no answer is lost;
#   11    a new token;
#   12    who asked is gone: nobody is woken, and the answer is kept;
#   13    many at once;
#   14    compare;
#   16    more than a worker has connections for: the others are told so, and the daemon is not taken for away;
#   18-20 what it is only told: nobody waits, a new token, and no word of it is a word on its answers;
#   15    a reload: what is kept stays, no connection is left behind.
use Test::Nginx::Socket 'no_plan';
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
our @FILES = (["token.lua", "-- AUTO-GENERATED\nreturn \"$TOKEN\"\n"]);
our $LUA = q{
    lua_shared_dict seen 1m;
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            int kill(int pid, int sig);
            int chmod(const char *path, unsigned int mode);
            int cfm_native_status_v1(unsigned char *out, size_t cap);
            int cfm_ask_start_v1(void *r, void *sem, uint64_t *id);
            int cfm_ask_take_v1(uint64_t id, unsigned char *out, size_t cap, size_t *len);
            int cfm_ask_open_v1(void);
            int cfm_ask_tell_v1(const unsigned char *path, size_t path_len, const unsigned char *body, size_t body_len);
            int cfm_ask_compare_v1(void *r, const unsigned char *target, size_t target_len, const unsigned char *body, size_t body_len, int kept);
        ]]
        local C, buf, len, id = ffi.C, ffi.new("unsigned char[65536]"), ffi.new("size_t[1]"), ffi.new("uint64_t[1]")
        function begin()
            local sem = require("ngx.semaphore").new()
            local rc = C.cfm_ask_start_v1(require("resty.core.base").get_request(), sem.sem, id)
            return rc, sem, ffi.new("uint64_t", id[0])
        end
        function ask()
            local rc, sem, n = begin()
            if rc < 0 then return "none" end
            if rc == 0 and not sem:wait(2) then return "never woken" end
            local v = C.cfm_ask_take_v1(n, buf, 65536, len)
            local l = tonumber(len[0])
            if C.cfm_ask_take_v1(n, buf, 65536, len) ~= -7 then return "taken twice" end
            return v .. " " .. (v >= 0 and ffi.string(buf, l) or l)
        end
        function status(...)
            local b = ffi.new("unsigned char[8192]")
            local st = require("cjson").decode(ffi.string(b, C.cfm_native_status_v1(b, 8192))).ask
            local o = {}
            for _, k in ipairs { ... } do o[#o + 1] = k .. "=" .. tostring(st[k]) end
            return table.concat(o, " ")
        end
        function tell(p, b) return C.cfm_ask_tell_v1(p, #p, b, #b) end
        function open() return C.cfm_ask_open_v1() end
        function compare(t, b, kept) return C.cfm_ask_compare_v1(require("resty.core.base").get_request(), t, #t, b, #b, kept) end
        function reload()
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
            assert(C.kill(tonumber(f:read("*l")), 1) == 0)
            f:close()
        end
        function write(name, text)
            local p = ngx.config.prefix() .. "html/" .. name
            local f = assert(io.open(p .. ".new", "w")) f:write(text) f:close()
            assert(C.chmod(p .. ".new", 420) == 0 and os.rename(p .. ".new", p))
        end
        ALLOW = '{"ip_action":"allow","vhost_action":"allow"}'
    }
};
# a daemon, that says what $body has; its raw one (/raw) speaks for itself
sub http { my ($daemon, $opts) = @_; $opts //= "timeout=200ms"; $LUA . qq{
    cfm_ask \$TEST_NGINX_HTML_DIR/d.sock token=\$TEST_NGINX_HTML_DIR/token.lua copies=64k $opts;
    server { listen unix:\$TEST_NGINX_HTML_DIR/d.sock; location / { content_by_lua_block { $daemon } } }
} }
our $PLAIN = q{ ngx.shared.seen:incr("n", 1, 0) ngx.shared.seen:set("uri", ngx.var.request_uri) ngx.shared.seen:set("token", ngx.var.http_x_cfm_token)
    local b = ngx.var.arg_host:find("^bad") and '{"ip_action":"block","vhost_action":"allow"}' or ALLOW
    ngx.header["Content-Length"] = #b ngx.print(b) };
our $T = q{ location /t { content_by_lua_block { ngx.say(ask()) } }
    location = /status { content_by_lua_block { ngx.say(status("asked", "copies", "timeout", "connect", "broken", "http", "left_alone", "no_token", "too_long", "again", "failed")) } } };

run_tests();

__DATA__

=== TEST 1: without it
--- http_config eval: $main::LUA
--- config
    location = /t { content_by_lua_block { ngx.say(ask(), " ", status("state"), " ", open(), " ", compare("a", "b", 0)) } }
--- request
GET /t
--- response_body
none state=off 0 -1



=== TEST 2: no token's file
--- http_config
    cfm_ask /run/x.sock;
--- config
--- must_die
--- error_log
"cfm_ask" directive needs token=<absolute path>



=== TEST 3: a parameter it does not know
--- http_config
    cfm_ask /run/x.sock token=/a tokens=/b;
--- config
--- must_die
--- error_log
"cfm_ask" directive has an unknown parameter



=== TEST 4: no socket's path
--- http_config
    cfm_ask run/x.sock token=/a;
--- config
--- must_die
--- error_log
"cfm_ask" directive needs an absolute path, short enough for a socket



=== TEST 5: a time of nothing
--- http_config
    cfm_ask /run/x.sock token=/a timeout=0;
--- config
--- must_die
--- error_log
"cfm_ask" directive has an invalid timeout=



=== TEST 6: an answer
--- http_config eval: main::http($main::PLAIN)
--- config eval
$main::T . q{ location = /seen { content_by_lua_block { local s = ngx.shared.seen ngx.say(s:get("n"), " ", s:get("token"), " ", s:get("uri")) } } }
--- user_files eval: [@main::FILES]
--- request eval
["GET /t%20a?b=1&c", "GET /seen", "GET /t%20a?b=1&c", "GET /t%20a?b=2", "GET /t", "GET /t", "GET /seen", "GET /status"]
--- more_headers eval
["Host: a.test\nUser-Agent: x y", "", "Host: a.test", "Host: a.test", "Host: bad.test", "Host: bad.test", "", ""]
--- response_body eval
[qq(0 {"ip_action":"allow","vhost_action":"allow"}\n),
 "1 $main::TOKEN /nginx/decision?ip=127.0.0.1&host=a.test&uri=%2Ft%20a&qs=b%3D1%26c&method=GET&scheme=http&ua=x%20y&country=&scope=web\n",
 qq(1 {"ip_action":"allow","vhost_action":"allow"}\n), qq(0 {"ip_action":"allow","vhost_action":"allow"}\n),
 (qq(0 {"ip_action":"block","vhost_action":"allow"}\n)) x 2,
 "4 $main::TOKEN /nginx/decision?ip=127.0.0.1&host=bad.test&uri=%2Ft&qs=&method=GET&scheme=http&ua=&country=&scope=web&plain=1\n",
 "asked=4 copies=1 timeout=0 connect=0 broken=0 http=0 left_alone=0 no_token=0 too_long=0 again=0 failed=0\n"]



=== TEST 7: no decision
--- http_config eval
main::http(q^
    local s = ngx.req.socket(true)
    local what = ngx.unescape_uri(ngx.var.arg_uri)
    local say = { ["/t/500"] = "HTTP/1.1 500 X\r\nContent-Length: 2\r\n\r\nno", ["/t/half"] = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{", ["/t/other"] = "+PONG\r\n",
        ["/t/empty"] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", ["/t/much"] = "HTTP/1.1 200 OK\r\n\r\n" .. ("x"):rep(70000),
        ["/t/long"] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n12c\r\n" .. '{"ip_action":"allow","vhost_action":"allow","x":"' .. ("x"):rep(249) .. '"}' .. "\r\n0\r\n\r\n",
        ["/t/bytes"] = "HTTP/1.1 200 OK\r\nContent-Length: 44\r\n\r\n" .. ALLOW }
    if what == "/t/bytes" then
        for c in say[what]:gmatch(".") do s:send(c) ngx.sleep(0.0005) end
    else
        s:send(say[what])
    end
^, "timeout=1s")
--- config eval: $main::T
--- user_files eval: [@main::FILES]
--- request eval
["GET /t/500", "GET /t/half", "GET /t/other", "GET /t/empty", "GET /t/much", "GET /t/long", "GET /t/long", "GET /t/bytes", "GET /status"]
--- response_body_like eval
["^-5 500\$", "^-6 0\$", "^-6 0\$", "^0 \$", "^-6 0\$", "^0 .{300}\$", "^0 .{300}\$", '^0 .{44}$',
 "^asked=8 copies=0 timeout=0 connect=0 broken=3 http=1 left_alone=0 no_token=0 too_long=2 again=0 failed=0\$"]



=== TEST 8: no daemon, then no token
--- http_config eval
$main::LUA . q{ cfm_ask $TEST_NGINX_HTML_DIR/none.sock token=$TEST_NGINX_HTML_DIR/other.lua; }
--- config eval
$main::T . q{ location = /token { content_by_lua_block { ngx.say(status("token")) write("other.lua", 'return "0123456789abcdef0123456789abcdef"\n') ngx.sleep(1.3) ngx.say(status("token")) } } }
--- request eval
["GET /t", "GET /token", "GET /t", "GET /status"]
--- timeout: 5
--- response_body eval
["-4 0\n", "token=false\ntoken=true\n", "-2 0\n", "asked=2 copies=0 timeout=0 connect=1 broken=0 http=0 left_alone=0 no_token=1 too_long=0 again=0 failed=0\n"]



=== TEST 9: a daemon that hangs
--- http_config eval
main::http(q{ if ngx.shared.seen:get("well") then ngx.header["Content-Length"] = 44 ngx.print(ALLOW) else ngx.sleep(1) end }, "timeout=100ms")
--- config
    location = /t { content_by_lua_block {
        for i = 1, 5 do
            ngx.update_time()
            local t = ngx.now()
            local said = ask()
            ngx.update_time()
            local ms = (ngx.now() - t) * 1000
            ngx.say(said, " ", ms < 50 and "at once" or ms < 400 and "in time" or ms, " open=", open())
        end
        ngx.shared.seen:set("well", true)
        ngx.sleep(3.1)
        ngx.say(open(), " ", ask())
        ngx.say(status("asked", "timeout", "left_alone", "open"))
        local n = { 0, 0 }
        for l in io.lines(ngx.config.prefix() .. "logs/error.log") do
            if l:find("breaker OPEN", 1, true) then n[1] = n[1] + 1 elseif l:find("breaker CLOSED", 1, true) then n[2] = n[2] + 1 end
        end
        ngx.say(n[1], " ", n[2])
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- timeout: 10
--- response_body
-1 0 in time open=0
-1 0 in time open=0
-1 0 in time open=1
-3 0 at once open=1
-3 0 at once open=1
0 0 {"ip_action":"allow","vhost_action":"allow"}
asked=4 timeout=3 left_alone=2 open=false
1 1



=== TEST 10: a connection the daemon closed
--- http_config eval
main::http(q{
    local s = ngx.req.socket(true)
    s:send("HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\n" .. '{"ip_action":"block","vhost_action":"allow"} ')
    ngx.shared.seen:incr("n", 1, 0)
    -- it closes when the next question is there, or before
    if ngx.var.arg_uri == "%2Ft%2Flate" then s:receive("*l") end
})
--- config eval: $main::T
--- user_files eval: [@main::FILES]
--- request eval
["GET /t/early", "GET /t/early", "GET /t/late", "GET /t/late", "GET /t/late", "GET /status"]
--- response_body eval
[(qq(0 {"ip_action":"block","vhost_action":"allow"} \n)) x 5, "asked=5 copies=0 timeout=0 connect=0 broken=0 http=0 left_alone=0 no_token=0 too_long=0 again=2 failed=0\n"]



=== TEST 11: a new token
--- http_config eval
main::http(q{ if ngx.var.http_x_cfm_token ~= ngx.shared.seen:get("token") then return ngx.exit(403) end ngx.header["Content-Length"] = 44 ngx.print(ALLOW) })
--- config
    location = /t { content_by_lua_block {
        local new = ("f"):rep(40)
        ngx.shared.seen:set("token", new)
        ngx.say(ask())
        write("token.lua", 'return "' .. new .. '"\n')
        ngx.say(ask())
        ngx.say(status("asked", "http", "failed"))
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- response_body
-5 403
0 {"ip_action":"allow","vhost_action":"allow"}
asked=2 http=1 failed=0
--- error_log
the daemon has a new token: read, and asked again



=== TEST 12: who asked is gone
--- http_config eval: main::http(q{ ngx.sleep(0.1) ngx.header["Content-Length"] = 44 ngx.print(ALLOW) })
--- config eval
q{ location /t { content_by_lua_block { if ngx.var.http_x_leave then begin() ngx.say("left") else ngx.say(ask()) end } }
    location = /wait { content_by_lua_block { collectgarbage() collectgarbage() ngx.sleep(0.3) ngx.say("waited") } } } . $main::T =~ s/location .t .*//r
--- user_files eval: [@main::FILES]
--- request eval
["GET /t", "GET /wait", "GET /t", "GET /status"]
--- more_headers eval
["X-Leave: 1", "", "", ""]
--- response_body eval
["left\n", "waited\n", qq(1 {"ip_action":"allow","vhost_action":"allow"}\n), "asked=1 copies=1 timeout=0 connect=0 broken=0 http=0 left_alone=0 no_token=0 too_long=0 again=0 failed=0\n"]



=== TEST 13: many at once
--- http_config eval
main::http(q{ ngx.sleep(math.random() / 20) local b = '{"ip_action":"block","for":"' .. ngx.var.arg_uri .. '"}' ngx.header["Content-Length"] = #b ngx.print(b) }, "timeout=2s")
--- config eval
$main::T . q{ location = /many { content_by_lua_block {
        local threads, right = {}, 0
        for round = 1, 3 do
            for i = 1, 150 do
                threads[i] = ngx.thread.spawn(function()
                    local s = ngx.socket.tcp()
                    assert(s:connect("127.0.0.1", ngx.var.server_port))
                    s:send("GET /t/" .. round .. "/" .. i .. " HTTP/1.0\r\nHost: a.test\r\n\r\n")
                    local a = s:receive("*a") s:close()
                    if a and a:find('0 {"ip_action":"block","for":"%2Ft%2F' .. round .. "%2F" .. i .. '"}', 1, true) then right = right + 1 end
                end)
            end
            for i = 1, 150 do ngx.thread.wait(threads[i]) end
        end
        ngx.say(right, " ", status("asked", "timeout", "connect", "broken", "failed"))
    } } }
--- main_config
worker_rlimit_nofile 4096;
--- user_files eval: [@main::FILES]
--- request
GET /many
--- timeout: 15
--- response_body
450 asked=450 timeout=0 connect=0 broken=0 failed=0



=== TEST 14: compare
--- http_config eval: main::http("")
--- config
    location / { content_by_lua_block {
        local path = "/nginx/decision?ip=127.0.0.1&host=a.test&uri=%2Fx&qs=&method=GET&scheme=http&ua=&country=&scope=web&plain=1"
        ngx.say(compare(path, ALLOW, 1), compare(path, ALLOW, 0), compare(path, "{}", 0), compare(path, "no", 0), compare(path:gsub("a.test", "b.test"), "{}", 0),
            compare(path .. "&asnb=0", "{}", 1), " ", status("same", "differ"))
        for l in io.lines(ngx.config.prefix() .. "logs/error.log") do
            local m = l:match("ask_differ .*")
            if m then ngx.say(m) end
        end
    } }
--- user_files eval: [@main::FILES]
--- request
GET /x
--- more_headers
Host: a.test
--- response_body
010011 same=3 differ=3
ask_differ in=(kept)



=== TEST 15: a reload
--- http_config eval: main::http($main::PLAIN)
--- config eval
$main::T . q{ location = /reload { content_by_lua_block { reload() ngx.sleep(0.8) ngx.say("ok") } }
    location = /left { content_by_lua_block { local n = 0 for l in io.lines(ngx.config.prefix() .. "logs/error.log") do if l:find("open socket", 1, true) or l:find("[alert]", 1, true) then n = n + 1 ngx.say(l) end end ngx.say(n) } } }
--- user_files eval: [@main::FILES]
--- request eval
["GET /t", "GET /t/2", "GET /reload", "GET /t", "GET /t/3", "GET /left"]
--- timeout: 5
--- response_body eval
[(qq(0 {"ip_action":"allow","vhost_action":"allow"}\n)) x 2, "ok\n", qq(1 {"ip_action":"allow","vhost_action":"allow"}\n), qq(0 {"ip_action":"allow","vhost_action":"allow"}\n), "0\n"]



=== TEST 16: more than there are connections
--- http_config eval
main::http(q{ ngx.sleep(1) local b = '{"ip_action":"block"}' ngx.header["Content-Length"] = #b ngx.print(b) }, "timeout=3s")
--- config
    location / { content_by_lua_block {
        local C, sems, n = require("ffi").C, {}, {}
        local ids = {}
        for i = 1, 520 do
            ngx.req.set_uri("/t/" .. i)
            local rc
            rc, sems[i], ids[i] = begin()
            assert(rc == 0)
        end
        local buf, len = require("ffi").new("unsigned char[100]"), require("ffi").new("size_t[1]")
        for i = 1, 520 do
            assert(sems[i]:wait(5))
            local v = C.cfm_ask_take_v1(ids[i], buf, 100, len)
            n[v] = (n[v] or 0) + 1
        end
        ngx.say(n[0], " ", n[-8], " ", status("asked", "connect", "full", "open"))
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- timeout: 10
--- response_body
512 8 asked=520 connect=0 full=8 open=false



=== TEST 17: a token of the operator's own, read again by the time the old one is refused
--- http_config eval
main::http(q{
    local t = ngx.var.http_x_cfm_token
    if t ~= ngx.shared.seen:get("token") then ngx.sleep(1.4) return ngx.exit(401) end
    ngx.header["Content-Length"] = 44 ngx.print(ALLOW)
}, "timeout=3s")
--- config
    location = /t { content_by_lua_block {
        local own = [[a-"token"\of:my@own!%with{32}characters]]
        ngx.shared.seen:set("token", own)
        ngx.timer.at(0.1, function() write("token.lua", "return " .. ("%q"):format(own) .. "\n") end)
        ngx.say(ask())
        ngx.say(status("asked", "http", "failed"))
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- timeout: 6
--- response_body
0 {"ip_action":"allow","vhost_action":"allow"}
asked=1 http=0 failed=0



=== TEST 18: told, and nobody waits
--- http_config eval
main::http(q{ ngx.req.read_body() ngx.sleep(0.4)
    ngx.shared.seen:set("t" .. ngx.shared.seen:incr("n", 1, 0), ngx.var.request_method .. " " .. ngx.var.request_uri .. " " .. ngx.var.content_type .. " " .. ngx.var.content_length ..
        " " .. (ngx.req.get_body_data() or "-"):sub(1, 40) .. " " .. ngx.var.http_x_cfm_token:sub(1, 4))
    ngx.header["Content-Length"] = 0 ngx.exit(200) }, "timeout=200ms; client_body_buffer_size 128k")
--- config
    location = /t { content_by_lua_block {
        local t = ngx.now()
        ngx.say(tell("/nginx/observe", '{"ip":"192.0.2.1"}'), " ", tell("/nginx/ip", ("x"):rep(16384)))
        ngx.update_time()
        ngx.say(ngx.now() - t < 0.2 and "at once" or "waited")
        -- (longer than a question's time)
        ngx.sleep(0.6)
        local l = { ngx.shared.seen:get("t1"), ngx.shared.seen:get("t2") }
        table.sort(l)
        ngx.say(l[1]) ngx.say(l[2])
        ngx.say(status("told", "untold", "asked", "timeout", "failed", "open"))
        ngx.say(tell("/nginx/ip", ("x"):rep(16385)), tell("nginx/ip", ""), tell("/nginx/ip HTTP/1.1\r\nA: b", ""), tell("/other", ""))
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- response_body eval
qq(0 0
at once
POST /nginx/ip application/json 16384 @{["x" x 40]} 0123
POST /nginx/observe application/json 18 {"ip":"192.0.2.1"} 0123
told=2 untold=0 asked=0 timeout=0 failed=0 open=false
-1-1-1-1
)



=== TEST 19: a new token, a refusal, a daemon that is away: the breaker does not hear of it
--- http_config eval
main::http(q{ if ngx.var.http_x_cfm_token ~= ngx.shared.seen:get("token") then return ngx.exit(403) end ngx.shared.seen:incr("n", 1, 0)
    if ngx.var.uri == "/nginx/no" then return ngx.exit(500) end ngx.header["Content-Length"] = 0 ngx.exit(200) })
--- config
    location = /t { content_by_lua_block {
        local new = ("f"):rep(40)
        ngx.shared.seen:set("token", new)
        tell("/nginx/ip", "{}") ngx.sleep(0.1)
        write("token.lua", 'return "' .. new .. '"\n')
        tell("/nginx/ip", "{}") ngx.sleep(0.1)
        tell("/nginx/no", "{}") ngx.sleep(0.1)
        ngx.say(status("told", "untold"), " ", ngx.shared.seen:get("n"))
        os.remove(ngx.config.prefix() .. "html/d.sock")
        ngx.sleep(0.1)
        -- (it is not there: the caller is told so, and tells it its own way)
        local n = 0
        for i = 1, 5 do n = n + tell("/nginx/ip", "{}") end
        ngx.sleep(0.2)
        ngx.say(open(), " ", status("connect", "timeout", "http", "open"), " ", n < 0)
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- response_body_like chop
^told=1 untold=2 2
0 connect=0 timeout=0 http=0 open=false true$
--- error_log
[cfm] the daemon was not told: /nginx/ip Http(403)



=== TEST 20: half of the connections stay for questions
--- http_config eval
main::http(q{ ngx.sleep(1) local b = '{"ip_action":"block"}' ngx.header["Content-Length"] = #b ngx.print(b) }, "timeout=3s")
--- config
    location / { content_by_lua_block {
        local n = { [0] = 0, [-1] = 0 }
        for i = 1, 400 do local rc = tell("/nginx/ip", "{}") n[rc] = n[rc] + 1 end
        ngx.say(n[0], " ", n[-1])
        ngx.say(ask())
        ngx.sleep(1.2)
        ngx.say(status("told", "untold", "full", "open"))
    } }
--- user_files eval: [@main::FILES]
--- request
GET /t
--- timeout: 10
--- response_body
256 144
0 {"ip_action":"block"}
told=256 untold=0 full=0 open=false
