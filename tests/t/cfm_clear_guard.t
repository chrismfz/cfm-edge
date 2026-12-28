# cfm_clear_guard.t: a site may not set or delete the challenge's cookies
# (modules/ngx_cfm/src/guard.rs, NATIVE-CLEARANCE.md, C5). Which lines those are:
# modules/cfm_clear/tests/setcookies.txt. Run by tests/test-nginx.sh.
#
# Cases:
#   1     each shared line through a proxied answer;
#   2     an answer as CFM has them: the site's other lines stay, in order, the edge's own
#         too, past a hundred of them, and the Lua's header filter sees what is left;
#   3     the challenge server's answers, an unknown one, and a location with it off;
#   4     an answer from nginx's cache;
#   5, 6  the log: one line for a host, no Host in it as it came, and 50 for a worker;
#   7     off everywhere: no filter; the status says so;
#   8, 9  -t: the variables it needs, a value it does not know;
#   10    a refused reload, then a new worker: the filter and what is said of it stay.
use Test::Nginx::Socket 'no_plan';
use Cwd 'abs_path';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();
workers(1);
master_on();    # the module's parts start in a worker
our $LINES = abs_path('../modules/cfm_clear/tests/setcookies.txt') || die "no setcookies.txt";

# $_[0]: the http block's own; $_[1]: the front server's
sub http {
    my ($main, $server) = @_;
    return qq{
    $main
    init_worker_by_lua_block {
        -- the site's answer: its Set-Cookie lines, from the test
        lines = {}
        -- the raw answer's Set-Cookie lines, or its other header `h`
        function ask(path, host, h)
            local s = ngx.socket.tcp()
            s:settimeout(4000)
            assert(s:connect("127.0.0.1", \$TEST_NGINX_RAND_PORT_1))
            assert(s:send("GET " .. path .. " HTTP/1.1\\r\\nHost: " .. (host or "a.test") .. "\\r\\nConnection: close\\r\\n\\r\\n"))
            local all = s:receive("*a") or ""
            s:close()
            local out = {}
            for k, v in all:gmatch("\\n([^\\r\\n:]+): ?([^\\r\\n]*)") do
                if k:lower() == (h or "set-cookie") then out[#out + 1] = v end
            end
            return out
        end
    }
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_2;
        location / { content_by_lua_block {
            -- raw: ngx.header would trim nothing, but a line may start with a blank
            ngx.header["Set-Cookie"] = lines
            ngx.header["Cache-Control"] = "max-age=60"
            ngx.say("site")
        } }
    }
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1;
        server_name _;
        set \$cfm_upstream "cfm_apache";
        set \$cfm_edge_sc "";
        $server
        location / {
            access_by_lua_block {
                local a = ngx.req.get_uri_args()
                if a.up then ngx.var.cfm_upstream = a.up end
                if a.sc then ngx.var.cfm_edge_sc = a.sc end
                if a.add then ngx.header["Set-Cookie"] = a.add end
            }
            header_filter_by_lua_block {
                local h = ngx.resp.get_headers(0)["set-cookie"]
                ngx.header["X-Lua-Saw"] = type(h) == "table" and #h or h and 1 or 0
            }
            proxy_ignore_headers Set-Cookie;
            proxy_pass http://127.0.0.1:\$TEST_NGINX_RAND_PORT_2;
        }
        location /off/ {
            cfm_clear_guard off;
            proxy_pass http://127.0.0.1:\$TEST_NGINX_RAND_PORT_2;
        }
    }
    };
}

run_tests();

__DATA__

=== TEST 1: the shared lines
--- http_config eval: ::http("", "cfm_clear_guard on;")
--- config eval
qq{
    location = /t { content_by_lua_block {
        local n = 0
        for l in io.lines("$::LINES") do
            if l:sub(1, 1) ~= "#" then
                local want, edge, line = l:gsub("\\\\t", "\\1"):gsub("\\\\n", "\\n"):match("^(%w+)\\t([^\\t]*)\\t(.*)\$")
                line = line:gsub("\\1", "\\t")
                lines = { "first=1", line, "last=1" }
                local got = ask("/?sc=" .. (edge == "-" and "" or ngx.escape_uri(edge)))
                if got[1] ~= "first=1" or got[#got] ~= "last=1" or #got ~= (want == "keep" and 3 or 2) then
                    ngx.say(l, ": ", table.concat(got, " | "))
                end
                n = n + 1
            end
        end
        ngx.say(n >= 40 and "all" or n)
    } }
}
--- request
GET /t
--- response_body
all
--- no_error_log
[error]
--- timeout: 20



=== TEST 2: the other lines stay, the edge's own too, and the Lua sees what is left
--- http_config eval: ::http("", "cfm_clear_guard on;")
--- config
    location = /t { content_by_lua_block {
        local new = "cfm_clearance=new; Path=/; HttpOnly"
        lines = { "PHPSESSID=1; path=/", "cfm_clearance=deleted; Max-Age=0", "x=deleted; Max-Age=0", "CFM_OK=" }
        local at = "/?add=" .. ngx.escape_uri(new) .. "&sc=" .. ngx.escape_uri("other=1\n" .. new)
        ngx.say(table.concat(ask(at), " | "))
        ngx.say(ask(at, nil, "x-lua-saw")[1])
        for i = 1, 150 do lines[i] = "c" .. i .. "=1" end
        lines[1], lines[149] = "cfm_chal=1", "cfm_clearance_p2083=1"
        local got = ask("/")
        ngx.say(#got, " ", got[1], " ", got[147], " ", got[148], " ", ask("/", nil, "x-lua-saw")[1])
        lines = { "cfm_ok=1" }
        ngx.say(#ask("/"), " ", ask("/", nil, "x-lua-saw")[1])
    } }
--- request
GET /t
--- response_body
cfm_clearance=new; Path=/; HttpOnly | PHPSESSID=1; path=/ | x=deleted; Max-Age=0
3
148 c2=1 c148=1 c150=1 148
0 0
--- no_error_log
[error]



=== TEST 3: only the site's answers, and only where it is on
--- http_config eval: ::http("", "cfm_clear_guard on;")
--- config
    location = /t { content_by_lua_block {
        lines = { "cfm_clearance=tok", "cfm_ok=1" }
        for _, up in ipairs({ "cfm_apache", "cfm_apache_static", "cfm_apache_micro", "cfm_own", "cfm_challenge",
            "cfm_challenge_resume", "cfm_block", "cfm_apache_", "CFM_APACHE", "" }) do
            ngx.say(up, " ", #ask("/?up=" .. up))
        end
        ngx.say("off ", #ask("/off/"))
    } }
--- request
GET /t
--- response_body
cfm_apache 0
cfm_apache_static 0
cfm_apache_micro 0
cfm_own 2
cfm_challenge 2
cfm_challenge_resume 2
cfm_block 2
cfm_apache_ 2
CFM_APACHE 2
 2
off 2
--- no_error_log
[error]



=== TEST 4: an answer out of nginx's cache
--- http_config eval: ::http("proxy_cache_path \$TEST_NGINX_SERVROOT/cache keys_zone=c:1m;", "cfm_clear_guard on; proxy_cache c; proxy_cache_key k; add_header X-Cache \$upstream_cache_status;")
--- config
    location = /t { content_by_lua_block {
        lines = { "a=1", "cfm_clearance=deleted" }
        for _ = 1, 2 do
            ngx.say(ask("/", nil, "x-cache")[1], " ", table.concat(ask("/"), " | "))
        end
    } }
--- request
GET /t
--- response_body
MISS a=1
HIT a=1
--- no_error_log
[error]



=== TEST 5: one line for a host in the log, and no Host as it came
--- http_config eval: ::http("", "cfm_clear_guard on;")
--- config
    location = /t { content_by_lua_block {
        lines = { "cfm_clearance=deleted" }
        for _, h in ipairs({ "a.test", "a.test", "b.test", "a.test", "c+d.test" }) do ask("/", h) end
        lines = { "a=1" }
        ask("/", "quiet.test")
        ngx.say("ok")
    } }
--- request
GET /t
--- response_body
ok
--- grep_error_log eval: qr/a site's Set-Cookie for cfm_clearance removed .*?\bhost=[^ ,]+/
--- grep_error_log_out eval
join "", map { "a site's Set-Cookie for cfm_clearance removed (it may not set or delete the challenge's cookies; a cookie-consent plugin that clears unknown cookies does) host=$_\n" } qw(a.test b.test c?d.test)
--- no_error_log
[error]
quiet.test



=== TEST 6: fifty lines for a worker, whatever the hosts
--- http_config eval: ::http("", "cfm_clear_guard on;")
--- config
    location = /t { content_by_lua_block {
        lines = { "cfm_ok=1" }
        local left = 0
        for i = 1, 80 do left = left + #ask("/", "h" .. i .. ".test") end
        local n = 0
        for l in io.lines(ngx.config.prefix() .. "logs/error.log") do
            if l:find("cfm_clear_guard: a site's", 1, true) then n = n + 1 end
        end
        ngx.say(left, " ", n)
    } }
--- request
GET /t
--- response_body
0 50
--- no_error_log
[error]



=== TEST 7: off everywhere: no filter, and the status says so
--- http_config eval: ::http("", "")
--- config
    location = /t { content_by_lua_block {
        lines = { "cfm_clearance=deleted" }
        local ffi = require "ffi"
        ffi.cdef "int cfm_native_status_v1(unsigned char *out, size_t cap);"
        local b = ffi.new("unsigned char[4096]")
        local st = ffi.string(b, ffi.C.cfm_native_status_v1(b, 4096))
        ngx.say(#ask("/"), " ", st:match('"clear":(%b{})'))
    } }
--- request
GET /t
--- response_body
1 {"guard":false}
--- error_log
cfm_clear_guard off everywhere: nothing installed
--- no_error_log
[error]
filter installed



=== TEST 8: -t without the variables it reads
--- http_config
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1; cfm_clear_guard on; }
--- config
--- must_die
--- error_log eval
qr/unknown "cfm_(upstream|edge_sc)" variable/
--- no_error_log
[alert]



=== TEST 9: -t with another value
--- http_config
    cfm_clear_guard maybe;
--- config
--- must_die
--- error_log
"cfm_clear_guard" directive must be on or off
--- no_error_log
[alert]



=== TEST 10: a refused reload, then a new worker
--- http_config eval: ::http("", "cfm_clear_guard on;")
--- config
    location = /pid { content_by_lua_block { ngx.print(ngx.worker.pid()) } }
    location = /t { content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int cfm_native_status_v1(unsigned char *out, size_t cap); int kill(int pid, int sig);"
        local conf = ngx.config.prefix() .. "conf/nginx.conf"
        local f = io.open(conf); local good = f:read("*a"); f:close()
        f = io.open(conf, "w"); f:write(good, "\nno_such_directive;\n"); f:close()
        local master = tonumber(io.open("/proc/self/stat"):read("*a"):match("^%d+ %b() %S (%d+)"))
        ffi.C.kill(master, 1)
        for _ = 1, 60 do
            ngx.sleep(0.05)
            if io.open(ngx.config.prefix() .. "logs/error.log"):read("*a"):find("no_such_directive", 1, true) then break end
        end
        f = io.open(conf, "w"); f:write(good); f:close()
        ngx.say("ok")
        ngx.eof()
        ngx.timer.at(0, function() ffi.C.kill(ngx.worker.pid(), 15) end)
    } }
    location = /after { content_by_lua_block {
        lines = { "cfm_clearance=deleted" }
        local ffi = require "ffi"
        pcall(ffi.cdef, "int cfm_native_status_v1(unsigned char *out, size_t cap);")
        local b = ffi.new("unsigned char[4096]")
        local st = ffi.string(b, ffi.C.cfm_native_status_v1(b, 4096))
        ngx.say(#ask("/"), " ", st:match('"clear":(%b{})'))
    } }
--- request eval
["GET /t", "GET /after"]
--- response_body eval
["ok\n", "0 {\"guard\":true}\n"]
--- wait: 1
