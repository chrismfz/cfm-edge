# ngx_cfm's cfm_stats (cfm_stats.t) with two workers:
#   1     one that is held up this moment is told by the other, with what it had;
#   2     one that comes after a configuration was refused counts TLS as the others do.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(2);
worker_connections(256);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();
our $TOKEN = "0123456789abcdef0123456789abcdef";

run_tests();

__DATA__

=== TEST 1: a worker that is held up: late for as long as it is, and its requests are still told
--- http_config eval
qq{
    cfm_ask $ENV{TEST_NGINX_HTML_DIR}/d.sock token=$ENV{TEST_NGINX_HTML_DIR}/token.lua;
    init_by_lua_block { T = "$main::TOKEN" ffi = require "ffi" ffi.cdef "unsigned int sleep(unsigned int);" }
}
--- config eval
q{ location = /stats { cfm_stats; } location = /pid { content_by_lua_block { ngx.print(ngx.worker.pid()) } }
   location = /nap { content_by_lua_block { ngx.sleep(12) } } location = /hold { content_by_lua_block { ffi.C.sleep(7) } }
   location /t { content_by_lua_block {
    local function open() local s = ngx.socket.tcp() s:settimeout(1500) assert(s:connect("127.0.0.1", ngx.var.server_port)) return s end
    local function get(s, path)
        if not s:send("GET " .. path .. " HTTP/1.1\r\nHost: x\r\nX-CFM-Token: " .. T .. "\r\n\r\n") then return end
        local n, line
        repeat line = s:receive() if not line then return end n = line:match("^Content%-Length: (%d+)") or line:match("^Transfer") and "chunk" or n until line == ""
        if n == "chunk" then local b = s:receive(tonumber(s:receive(), 16)) s:receive() s:receive() s:receive() return b end
        return s:receive(tonumber(n))
    end
    -- connections to this worker and to the other
    local me, mine, other = ngx.worker.pid(), nil, {}
    for _ = 1, 400 do
        if mine and #other == 2 then break end
        local s = open()
        local pid = tonumber(get(s, "/pid"))
        if pid == me and not mine then mine = s
        elseif pid ~= me and #other < 2 then other[#other + 1] = s; other.pid = pid
        else s:close() end
    end
    if not mine or #other < 2 then return ngx.say("one worker took every connection") end
    other[1]:send("GET /nap HTTP/1.1\r\nHost: x\r\n\r\n")
    get(mine, "/stats?doing") ngx.sleep(2.5)
    other[2]:send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")
    ngx.sleep(5.5)
    local st = require("cjson").decode(get(mine, "/stats?doing"))
    for _, w in ipairs(st.workers) do
        ngx.say(w.pid == me and "this" or w.pid == other.pid and "the other", " late: ", w.late_ms >= 2000, " leaving: ", tostring(w.leaving), " told: ", tostring(w.told))
    end
    local naps = 0
    for _, d in ipairs(st.doing) do if d.path == "/nap" then naps = naps + 1 end end
    ngx.say("naps: ", naps)
   } } }
--- user_files eval
">>> token.lua
return \"$main::TOKEN\"
"
--- request
GET /t
--- timeout: 20
--- response_body_like eval
qr/^(this late: false leaving: false told: true\nthe other late: true|the other late: true leaving: false told: true\nthis late: false) leaving: false told: true\nnaps: 1\n$/



=== TEST 2: a configuration that is refused, then a worker that dies: the next one counts
--- http_config eval
qq{
    cfm_ask $ENV{TEST_NGINX_HTML_DIR}/d.sock token=$ENV{TEST_NGINX_HTML_DIR}/token.lua;
    init_by_lua_block { T = "$main::TOKEN" ffi = require "ffi" ffi.cdef "int kill(int pid, int sig);" }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl; ssl_certificate $ENV{TEST_NGINX_CERT_DIR}/default.crt; ssl_certificate_key $ENV{TEST_NGINX_CERT_DIR}/default.key;
             location / { return 200; } }
}
--- config eval
q{ location = /stats { cfm_stats; }
   location /t { content_by_lua_block {
    local function stats()
        local s = ngx.socket.tcp() assert(s:connect("127.0.0.1", ngx.var.server_port))
        s:send("GET /stats HTTP/1.1\r\nHost: x\r\nX-CFM-Token: " .. T .. "\r\nConnection: close\r\n\r\n")
        local a = s:receive("*a") s:close()
        return require("cjson").decode(a:match("\r\n\r\n(.*)"))
    end
    local P, prefix = $TEST_NGINX_RAND_PORT_1, ngx.config.prefix()
    local function read(f) local h = assert(io.open(f)) local b = h:read("*a") h:close() return b end
    local function write(f, b) local h = assert(io.open(f, "w")) h:write(b) h:close() end
    local me, conf = ngx.worker.pid(), prefix .. "conf/nginx.conf"
    local good = read(conf)
    -- (in the http block, before the directive: what is read of the configuration had begun)
    write(conf, (good:gsub("http%s+%S", "%0\n no_such_directive;", 1)))
    ffi.C.kill(tonumber(read(prefix .. "logs/nginx.pid")), 1) ngx.sleep(0.7)
    write(conf, good)
    local function other() for _, w in ipairs(stats().workers) do if w.pid ~= me then return w.pid end end end
    local old = other()
    ffi.C.kill(old, 15)
    for _ = 1, 50 do ngx.sleep(0.1) local new = other() if new and new ~= old then old = nil break end end
    ngx.say(old and "no new worker" or "a new worker")
    for _ = 1, 60 do
        local s = ngx.socket.tcp() assert(s:connect("127.0.0.1", P)) assert(s:sslhandshake(false, nil, false)) s:close()
    end
    ngx.sleep(0.5)
    local t = stats().tls
    ngx.say(tostring(t.counted), " ", t.idle)
   } } }
--- user_files eval
">>> token.lua
return \"$main::TOKEN\"
"
--- request
GET /t
--- timeout: 20
--- response_body
a new worker
true 60
