# cfm_waf_rate.t: ngx_cfm's cfm_waf_rate_v1, the counts of the native WAF's rules
# (modules/ngx_cfm/src/waf_rate.rs; how it counts: modules/cfm_waf/src/rate.rs, whose
# tests have the floods and the clock). Run by tests/test-nginx.sh.
#
# Cases:
#   1     without cfm_waf_rules there is no store (-1);
#   2     a rule, a kind and a client apart, a window that ends, calls it does not
#         know, and the native status says how many counts were lost;
#   3     the workers count together, a rules file that loads nothing or not;
#   4     a reload keeps the counts.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(2);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $Lua = <<'_EOC_';
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            int kill(int pid, int sig);
            int cfm_native_status_v1(unsigned char *out, size_t cap);
            int cfm_waf_rate_v1(uint32_t rule, const unsigned char *kind, size_t kind_len,
                                const unsigned char *client, size_t client_len, uint32_t window_ms);
        ]]
        function rate(rule, kind, client, window)
            return ffi.C.cfm_waf_rate_v1(rule, kind, kind and #kind or 0, client, client and #client or 0, window)
        end
        function reload()
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
            assert(ffi.C.kill(tonumber(f:read("*l")), 1) == 0)
            f:close()
        end
        function status()
            local b = ffi.new("unsigned char[4096]")
            return ffi.string(b, ffi.C.cfm_native_status_v1(b, 4096)):match('"waf":%b{}') or "no waf"
        end
    }
    # each worker once, when it starts
    init_worker_by_lua_block { ngx.timer.at(0, function() rate(1, "worker", "w", 60000) end) }
_EOC_
our $On = $Lua . "    cfm_waf_rules \$TEST_NGINX_HTML_DIR/rules.json;\n";

run_tests();

__DATA__

=== TEST 1: no cfm_waf_rules: no store
--- http_config eval: $::Lua
--- config
    location = /t { content_by_lua_block { ngx.say(rate(501, "A", "192.0.2.1", 1000), " ", status()) } }
--- request
GET /t
--- response_body
-1 no waf
--- no_error_log
[error]



=== TEST 2: what counts together
--- http_config eval: $::On
--- config
    location = /t { content_by_lua_block {
        local a = {}
        for i, c in ipairs{ { 501, "A", "192.0.2.1", 60000 }, { 501, "A", "192.0.2.1", 60000 }, { 501, "B", "192.0.2.1", 60000 },
                            { 512, "A", "192.0.2.1", 60000 }, { 501, "A", "192.0.2.2", 60000 }, { 501, "", "A192.0.2.1", 60000 },
                            { 501, "A", "192.0.2.1", 60000 }, { 501, "A", "a", 0 }, { 501, "A", "", 1000 }, { 501, nil, "a", 1000 } } do
            a[i] = rate(c[1], c[2], c[3], c[4])
        end
        rate(501, "A", "short", 300)
        a[#a + 1] = rate(501, "A", "short", 300)
        ngx.sleep(0.6)
        a[#a + 1] = rate(501, "A", "short", 300)
        ngx.say(table.concat(a, " "), " ", status())
    } }
--- user_files
>>> rules.json
{"version": 1, "rules": []}
--- request
GET /t
--- response_body
1 2 1 1 1 1 3 -2 -2 -2 2 1 "waf":{"rate_lost":0}
--- no_error_log
[error]



=== TEST 3: two workers, one count
--- http_config eval: $::On
--- config
    location = /t { content_by_lua_block { ngx.sleep(1) ngx.say(rate(1, "worker", "w", 60000)) } }
--- user_files
>>> rules.json
not a rules file
--- request
GET /t
--- response_body
3
--- no_error_log
[error]



=== TEST 4: a reload keeps them
--- http_config eval: $::On
--- config
    location = /t { content_by_lua_block {
        local a = { rate(501, "A", "192.0.2.1", 60000) }
        reload()
        ngx.sleep(1.5)
        a[2] = ngx.worker.exiting()
        -- a new worker's answer
        local s = assert(ngx.socket.tcp())
        assert(s:connect("127.0.0.1", ngx.var.server_port))
        assert(s:send("GET /n HTTP/1.0\r\n\r\n"))
        a[3] = assert(s:receive("*a")):match("\r\n\r\n(.*)")
        s:close()
        ngx.say(a[1], " ", tostring(a[2]), " ", a[3])
    } }
    location = /n { content_by_lua_block { ngx.print(tostring(ngx.worker.exiting()), " ", rate(501, "A", "192.0.2.1", 60000), " ", rate(1, "worker", "w", 60000)) } }
--- user_files
>>> rules.json
{"version": 1, "rules": []}
--- request
GET /t
--- response_body
1 true false 2 5
--- timeout: 6
--- no_error_log
[error]
