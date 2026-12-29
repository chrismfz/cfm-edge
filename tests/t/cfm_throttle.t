# cfm_throttle.t: ngx_cfm's cfm_throttle_v1 and its directive (modules/ngx_cfm/src/waf_rate.rs;
# how it counts: modules/cfm_waf/src/rate.rs). Run by tests/test-nginx.sh.
#
# Cases:
#   1     without `cfm_throttle on`, or with `off`, there is no store (-1), and the status says so;
#   2     what and who apart, the wait, a window that ends, calls it does not know;
#   3     the workers count together, and a reload keeps the counts;
#   4     its store and the WAF's are two;
#   5, 6  what the directive refuses.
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
            int cfm_throttle_v1(const unsigned char *what, size_t what_len, const unsigned char *who, size_t who_len,
                                uint32_t limit, uint32_t window_ms);
        ]]
        function ask(what, who, limit, window)
            return ffi.C.cfm_throttle_v1(what, what and #what or 0, who, who and #who or 0, limit, window)
        end
        function rate() return ffi.C.cfm_waf_rate_v1(0, "a", 1, "b", 1, 60000) end
        function reload()
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
            assert(ffi.C.kill(tonumber(f:read("*l")), 1) == 0)
            f:close()
        end
        function status()
            local b = ffi.new("unsigned char[4096]")
            return ffi.string(b, ffi.C.cfm_native_status_v1(b, 4096)):match('"throttle":(%b{})')
        end
    }
    # each worker once, when it starts
    init_worker_by_lua_block { ngx.timer.at(0, function() ask("worker", "", 100, 60000) end) }
_EOC_
our $On = $Lua . "    cfm_throttle on;\n";

run_tests();

__DATA__

=== TEST 1: off: no store
--- http_config eval: "$::Lua    cfm_throttle off;\n"
--- config
    location = /t { content_by_lua_block { ngx.say(ask("r", "192.0.2.1", 5, 1000), " ", status()) } }
--- request
GET /t
--- response_body
-1 {"lost":null}
--- no_error_log
[error]



=== TEST 2: a budget
--- http_config eval: $::On
--- config
    location = /t { content_by_lua_block {
        local a = {}
        for i = 1, 4 do a[i] = ask("r|a.test", "192.0.2.1", 3, 10000) end
        a[5], a[6], a[7] = ask("r|b.test", "192.0.2.1", 3, 10000), ask("r|a.test", "192.0.2.2", 3, 10000), ask("r|a.test", "", 3, 10000)
        a[8], a[9], a[10] = ask("r|a.test", nil, 3, 10000), ask("r", "x", 0, 10000), ask("s", "x", 1, 300)
        a[11] = ask("s", "x", 1, 300)
        ngx.sleep(0.6)
        a[12] = ask("s", "x", 1, 300)
        a[13], a[14], a[15] = ask("", "x", 1, 300), ask(nil, "x", 1, 300), ask("s", "x", 1, 0)
        ngx.say(table.concat(a, " "), " ", status())
    } }
--- request
GET /t
--- response_body
0 0 0 10 0 0 0 0 10 0 1 0 -2 -2 -2 {"lost":0}
--- no_error_log
[error]



=== TEST 3: two workers, one budget, and a reload keeps it
--- http_config eval: $::On
--- config
    location = /t { content_by_lua_block {
        ngx.sleep(1)
        local a = { ask("worker", "", 3, 60000) > 0, ask("worker", "", 3, 60000) > 0 }
        reload()
        ngx.sleep(1.5)
        local s = assert(ngx.socket.tcp())
        assert(s:connect("127.0.0.1", ngx.var.server_port))
        assert(s:send("GET /n HTTP/1.0\r\n\r\n"))
        a[3] = assert(s:receive("*a")):match("\r\n\r\n(.*)")
        s:close()
        ngx.say(tostring(a[1]), " ", tostring(a[2]), " ", a[3])
    } }
    location = /n { content_by_lua_block { ngx.print(tostring(ngx.worker.exiting()), " ", tostring(ask("worker", "", 3, 60000) > 0)) } }
--- request
GET /t
--- response_body
false true false true
--- timeout: 6
--- no_error_log
[error]



=== TEST 4: not the WAF's counts
--- http_config eval: "$::On    cfm_waf_rules \$TEST_NGINX_HTML_DIR/rules.json;\n"
--- config
    location = /t { content_by_lua_block { ngx.say(rate(), ask("a", "b", 1, 60000), rate(), ask("a", "b", 1, 60000) > 0 and "over" or "under") } }
--- user_files
>>> rules.json
{"version": 1, "rules": []}
--- request
GET /t
--- response_body
102over
--- no_error_log
[error]



=== TEST 5: on or off
--- http_config
    cfm_throttle 5m;
--- config
--- must_die
--- error_log
"cfm_throttle" directive takes on or off



=== TEST 6: twice
--- http_config
    cfm_throttle on;
    cfm_throttle on;
--- config
--- must_die
--- error_log
"cfm_throttle" directive is duplicate
