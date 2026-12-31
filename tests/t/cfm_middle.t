# ngx_cfm (modules/ngx_cfm/src/middle.rs): cfm_middle (NATIVE-FLOW.md, step 5.3). What an end is made of, and that CFM's real cfm.lua comes to the same, are
# modules/cfm_flow's tests and tests/cfm-conf.sh's ("cfm-edge would have sent each request where cfm.lua did").
#   1-2   what the directive refuses at -t;
#   3     which requests are compared at all;
#   4     the same end, and each kind of another;
#   5     what cfm-edge finds out itself: the location's challenge; a page that is kept, by ngx.exec;
#   6     the line in the error log;
#   7-8   nothing is said of a server without $cfm_middle, of a line that nginx cannot read, or of a body that never came whole;
#   9     a site that sends a 103 before its answer, which has nginx drop the headers.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(1);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');

our $HTTP = q{
    # (this machine's own address would pass unchecked)
    set_real_ip_from 127.0.0.1;
    real_ip_header CF-Connecting-IP;
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[ int cfm_native_status_v1(unsigned char *out, size_t cap); ]]
        function status()
            local b = ffi.new("unsigned char[8192]")
            local st = require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 8192))).flow
            return ("%s %s/%s/%s/%s"):format(tostring(st.middle), st.middle_same, st.middle_differ, st.middle_fact, st.middle_short)
        end
        -- what cfm.lua does: it says what it learnt, and how it ends
        function lua(words, action, up)
            local m = ngx.var.cfm_middle
            if m ~= "" then ngx.var.cfm_middle = m .. " " .. words end
            ngx.header["X-CFM-Action"] = action
            ngx.var.cfm_upstream = up or "cfm_apache"
        end
    }
    map $http_front $front { default on; compare compare; off off; }
    map $http_middle $middle { default compare; off off; }
    cfm_middle $middle;
};
our $SERVER = q{
    set $cfm_flow ""; set $cfm_middle ""; set $cfm_upstream ""; set $cfm_pass ""; set $cfm_lua_ms ""; set $cfm_micro_why ""; set $cfm_force_challenge "";
    set $cfm_origin_ka_conf ""; set $cfm_ws_upgrade "";
    cfm_flow front $front;
    location = /status { cfm_flow off; content_by_lua_block { ngx.say(status()) } }
    location / { access_by_lua_block { lua("c=n w=cl s=0 d=0 q=aaa", "allow") } content_by_lua_block { ngx.say(ngx.var.cfm_middle == "" and "not" or "compared") } }
};

run_tests();

__DATA__

=== TEST 1: no variable
--- http_config
    cfm_middle compare;
--- config
--- must_die
--- error_log
"cfm_middle" directive takes a variable



=== TEST 2: twice
--- http_config
    map $host $a { default off; }
    cfm_middle $a;
    cfm_middle $a;
--- config
    set $cfm_middle "";
--- must_die
--- error_log
"cfm_middle" directive is duplicate



=== TEST 3: which are compared
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- request eval
["GET /", "GET /", "GET /", "GET /", "GET /status"]
--- more_headers eval
[map { "CF-Connecting-IP: 203.0.113.9\n$_" } "", "Middle: off", "Front: compare", "Front: off", ""]
--- response_body eval
["compared\n", "not\n", "not\n", "not\n", "true 1/0/0/0\n"]
--- no_error_log
middle_differ



=== TEST 4: each kind
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /same { access_by_lua_block { lua("p c=n w=cl s=0 d=0 q=aba", "block", "cfm_block") ngx.exit(403) } }
    location = /end { access_by_lua_block { lua("p c=n w=cl s=0 d=0 q=aba", "allow") } return 200; content_by_lua_block { ngx.say("x") } }
    location = /code { access_by_lua_block { lua("p c=n w=cl s=0 d=0 q=aba", "block", "cfm_block") } content_by_lua_block { ngx.say("x") } }
    location = /short { access_by_lua_block { lua("p c=n w=cl", "allow") } content_by_lua_block { ngx.say("x") } }
    location = /words { access_by_lua_block { lua("p c=n w=what", "allow") } content_by_lua_block { ngx.say("x") } }
} =~ s/ return 200;//r
--- more_headers
CF-Connecting-IP: 203.0.113.9
--- request eval
["GET /same", "GET /status", "GET /end", "GET /status", "GET /code", "GET /status", "GET /short", "GET /status", "GET /words", "GET /status"]
--- error_code eval
[403, 200, 200, 200, 200, 200, 200, 200, 200, 200]
--- response_body_like eval
["403", "true 1/0/0/0", "x", "true 1/1/0/0", "x", "true 1/2/0/0", "x", "true 1/2/0/1", "x", "true 1/2/1/1"]



=== TEST 5: by itself, and after ngx.exec
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /forced { set $cfm_force_challenge 1; access_by_lua_block { lua("p c=n w=cl s=0", "challenge_forced", "cfm_challenge") } content_by_lua_block { ngx.say("x") } }
    location = /page { access_by_lua_block { lua("p c=n w=cl s=0 d=0 q=aaa", "allow") ngx.exec("@page") } }
    location @page { cfm_flow off; set $cfm_upstream cfm_apache_micro; content_by_lua_block { ngx.say("kept") } }
}
--- more_headers
CF-Connecting-IP: 203.0.113.9
--- request eval
["GET /forced", "GET /page", "GET /status"]
--- response_body eval
["x\n", "kept\n", "true 2/0/0/0\n"]
--- no_error_log
middle_differ



=== TEST 6: its line
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /end { access_by_lua_block { lua("p c=n w=cl s=0 d=0 q=aba", "allow") } content_by_lua_block { ngx.say("x") } }
}
--- more_headers
CF-Connecting-IP: 203.0.113.9
--- request
GET /end
--- response_body
x
--- error_log
[cfm] middle_differ End("block", "cfm_block") by=[e F0 f0 p c=n w=cl s=0 d=0 q=aba] was=[allow cfm_apache 200]



=== TEST 7: a server without the variable, and a line that cannot be read
--- http_config eval
$main::HTTP . q{
    # (another server has it, as CFM's config does)
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2; server_name other; set $cfm_middle ""; }
}
--- config
    location / { return 200 "x\n"; }
--- raw_requests eval
["GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "GET\r\n\r\n"]
--- error_code eval
[200, 400]
--- no_error_log
uninitialized
middle_differ



=== TEST 8: a body in chunks that cannot be read, and no difference
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /body { access_by_lua_block { ngx.var.cfm_middle = ngx.var.cfm_middle .. " p c=n" ngx.var.cfm_upstream = "cfm_apache" ngx.req.read_body() lua("w=cl s=0 d=0 q=aaa", "allow") } content_by_lua_block { ngx.say("x") } }
}
--- raw_requests eval
["POST /body HTTP/1.1\r\nHost: a\r\nCF-Connecting-IP: 203.0.113.9\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
 "GET /status HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"]
--- error_code eval
[400, 200]
--- response_body_like eval
["400", "true 0/0/0/0"]
--- no_error_log
middle_differ



=== TEST 9: a site's 103
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /early { access_by_lua_block { lua("p c=n w=cl s=0 d=0 q=aaa", "allow") } proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; }
}
--- tcp_listen: $TEST_NGINX_RAND_PORT_1
--- tcp_reply eval
"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nx\n"
--- more_headers
CF-Connecting-IP: 203.0.113.9
--- request eval
["GET /early"]
--- response_body eval
["x\n"]
--- no_error_log
middle_differ
