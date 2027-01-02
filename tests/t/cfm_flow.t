# ngx_cfm (modules/ngx_cfm/src/flow.rs): cfm_flow static @writes (NATIVE-FLOW.md, step 1):
#   1     without the directive no handler, and the status says so;
#   2-4   what it refuses at -t;
#   5, 6  a plain file: served, no Lua of the access phase runs; $cfm_cache_skip stays shut without a policy;
#   7     what is no read, and a replay (cfm_rt), leave for the named location, where the Lua runs, with their body;
#   8     a ban: refused only through a trusted proxy, with what CFM's own refusal has;
#   9, 10 the counts; the log says each ban once;
#   11, 12 a ban that is only to be logged refuses nobody;
#   13    the cache: its policy opens the gate, with the version, and only for that host; a panel's host not;
#   14    a client that leaves while its POST is read;
#   15    `deny` in the location counts still; another location is not touched; nor one inside it.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use FindBin;
use Digest::SHA qw(sha256 sha256_hex);

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

sub seal { my ($b) = @_; substr($b, 16, 8) = pack("Q<", length $b); substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b }
# banned addresses of one kind (IPv4), and a /64: kinds and layout as cfm_tables.t's ban()
sub ban { my ($mode, @ip) = @_;
    my $t = "CFMTAB01" . pack("V V Q< Q< Q<", 512, 0, 0, 1, 1700000000);
    $t .= "\0" x (72 - length $t) . pack("C C x6 Q< V x12", 1, $mode, 1700000000, scalar @ip);
    $t .= "\0" x (512 - length $t) . join("", map { pack("V V", $_, 0) } sort { $a <=> $b } map { unpack("N", pack("C4", split /\./, $_)) } @ip);
    seal($t) }
sub policy { my ($rows) = @_; my $about = "1 1700000000"; "CFMCACHE1 $about " . sha256_hex("$about\n$rows") . "\n$rows" }

our $VARS = q{
    set $cfm_upstream "cfm_apache"; set $cfm_cache_skip "1"; set $cfm_cache_gen "0";
    set_real_ip_from 127.0.0.1; real_ip_header X-Client;
    access_by_lua_block { ngx.header["X-Lua"] = "ran" }
};
our $LOC = $VARS . q{
    location ~ \.css$ {
        cfm_flow static @writes;
        set $cfm_upstream "cfm_apache_static";
        add_header X-Vars "$cfm_upstream $cfm_cache_skip $cfm_cache_gen" always;
        proxy_pass http://127.0.0.1:$TEST_NGINX_SERVER_PORT/origin?$request_method;
    }
    location @writes {
        set $cfm_upstream "cfm_apache";
        content_by_lua_block { ngx.req.read_body() ngx.say("writes ", ngx.req.get_method(), " ", ngx.var.uri, " ", ngx.var.cfm_upstream, " ", ngx.req.get_body_data() or "-") }
    }
    location = /origin { access_by_lua_block { return } content_by_lua_block { ngx.say("origin ", ngx.var.args) } }
    location = /log { access_by_lua_block { return } content_by_lua_block {
        for l in io.lines(ngx.config.prefix() .. "logs/error.log") do
            local m = l:match("%[cfm%] .-s%)")
            if m then ngx.say(m) end
        end
    } }
    location = /status { access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int cfm_native_status_v1(unsigned char *out, size_t cap);"
        local b = ffi.new("unsigned char[8192]")
        ngx.say((ffi.string(b, ffi.C.cfm_native_status_v1(b, 8192)):match('"flow":(%b{})')))
    } }
};

run_tests();

__DATA__

=== TEST 1: without it
--- config eval: $main::LOC =~ s/cfm_flow static \@writes;//r
--- request
GET /status
--- response_body
{"static":false}



=== TEST 2: something else than "static"
--- config
    location / { cfm_flow all @w; }
--- must_die
--- error_log
"cfm_flow" directive takes "static" and a named location, "front" and a variable, "panel" with a port and a variable, "solved" and a port, or "off"



=== TEST 3: no named location
--- config
    location / { cfm_flow static /w; }
--- must_die
--- error_log
"cfm_flow" directive takes "static" and a named location, "front" and a variable, "panel" with a port and a variable, "solved" and a port, or "off"



=== TEST 4: a configuration without CFM's variables
--- config
    location /x { cfm_flow static @w; }
--- must_die
--- error_log
unknown "cfm_upstream" variable



=== TEST 5: a file
--- config eval: $main::LOC
--- request eval
["GET /a.css", "OPTIONS /a.css?x=1&cfm_rt=", "GET /a.css?xcfm_rt=1"]
--- response_body eval
["origin GET\n", "origin OPTIONS\n", "origin GET\n"]
--- response_headers eval
[("X-Vars: cfm_apache_static 1 0\n!X-Lua") x 3]



=== TEST 6: HEAD
--- config eval: $main::LOC
--- request
HEAD /a.css
--- response_headers
X-Vars: cfm_apache_static 1 0
!X-Lua



=== TEST 7: no read
--- config eval: $main::LOC
--- request eval
["POST /a.css\na=1", "PUT /a.css\nb", "DELETE /a.css", "PROPFIND /a.css", "GET /a.css?cfm_rt=abc", "GET /status"]
--- response_body eval
["writes POST /a.css cfm_apache a=1\n", "writes PUT /a.css cfm_apache b\n", "writes DELETE /a.css cfm_apache -\n",
 "writes PROPFIND /a.css cfm_apache -\n", "writes GET /a.css cfm_apache -\n",
 qq({"static":true,"refused":0,"would_refuse":0,"writes":5,"failed":0}\n)]
--- response_headers eval
[("X-Lua: ran") x 5, "!X-Lua"]



=== TEST 8: a banned client
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- config eval: $main::LOC
--- user_files eval
[["t.bin", main::ban(2, "203.0.113.9", "127.0.0.1")]]
--- request eval
["GET /a.css", "POST /a.css\nx", "GET /a.css", "GET /a.css"]
--- more_headers eval
["X-Client: 203.0.113.9", "X-Client: 203.0.113.9", "X-Client: 203.0.113.8", "X-Nothing: 1"]
--- error_code eval
[403, 403, 200, 200]
--- response_headers eval
["!X-Lua\nX-Vars: cfm_block 1 0\nX-CFM-Action: block\nX-CFM-Edge-Ban: 1\nCache-Control: private, no-store",
 "!X-Lua\nX-Vars: cfm_block 1 0\nX-CFM-Action: block\nX-CFM-Edge-Ban: 1\nCache-Control: private, no-store",
 "X-Vars: cfm_apache_static 1 0\n!X-CFM-Action\n!X-Lua", "X-Vars: cfm_apache_static 1 0\n!X-CFM-Action\n!X-Lua"]



=== TEST 9: its line, and the counts
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- config eval: $main::LOC
--- user_files eval
[["t.bin", main::ban(2, "203.0.113.9", "203.0.113.10")]]
--- request eval
["GET /a.css", "GET /a.css", "GET /a.css", "GET /status"]
--- more_headers eval
["X-Client: 203.0.113.9", "X-Client: 203.0.113.9", "X-Client: 203.0.113.10", ""]
--- error_code eval
[403, 403, 403, 200]
--- response_body_like eval
["403", "403", "403", qr/^\{"static":true,"refused":3,"would_refuse":0,"writes":0,"failed":0\}$/]



=== TEST 10: the log has each ban once
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- config eval: $main::LOC
--- user_files eval
[["t.bin", main::ban(2, "203.0.113.9", "203.0.113.10")]]
--- request eval
["GET /a.css", "GET /a.css", "GET /a.css", "GET /a.css", "GET /log"]
--- more_headers eval
["X-Client: 203.0.113.9", "X-Client: 203.0.113.9", "X-Client: 203.0.113.10", "X-Client: 203.0.113.9", ""]
--- error_code eval
[403, 403, 403, 403, 200]
--- response_body_like eval
["403", "403", "403", "403", qr/^\Q[cfm] block edge_ban ip=203.0.113.9 (one line per ban per 60s)\E\n\Q[cfm] block edge_ban ip=203.0.113.10 (one line per ban per 60s)\E\n$/]



=== TEST 11: only to be logged
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- config eval: $main::LOC
--- user_files eval
[["t.bin", main::ban(1, "203.0.113.9")]]
--- request eval
["GET /a.css", "GET /status", "GET /a.css"]
--- more_headers eval
["X-Client: 203.0.113.9", "", "X-Client: 203.0.113.7"]
--- response_body eval
["origin GET\n", qq({"static":true,"refused":0,"would_refuse":1,"writes":0,"failed":0}\n), "origin GET\n"]


=== TEST 12: its line
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- config eval: $main::LOC
--- user_files eval
[["t.bin", main::ban(1, "203.0.113.9")]]
--- request
GET /a.css
--- more_headers
X-Client: 203.0.113.9
--- response_body
origin GET
--- error_log
[cfm] would_block edge_ban ip=203.0.113.9 (one line



=== TEST 13: the cache
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/p.policy;
--- config eval: $main::LOC
--- user_files eval
[["p.policy", main::policy("h a.test 7 1 - 0\np 9 /b/*\nh b.test 8 0 60 0\nh *.c.test 5 1 - 0\nend 3\n")]]
--- request eval
[("GET /a.css") x 4, "GET /b/a.css"]
--- more_headers eval
["Host: a.test", "Host: b.test", "Host: cpanel.c.test", "Host: d.test", "Host: A.test:80"]
--- response_headers eval
["X-Vars: cfm_apache_static 0 7\n!X-Lua", "X-Vars: cfm_apache_static 1 0", "X-Vars: cfm_apache_static 1 0", "X-Vars: cfm_apache_static 1 0",
 "X-Vars: cfm_apache_static 0 9"]



=== TEST 14: a client that leaves (CfmEdge fails the case if a worker dies)
--- config eval: $main::LOC
--- raw_request eval
"POST /a.css HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100\r\n\r\nabc"
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 0.3
--- error_log
client prematurely closed connection



=== TEST 15: other access handlers, other locations
--- config eval
$main::VARS . q{
    location /p { cfm_flow static @w; deny all; proxy_pass http://127.0.0.1:$TEST_NGINX_SERVER_PORT/o; }
    location /q { cfm_flow static @w; proxy_pass http://127.0.0.1:$TEST_NGINX_SERVER_PORT/o; location /q/in { proxy_pass http://127.0.0.1:$TEST_NGINX_SERVER_PORT/o; } }
    location /o { access_by_lua_block { return } echo_o; }
    location @w { return 200 "w"; }
} =~ s/echo_o;/return 200 "o";/r
--- request eval
["GET /p", "GET /q", "GET /q/in"]
--- error_code eval
[403, 200, 200]
--- response_headers eval
["!X-Lua", "!X-Lua", "X-Lua: ran"]
