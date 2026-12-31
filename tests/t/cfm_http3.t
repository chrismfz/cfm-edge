# ngx_cfm (modules/ngx_cfm/src/http3.rs): cfm_http3 and cfm_alt_svc, which sites offer HTTP/3 (NATIVE-FLOW.md, "Step 6"):
#   - off, and without a list, no header; each process says whether the filter is there;
#   - a host on the list, one below a "*.", and one that is not; by Host, not by server_name;
#   - whatever answers says it: a file, a redirect, an error, the site; once, in the place of the site's own;
#   - a list that comes, changes, goes and is damaged; the spare;
#   - on a kept connection each request is asked for its own host, over HTTP/2 too;
#   - a location that says off; the directives refuse what they cannot use.
# How a file and a name are read is cfm_cache's tests (modules/cfm_cache/tests/hosts.rs).
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use Digest::SHA qw(sha256_hex);

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

sub file { my ($seq, $rows) = @_; my $about = "$seq 1700000000"; "CFMHTTP31 $about " . sha256_hex("$about\n$rows") . "\n$rows" }
our $ONE = file(1, "h a.test\nh *.b.test\nend 2\n");
our $NONE = file(2, "end 0\n");
our $OTHER = file(3, "h c.test\nend 1\n");

our $ON = q{
    cfm_http3 $TEST_NGINX_HTML_DIR/p interval=100ms;
    cfm_alt_svc on;
    init_by_lua_block {
        package.preload["x"] = function()
            local ffi = require "ffi"
            ffi.cdef "int chmod(const char *path, unsigned int mode); int cfm_native_status_v1(unsigned char *out, size_t cap);"
            local M = { dir = ngx.config.prefix() .. "html/" }
            function M.status()
                local b = ffi.new("unsigned char[4096]")
                return require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 4096))).http3
            end
            -- the list the worker has, by its number; nil: none (a null is no nil)
            function M.has()
                local l = M.status().loaded
                return l ~= ngx.null and l ~= nil and l.seq or nil
            end
            function M.put(from, to)
                assert(ffi.C.chmod(M.dir .. from, 420) == 0)
                assert(os.rename(M.dir .. from, M.dir .. (to or "p")))
            end
            function M.wait(f)
                for _ = 1, 100 do if f() then return true end; ngx.sleep(0.05) end
                return false
            end
            -- the header as a client gets it, for one host on a connection of its own
            function M.says(host, path)
                local s = ngx.socket.tcp()
                assert(s:connect("127.0.0.1", tonumber(ngx.var.server_port)))
                s:send("GET " .. (path or "/ok") .. " HTTP/1.1\r\nHost: " .. host .. "\r\nConnection: close\r\n\r\n")
                local all = {}
                for v in (s:receive("*a") or ""):match("^(.-\r\n)\r\n"):gmatch("\r\n[Aa]lt%-[Ss]vc: ([^\r]*)") do all[#all + 1] = v end
                s:close()
                return table.concat(all, " | ")
            end
            function M.all(...)
                for _, h in ipairs { ... } do ngx.say(h, " [", M.says(h), "]") end
            end
            return M
        end
    }
};
our $OK = 'location = /ok { return 200 "ok\n"; }';
sub t { my ($lua) = @_; "location = /t { content_by_lua_block { local x = require 'x'\n $lua } }\n$::OK" }
sub p { [map { [$_->[0], $_->[1]] } @_] }

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("request", "GET /t") unless defined $b->request || defined $b->raw_requests;
    $b->set_value("config", "") unless defined $b->config;
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: neither directive: no header, and the process says that there is no filter
--- config eval: $::OK
--- request
GET /ok
--- more_headers
Host: a.test
--- response_headers
!Alt-Svc
--- log_level: info
--- error_log
ngx_cfm: cfm_alt_svc off everywhere: no header filter



=== TEST 2: the list alone says nothing
--- http_config eval: $::ON =~ s/cfm_alt_svc on;//r
--- user_files eval: ::p(["one", $::ONE])
--- config eval
::t(q{ x.put("one"); ngx.say(x.wait(x.has)); x.all("a.test"); ngx.say(x.status().state, " ", tostring(x.status().alt_svc)) })
--- response_body
true
a.test []
on false



=== TEST 3: on without a list: no header, and it is told
--- http_config: cfm_alt_svc on;
--- config eval: $::OK
--- request
GET /ok
--- more_headers
Host: a.test
--- response_headers
!Alt-Svc
--- log_level: info
--- error_log
ngx_cfm: cfm_alt_svc on: header filter installed



=== TEST 4: no file yet, then one, another, none in it; a damaged one changes nothing
--- http_config eval: $::ON
--- user_files eval
::p(["one", $::ONE], ["other", $::OTHER], ["none", $::NONE], ["bad", $::ONE =~ s/a\.test/z.test/r])
--- config eval
::t(q{
    x.all("a.test")
    local function put(f, seq) x.put(f); ngx.say(f, " ", x.wait(function() return x.has() == seq end)) end
    put("one", 1)
    x.all("a.test", "A.TEST", "a.test.", "a.test:1984", "x.b.test", "x.y.b.test", "b.test", "xa.test", "www.a.test", "c.test", "[::1]")
    put("other", 3)
    x.all("a.test", "c.test")
    x.put("bad"); ngx.say("bad ", x.wait(function() return x.status().trouble ~= ngx.null end))
    x.all("z.test", "c.test")
    put("none", 2)
    x.all("a.test", "c.test")
})
--- response_body
a.test []
one true
a.test [h3=":443"; ma=300]
A.TEST [h3=":443"; ma=300]
a.test. [h3=":443"; ma=300]
a.test:1984 [h3=":443"; ma=300]
x.b.test [h3=":443"; ma=300]
x.y.b.test [h3=":443"; ma=300]
b.test []
xa.test []
www.a.test []
c.test []
[::1] []
other true
a.test []
c.test [h3=":443"; ma=300]
bad true
z.test []
c.test [h3=":443"; ma=300]
none true
a.test []
c.test []



=== TEST 5: whatever answers: a file, a redirect, an error, an answer of the Lua's, the site with one of its own
--- http_config eval
$::ON . q{
    proxy_cache_path $TEST_NGINX_HTML_DIR/cache keys_zone=kept:1m;
    server {
        listen $TEST_NGINX_RAND_PORT_1;
        location / { add_header alt-svc 'h2="evil.test:1"'; add_header Alt-Svc clear; return 200 "site\n"; }
    }
}
--- user_files eval
::p(["one", $::ONE], ["f.txt", "file\n"])
--- config eval
::t(q{
    x.put("one"); x.wait(x.has)
    for _, path in ipairs { "/f.txt", "/moved", "/gone", "/lua", "/many", "/kept", "/kept", "/site", "/site2", "/bad\1" } do
        ngx.say((path:gsub("%c", "")), " [", x.says("a.test", path), "] [", x.says("c.test", path), "]")
    end
}) . q{
    location = /f.txt { root html; }
    location = /moved { return 301 /ok; }
    location = /lua { content_by_lua_block { ngx.header["Alt-Svc"] = "mine"; ngx.say("x") } }
    location = /many { content_by_lua_block {
        for i = 1, 70 do ngx.header["X-" .. i] = "v" end
        ngx.header["Alt-Svc"] = "mine"
        for i = 71, 90 do ngx.header["X-" .. i] = "v" end
        ngx.say("x")
    } }
    location = /kept { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; proxy_cache kept; proxy_cache_key $uri; proxy_cache_valid any 1m; }
    location /site { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; }
    location /site2 { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; proxy_hide_header Alt-Svc; }
}
--- response_body
/f.txt [h3=":443"; ma=300] []
/moved [h3=":443"; ma=300] []
/gone [h3=":443"; ma=300] []
/lua [h3=":443"; ma=300] [mine]
/many [h3=":443"; ma=300] [mine]
/kept [h3=":443"; ma=300] [h2="evil.test:1" | clear]
/kept [h3=":443"; ma=300] [h2="evil.test:1" | clear]
/site [h3=":443"; ma=300] [h2="evil.test:1" | clear]
/site2 [h3=":443"; ma=300] []
/bad [] []
--- no_error_log
[alert]



=== TEST 6: a location that says off, and one below it that says on again
--- http_config eval: $::ON
--- user_files eval: ::p(["one", $::ONE])
--- config eval
::t(q{
    x.put("one"); x.wait(x.has)
    for _, path in ipairs { "/off/x", "/off/on/x", "/ok" } do ngx.say(path, " [", x.says("a.test", path), "]") end
}) . q{
    location /off/ { cfm_alt_svc off; return 200 "x\n"; location /off/on/ { cfm_alt_svc on; return 200 "x\n"; } }
}
--- response_body
/off/x []
/off/on/x [h3=":443"; ma=300]
/ok [h3=":443"; ma=300]



=== TEST 7: on one kept connection each request has its own host's answer, and a subrequest adds none
--- http_config eval: $::ON
--- user_files eval: ::p(["one", $::ONE])
--- config eval
::t(q{
    x.put("one"); x.wait(x.has)
    local s = ngx.socket.tcp()
    assert(s:connect("127.0.0.1", tonumber(ngx.var.server_port)))
    for _, h in ipairs { "a.test", "c.test", "x.b.test", "c.test", "a.test" } do
        s:send("GET /sub HTTP/1.1\r\nHost: " .. h .. "\r\n\r\n")
        local n, len = 0, 0
        while true do
            local l = assert(s:receive("*l"))
            if l == "" then break end
            if l:lower():find("^alt%-svc: ") then n = n + 1 end
            len = tonumber(l:lower():match("^content%-length: (%d+)")) or len
        end
        ngx.say(h, " ", n, " ", s:receive(len))
    end
}) . q{
    location = /sub { content_by_lua_block { local r = ngx.location.capture("/ok"); ngx.header.content_length = 1; ngx.print(r.header["Alt-Svc"] and "y" or "n") } }
}
--- response_body
a.test 1 n
c.test 0 n
x.b.test 1 n
c.test 0 n
a.test 1 n



=== TEST 8: over HTTP/2
--- http2
--- http_config eval: $::ON
--- user_files eval: ::p(["one", $::ONE])
--- config eval
::t(q{ x.put("one"); ngx.say(x.wait(x.has)) })
--- request
GET /t
--- more_headers
Host: x.b.test
--- response_body
true
--- response_headers
Alt-Svc: h3=":443"; ma=300



=== TEST 9: the spare, while the file cannot be written
--- http_config eval: $::ON =~ s{interval}{spare=\$TEST_NGINX_HTML_DIR/s interval}r
--- user_files eval: ::p(["one", $::ONE])
--- config eval
::t(q{ x.put("one", "s"); ngx.say(x.wait(x.has)); x.all("a.test"); ngx.say(tostring(x.status().loaded.spare)) })
--- response_body
true
a.test [h3=":443"; ma=300]
true



=== TEST 10: a path that is not absolute
--- http_config: cfm_http3 p;
--- must_die
--- error_log
"cfm_http3" directive needs an absolute path



=== TEST 11: twice
--- http_config
cfm_http3 /a; cfm_http3 /b;
--- must_die
--- error_log
"cfm_http3" directive is duplicate



=== TEST 12: neither on nor off
--- http_config: cfm_alt_svc maybe;
--- must_die
--- error_log
invalid value "maybe" in "cfm_alt_svc" directive
