# ngx_cfm (modules/ngx_cfm/src/waf_excludes.rs): cfm_waf_excludes and what CFM's Lua asks of it
# (NATIVE-WAF-EXCLUDES.md):
#   - not set, and no file yet: "not reported" (-1), never "nothing excluded";
#   - the whole WAF, rules, the kept families; the host and the path are the caller's;
#   - for some clients: the request's own, and only where the caller says that the table decides;
#   - an entry taken back, an end that comes, a damaged file, one over max=; the spare;
#   - an answer is the caller's: two requests that ask in turn, each while the other reads a body,
#     and on a kept connection;
#   - a path that the site gets otherwise than it is asked about: no entry on a path counts, those on a host do;
#   - what a rule does instead, for a host, a path, or all of the rules;
#   - a bad call; the directive refuses what it cannot use.
# What an entry takes is cfm_waf's tests (modules/cfm_waf/tests/excludes.rs, CFM's fixtures).
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use Digest::SHA qw(sha256_hex);
use FindBin;

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

sub slurp { my ($p) = @_; open(my $f, '<:raw', $p) or die "$p: $!"; local $/; my $b = <$f>; close $f; $b }
our $GEO = slurp("$FindBin::Bin/../../modules/cfm_geo/tests/fixtures/both.bin");
sub file { my ($seq, $rows, $at) = @_; my $about = "$seq " . ($at // 1700000000); "CFMEXCL1 $about " . sha256_hex("$about\n$rows") . "\n$rows" }
our $ONE = file(1, "e host all 0 0 0 0 0 off.test\ne path rules 0 2 1 0 0 /api/\nr 415\nr 402\ns a.test\ne host critical 0 0 0 0 0 owner.test\ne path rules 0 1 0 0 0 /api/x\nr 402\nend 4\n");
our $NONE = file(2, "end 0\n");
our $LATER = file(3, "e host all 0 0 0 0 0 a.test\nend 1\n", 1700000100);

our $HTTP = q{
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Real-IP;
    init_by_lua_block {
        package.preload["x"] = function()
            local ffi, base = require "ffi", require "resty.core.base"
            ffi.cdef [[
                int chmod(const char *path, unsigned int mode);
                int cfm_native_status_v1(unsigned char *out, size_t cap);
                typedef struct { const unsigned char *data; size_t len; } cfm_waf_str_t;
                typedef struct { uint32_t size, flags; cfm_waf_str_t host, uri; } cfm_waf_excluded_in_t;
                typedef struct { uint32_t size, critical, n, reserved; uint64_t seq; uint32_t ids[2048]; } cfm_waf_excluded_t;
                int cfm_waf_excluded_v1(void *r, const cfm_waf_excluded_in_t *in, cfm_waf_excluded_t *out);
            ]]
            local C = ffi.C
            local i, o = ffi.new("cfm_waf_excluded_in_t"), ffi.new("cfm_waf_excluded_t")
            i.size, o.size = ffi.sizeof(i), ffi.sizeof(o)
            local M = { dir = ngx.config.prefix() .. "html/", ffi = ffi, C = C, i = i, o = o }
            function M.ask(host, uri, flags)
                i.flags, i.host.data, i.host.len, i.uri.data, i.uri.len = flags or 0, host, host and #host or 0, uri, uri and #uri or 0
                return C.cfm_waf_excluded_v1(base.get_request(), i, o)
            end
            function M.said(...)
                local rc, l = M.ask(...), {}
                if rc ~= 0 then return tostring(rc) end
                for k = 0, o.n - 1 do
                    local id, mode = o.ids[k] % 65536, math.floor(o.ids[k] / 65536)
                    l[k + 1] = id .. (mode > 0 and "=" .. mode or "")
                end
                return "0" .. (o.critical == 1 and " critical" or "") .. (l[1] and " " .. table.concat(l, ",") or "")
            end
            M.request = base.get_request
            -- what is said of a request for this target; more: headers
            function M.at(target, host, more)
                local s = assert(ngx.socket.tcp())
                assert(s:connect("127.0.0.1", ngx.var.server_port))
                assert(s:send("GET " .. target .. " HTTP/1.0\r\nHost: " .. host .. "\r\n" .. (more or "") .. "\r\n"))
                local said = assert(s:receive("*a")):match("\r\n\r\n(.*)$")
                s:close()
                return said
            end
            function M.status()
                local b = ffi.new("unsigned char[4096]")
                return require("cjson").decode(ffi.string(b, C.cfm_native_status_v1(b, 4096))).waf_excludes
            end
            function M.put(from, to)
                assert(C.chmod(M.dir .. from, 420) == 0)
                assert(os.rename(M.dir .. from, M.dir .. (to or "p")))
            end
            function M.wait(f)
                for _ = 1, 100 do if f() then return true end; ngx.sleep(0.05) end
                return false
            end
            return M
        end
    }
};
our $SAID = "location ~* ^/(?:api|asn|b|cc) { content_by_lua_block { local x = require 'x'\n ngx.print(x.said(ngx.var.host, ngx.var.uri, tonumber(ngx.var.http_flags))) } }\n";
sub t { my ($lua) = @_; $::SAID . "location = /t { content_by_lua_block { local x = require 'x'\n $lua } }" }
sub p { [map { [$_->[0], $_->[1]] } @_] }

add_block_preprocessor(sub {
    my $b = shift;
    if (defined $b->must_die) {
        $b->set_value("request", "GET /t");
        $b->set_value("config", "") unless defined $b->config;
        return;
    }
    $b->set_value("request", "GET /t") unless defined $b->request || defined $b->raw_requests;
    $b->set_value("http_config", $::HTTP . ($b->http_config // ""));
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: not set
--- config eval
::t(q{ ngx.say(x.said("off.test", "/"), " ", x.status().state) })
--- response_body
-1 off



=== TEST 2: no file yet, then one, then none in it
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p interval=100ms;
--- user_files eval
::p(["one", $::ONE], ["none", $::NONE])
--- config eval
::t(q{
        ngx.say(x.said("off.test", "/"), " ", x.status().trouble)
        x.put("one")
        ngx.say(x.wait(function() return x.ask("off.test", "/") == 1 end))
        local s = x.status()
        ngx.say(s.state, " ", s.loaded.seq, " ", s.loaded.all, " ", s.loaded.critical, " ", s.loaded.rules, " ", s.loaded.left_out, " ", s.panics, " ", s.trouble == ngx.null)
        ngx.say(x.said("www.off.test", "/x"), ", ", x.at("/api/x/y", "a.test"), ", ", x.at("/API/x", "b.test"), ", ", x.at("/api", "b.test"), ", ", x.at("/api/x", "owner.test"))
        ngx.say(x.said("", "/t"), ", ", x.said(nil, nil), ", ", x.said("_", "/api/x"))
        x.put("none")
        ngx.say(x.wait(function() return x.ask("off.test", "/") == 0 end), " ", x.status().loaded.seq, " ", tonumber(x.o.seq))
})
--- response_body
-1 No such file or directory (os error 2)
true
on 1 1 1 2 0 0 true
1, 0 402,415, 0 402, 0, 0 critical 402
0, 0, 0
true 2 2



=== TEST 3: an end that comes, and a file that is not whole leaves what there is
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p interval=100ms max=64k;
--- user_files eval
my $end = time() + 4;
::p(["p", ::file(1, "e host all $end 0 0 0 0 a.test\ne host all 0 0 0 0 0 b.test\nend 2\n")], ["bad", substr($::NONE, 0, -1)], ["big", ::file(4, ("e path all 0 0 0 0 0 /x\n" x 4000) . "end 4000\n")])
--- config eval
::t(q{
        ngx.say(x.said("a.test", "/"), x.said("b.test", "/"))
        x.put("bad")
        ngx.say(x.wait(function() return x.status().trouble ~= ngx.null end), " ", x.status().trouble)
        x.put("big")
        ngx.say(x.wait(function() return x.status().trouble:find("large", 1, true) or x.status().trouble:find("max", 1, true) or x.status().trouble:find("bytes", 1, true) end))
        ngx.say(x.wait(function() return x.ask("a.test", "/") == 0 end), " ", x.said("b.test", "/"))
})
--- response_body_like
^11
true .*checksum.*
true
true 1



=== TEST 4: the spare counts while it is the newer
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p spare=$TEST_NGINX_HTML_DIR/s interval=100ms;
--- user_files eval
::p(["p", $::ONE], ["later", $::LATER])
--- config eval
::t(q{
        ngx.say(x.said("a.test", "/"), " ", tostring(x.status().loaded.spare))
        x.put("later", "s")
        ngx.say(x.wait(function() return x.ask("a.test", "/") == 1 end), " ", tostring(x.status().loaded.spare))
})
--- response_body
0 false
true true



=== TEST 5: for some clients
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/geo.bin;
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p;
--- user_files eval
::p(["geo.bin", $::GEO], ["p", ::file(1, "e path rules 0 1 0 1 0 /cc\nr 402\nc GR\ne path rules 0 1 0 0 1 /asn\nr 404\nn 6799\ne path rules 0 1 0 1 1 /both\nr 415\nc GR\nn 6799\nend 3\n")])
--- config eval
::t(q{
        -- GR 6799, CY 6799, GR and no network, no record at all
        for _, ip in ipairs { "94.68.0.0", "94.68.42.0", "94.64.0.1", "1.0.0.1" } do
            local l, by = {}, "X-Real-IP: " .. ip .. "\r\n"
            for k, p in ipairs { "/cc", "/asn", "/both" } do l[k] = x.at(p, "a.test", by .. "Flags: 1\r\n") .. " " .. x.at(p, "a.test", by) end
            ngx.say(ip, ": ", table.concat(l, "; "))
        end
})
--- response_body
94.68.0.0: 0 402 0; 0 404 0; 0 415 0
94.68.42.0: 0 0; 0 404 0; 0 0
94.64.0.1: 0 402 0; 0 0; 0 0
1.0.0.1: 0 0; 0 0; 0 0



=== TEST 6: an answer is the caller's, whoever asks while a body is read, on a kept connection
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p;
--- user_files eval
::p(["p", $::ONE])
--- config
    location = /api/x { content_by_lua_block {
        local x = require 'x'
        local all, ids = x.ask(ngx.var.arg_h, ngx.var.uri), {}
        for k = 0, x.o.n - 1 do ids[k + 1] = x.o.ids[k] end
        ngx.req.read_body()
        ngx.say(all, " ", table.concat(ids, ","), " ", #ngx.req.get_body_data())
    } }
    location = /t { content_by_lua_block {
        local function start(h)
            local s = assert(ngx.socket.tcp())
            s:settimeout(5000)
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            s.send_ = function(h) assert(s:send("POST /api/x?h=" .. h .. " HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab")) end
            s.done = function()
                assert(s:send("cd"))
                local n
                while true do
                    local l = assert(s:receive("*l"))
                    if l == "" then break end
                    n = l:find("chunked", 1, true) and true or n
                end
                local size = tonumber(assert(s:receive("*l")), 16)
                local b = assert(s:receive(size)); s:receive(2); s:receive("*l"); s:receive("*l")
                return b
            end
            return s
        end
        local a, b = start(), start()
        for _ = 1, 2 do
            a.send_("a.test"); ngx.sleep(0.1)
            b.send_("b.test"); ngx.sleep(0.1)
            ngx.print(a.done(), b.done())
        end
    } }
--- response_body
0 402,415 4
0 402 4
0 402,415 4
0 402 4



=== TEST 7: a call that is none
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p;
--- user_files eval
::p(["p", $::ONE])
--- config eval
::t(q{
        local C, r = x.C, x.request()
        local small = x.ffi.new("cfm_waf_excluded_t"); small.size = 12
        local inp = x.ffi.new("cfm_waf_excluded_in_t")
        ngx.say(C.cfm_waf_excluded_v1(nil, x.i, x.o), C.cfm_waf_excluded_v1(r, nil, x.o), C.cfm_waf_excluded_v1(r, x.i, nil), C.cfm_waf_excluded_v1(r, x.i, small), C.cfm_waf_excluded_v1(r, inp, x.o))
})
--- response_body
-2-2-2-2-2



=== TEST 8: a directive that cannot be used
--- http_config
    cfm_waf_excludes relative/path;
--- must_die
--- error_log
"cfm_waf_excludes" directive needs an absolute path



=== TEST 9: each worker says that it is not there
--- config eval
::t(q{ ngx.say("ok") })
--- log_level: info
--- response_body
ok
--- error_log
cfm_waf_excludes not started



=== TEST 10: the same list written again: its time is new, and it goes on; then another one, a damaged one, none
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p interval=100ms;
--- user_files eval
my $rows = "e host all 0 0 0 0 0 off.test\nend 1\n";
::p(["p", ::file(1, $rows)], ["again", ::file(1, $rows, 1700000060)], ["bad", substr(::file(1, $rows, 1700000120), 0, -1)], ["other", ::file(2, "end 0\n", 1700000180)])
--- config eval
::t(q{
        local function now(at) return x.wait(function() return x.status().loaded.written == at end) end
        ngx.say(x.said("off.test", "/"), " ", x.status().loaded.written)
        x.put("again")
        ngx.say(now(1700000060), " ", x.said("off.test", "/"), " ", x.status().loaded.all, " ", x.status().trouble == ngx.null)
        x.put("bad")
        ngx.say(x.wait(function() return x.status().trouble ~= ngx.null end), " ", x.said("off.test", "/"), " ", x.status().loaded.written)
        x.put("other")
        ngx.say(now(1700000180), " ", x.said("off.test", "/"), " ", x.status().loaded.seq, " ", x.status().trouble == ngx.null)
        os.remove(x.dir .. "p")
        ngx.say(x.wait(function() return x.status().trouble ~= ngx.null end), " ", x.said("off.test", "/"))
})
--- response_body
1 1700000000
true 1 1 true
true 1 1700000060
true 0 2 true
true 0



=== TEST 11: the path as it was sent, on a kept connection
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p;
--- user_files eval
::p(["p", ::file(1, "e path all 0 0 0 0 0 /api/x\ne path rules 0 1 0 0 0 /v?/*\nr 402\ne host rules 0 1 0 0 0 a.test\nr 201\nend 3\n")])
--- config
    location ~ ^/(?:api|b|v1) { content_by_lua_block {
        local x = require 'x'
        local said = x.said(ngx.var.host, ngx.var.uri)
        ngx.header["Content-Length"] = #said
        ngx.print(said)
    } }
    location = /t { content_by_lua_block {
        local s = assert(ngx.socket.tcp())
        assert(s:connect("127.0.0.1", ngx.var.server_port))
        for _, target in ipairs { "/api/x", "/api/x/y?a=/../b", "/api/%78", "/b/../api/x", "/b/..%2fapi/x", "//api/x", "/api%2Fx", "/v1/x", "/v1/./x", "/api/x",
                                  "http://b.test/api/x", "/api/x/../../b" } do
            for _, host in ipairs { "a.test", "b.test" } do
                assert(s:send("GET " .. target .. " HTTP/1.1\r\nHost: " .. host .. "\r\n\r\n"))
                local head = assert(s:receiveuntil("\r\n\r\n"))()
                ngx.print(target, " ", host, ": ", assert(s:receive(tonumber(head:lower():match("content%-length: (%d+)")))), "; ")
            end
            ngx.say()
        end
    } }
--- response_body
/api/x a.test: 1; /api/x b.test: 1; 
/api/x/y?a=/../b a.test: 1; /api/x/y?a=/../b b.test: 1; 
/api/%78 a.test: 1; /api/%78 b.test: 1; 
/b/../api/x a.test: 0 201; /b/../api/x b.test: 0; 
/b/..%2fapi/x a.test: 0 201; /b/..%2fapi/x b.test: 0; 
//api/x a.test: 0 201; //api/x b.test: 0; 
/api%2Fx a.test: 0 201; /api%2Fx b.test: 0; 
/v1/x a.test: 0 201,402; /v1/x b.test: 0 402; 
/v1/./x a.test: 0 201; /v1/./x b.test: 0; 
/api/x a.test: 1; /api/x b.test: 1; 
http://b.test/api/x a.test: 1; http://b.test/api/x b.test: 1; 
/api/x/../../b a.test: 0 201; /api/x/../../b b.test: 0; 



=== TEST 12: a rule that does another thing for a site
--- http_config
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/p;
--- user_files eval
::p(["p", ::file(1, "e host block 0 2 0 0 0 a.test\nr 402\nr 701\ne path logonly 0 1 1 0 0 /api/\nr 701\ns a.test\ne host logonly 0 0 0 0 0 b.test\ne host rules 0 1 0 0 0 b.test\nr 201\ne path block 0 0 0 0 0 /api/\nend 5\n")])
--- config eval
::t(q{
        for _, host in ipairs { "a.test", "b.test", "c.test" } do ngx.say(host, " ", x.said(host, "/"), " / ", x.said(host, "/api/x")) end
        local l = x.status().loaded
        ngx.say(l.all, " ", l.rules, " ", l.modes, " ", l.left_out)
})
--- response_body
a.test 0 402=5,701=5 / 0 402=5,701=5
b.test 0 0=1,201 / 0 0=1,201
c.test 0 / 0
0 1 3 1
