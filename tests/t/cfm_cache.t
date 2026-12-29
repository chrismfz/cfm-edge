# ngx_cfm (modules/ngx_cfm/src/cache.rs): cfm_cache_policy and what CFM's Lua asks of it
# (NATIVE-CACHE.md, S1 and S2):
#   - not set: every answer "not reported" (-1), the status says off;
#   - a request as nginx has it: headers in several lines, with _ for -, empty ones; the host's
#     policy; the static files;
#   - an answer of the site's: its own headers, its Set-Cookie lines, the edge's, `strip`;
#   - a purge: the new version for the next request, the old one for the answer under way;
#   - a damaged file leaves what the worker has; the directive refuses what it cannot use.
# The rules are cfm_cache's tests (modules/cfm_cache/tests/cases.txt, CFM's file too).
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use Digest::SHA qw(sha256_hex);

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

sub file { my ($seq, $rows) = @_; my $about = "$seq 1700000000"; "CFMCACHE1 $about " . sha256_hex("$about\n$rows") . "\n$rows" }
our $ONE = file(1, "h a.test 11 1 60 0\na my\nt foo*\nh strict.test 12 0 7 1\nh *.b.test 13 1 - 0\nend 3\n");
our $TWO = file(2, "h a.test 21 1 60 0\nend 1\n");

our $HTTP = q{
    init_by_lua_block {
        package.preload["c"] = function()
            local ffi, base = require "ffi", require "resty.core.base"
            ffi.cdef [[
                int chmod(const char *path, unsigned int mode);
                int cfm_native_status_v1(unsigned char *out, size_t cap);
                typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; } cfm_cache_v1_t;
                int cfm_cache_page_v1(void *r, cfm_cache_v1_t *out);
                int cfm_cache_asset_v1(void *r, cfm_cache_v1_t *out);
                int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len, int strip, cfm_cache_v1_t *out);
            ]]
            local C, o = ffi.C, ffi.new("cfm_cache_v1_t")
            local M = { dir = ngx.config.prefix() .. "html/" }
            local function say(v)
                if v < 0 or v == 2 then return tostring(v) end
                return ("%d %d %d %d%s"):format(v, tonumber(o.version), tonumber(o.ttl), o.tracking, (o.site > 0 and " site=" .. o.site or "") .. (o.why_len > 0 and " " or "") .. ffi.string(o.why, o.why_len))
            end
            function M.page() return say(C.cfm_cache_page_v1(base.get_request(), o)) end
            function M.asset() return say(C.cfm_cache_asset_v1(base.get_request(), o)) end
            function M.answer(version, edge, strip)
                return say(C.cfm_cache_answer_v1(base.get_request(), version, edge, #edge, strip, o))
            end
            function M.null() return C.cfm_cache_page_v1(nil, o), C.cfm_cache_answer_v1(base.get_request(), 1, nil, 0, 0, nil) end
            function M.status()
                local b = ffi.new("unsigned char[4096]")
                return require("cjson").decode(ffi.string(b, C.cfm_native_status_v1(b, 4096))).cache
            end
            function M.put(from)
                assert(C.chmod(M.dir .. from, 420) == 0)
                assert(os.rename(M.dir .. from, M.dir .. "p"))
            end
            -- a raw request; its answer's headers and body
            function M.ask(line, headers)
                local s = assert(ngx.socket.tcp())
                s:settimeout(5000)
                assert(s:connect("127.0.0.1", ngx.var.server_port))
                assert(s:send(line .. " HTTP/1.0\r\nConnection: close\r\n" .. headers .. "\r\n"))
                local all = s:receive("*a") or ""
                s:close()
                return all:match("^(.-)\r\n\r\n(.*)$")
            end
            function M.wait(f)
                for _ = 1, 100 do if f() then return true end; ngx.sleep(0.05) end
                return false
            end
            return M
        end
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        location / { content_by_lua_block {
            local a = ngx.req.get_uri_args()
            if a.sleep then ngx.sleep(tonumber(a.sleep)) end
            if a.big then ngx.header["Content-Length"] = 5000000 end
            for k, v in pairs(a) do
                if k:sub(1, 2) == "h_" then ngx.header[k:sub(3)] = v end
            end
            ngx.status = tonumber(a.status or 200)
            ngx.print(a.big and ("x"):rep(5000000) or "site")
        } }
    }
};
our $CONF = q{
    location = /page { content_by_lua_block { ngx.print(require("c").page()) } }
    location /shop/ { content_by_lua_block { ngx.print(require("c").page()) } }
    location = /asset { content_by_lua_block { ngx.print(require("c").asset()) } }
    location /site/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        header_filter_by_lua_block {
            local v = ngx.var
            local edge = v.arg_edge and ngx.unescape_uri(v.arg_edge) or ""
            if v.arg_add then ngx.header["Set-Cookie"] = { "own=1; path=/", unpack(ngx.header["Set-Cookie"] and { ngx.header["Set-Cookie"] } or {}) } end
            ngx.header["X-Says"] = require("c").answer(tonumber(v.arg_version or 11), edge, tonumber(v.arg_strip or 0))
        }
    }
};
sub t { my ($lua) = @_;
    "location = /t { content_by_lua_block {
        local c = require 'c'
        local function body(line, h) local _, b = c.ask(line, h) return b end
        local function answer(args) local h = c.ask('GET /site/?' .. args, 'Host: a.test\\r\\n') return h:match('X%-Says: ([^\\r]*)'), h end
        $lua
    } }" }
sub p { [map { [$_->[0], $_->[1]] } @_] }

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("request", "GET /t");
    if (defined $b->must_die) {
        $b->set_value("config", "") unless defined $b->config;
        return;
    }
    $b->set_value("http_config", $::HTTP . ($b->http_config // ""));
    $b->set_value("config", $::CONF . ($b->config // ""));
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: not set
--- config eval
::t(q{
        ngx.say(body("GET /page", "Host: a.test\r\n"), " ", body("GET /asset", "Host: a.test\r\n"), " ", (answer("x=1")), " ", c.status().state)
})
--- response_body
-1 -1 -1 off



=== TEST 2: no file yet, then one
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/p interval=100ms;
--- user_files eval
::p(["one", $::ONE])
--- config eval
::t(q{
        ngx.say(body("GET /page", "Host: a.test\r\n"), " ", tostring(c.status().trouble))
        c.put("one")
        ngx.say(c.wait(function() return body("GET /page", "Host: a.test\r\n") ~= "-1" end))
        local s = c.status()
        ngx.say(s.state, " ", s.loaded.seq, " ", s.loaded.static, " ", s.loaded.pages, " ", s.loaded.opted_out, " ", s.loaded.unknown, " ", s.trouble == ngx.null)
        ngx.say(c.null())
})
--- response_body
-1 No such file or directory (os error 2)
true
on 1 2 2 0 0 true
-1-1



=== TEST 3: a request, as nginx has it
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
    underscores_in_headers on;
--- user_files eval
::p(["one", $::ONE])
--- config eval
::t(q{
        local H = "Host: a.test\r\n"
        for _, q in ipairs{
            { "GET /page", H }, { "HEAD /page", H }, { "POST /page", H .. "Content-Length: 0\r\n" },
            { "GET /page", "Host: A.Test:8080\r\n" }, { "GET /page", "Host: other.test\r\n" }, { "GET /page", "Host: x.b.test\r\n" },
            { "GET /page", H .. "Cookie: _ga=1\r\nCookie: PHPSESSID=1\r\n" }, { "GET /page", H .. "cookie: a=1; my=2\r\n" },
            { "GET /page", H .. "Authorization: x\r\n" }, { "GET /page", H .. "Authorization:\r\n" }, { "GET /page", H .. "Range: bytes=0-1\r\n" },
            { "GET /page", H .. "Accept: */*\r\nAccept: text/event-stream\r\n" },
            { "GET /page", H .. "X-Requested-With:\r\n" }, { "GET /page", H .. "X_PJAX: 1\r\n" }, { "GET /page", H .. "X-WP-Nonce: 1\r\n" },
            { "GET /page?x=1&doing_wp_cron", H }, { "GET /shop/a%2ephp", H }, { "GET /shop/x?/a.php", H },
            { "GET /page", "Host: strict.test\r\nCookie: foo=1\r\n" }, { "GET /page", "Host: strict.test\r\nCookie: _ga=1\r\n" },
        } do
            local h, b = c.ask(q[1], q[2])
            ngx.say(q[1]:sub(1, 4) == "HEAD" and h:match("^%S+ (%d+)") or b)
        end
        ngx.say(body("GET /asset", H), "|", body("GET /asset", "Host: x.b.test\r\n"), "|", body("GET /asset", "Host: strict.test\r\n"),
            "|", body("GET /asset", "Host: mail.b.test\r\n"), "|", body("GET /asset", "Host: b.test\r\n"))
})
--- response_body
1 11 60 0
200
0 11 60 0 method
1 11 60 0
2
0 13 0 0 unarmed
0 11 60 0 auth:PHPSESSID
0 11 60 0 auth:my
0 11 60 0 authorization
1 11 60 0
0 11 60 0 range
0 11 60 0 event-stream
0 11 60 0 fragment
0 11 60 0 fragment
0 11 60 0 credential-header
0 11 60 0 path
0 11 60 0 path
1 11 60 0
0 12 5 0 strict:foo
1 12 5 0
1 11 60 0|1 13 0 0|0 12 5 0 unarmed|0 13 0 0 panel|2



=== TEST 4: an answer of the site's
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
--- user_files eval
::p(["one", $::ONE])
--- config eval
::t(q{
        for _, a in ipairs{
            "x=1", "status=404", "h_cache-control=Private", "h_cache-control=max-age=1&h_cache-control=no-store", "h_x-accel-buffering=no",
            "h_x-accel-expires=0", "h_vary=Accept-Encoding", "h_vary=*", "h_cart-token=1",
            "h_set-cookie=a%3D1", "h_set-cookie=_ga%3D1&h_set-cookie=foobar%3D2", "h_set-cookie=_ga%3D1&h_set-cookie=foo%3D2&h_set-cookie=b%3D2",
            "h_set-cookie=x", "add=1", "add=1&edge=own%3D1%3B%20path%3D%2F", "add=1&edge=own%3D1", "version=13&h_set-cookie=foobar%3D2",
            -- a cookie is told even where another reason comes first
            "status=404&h_set-cookie=a%3D1", "big=1&h_set-cookie=a%3D1",
        } do ngx.say((answer(a))) end
        -- strip: the tracking lines go, the others stay
        local says, h = answer("strip=1&h_set-cookie=_ga%3D1&h_set-cookie=foo%3D2&h_set-cookie=b%3D2&h_set-cookie=_fbp%3D3")
        local left = {}
        for l in h:lower():gmatch("set%-cookie: ([^\r]*)") do left[#left + 1] = l end
        ngx.say(says, " left: ", table.concat(left, ","))
})
--- response_body
1 11 60 0
0 11 60 0 status:404
0 11 60 0 cache-control
0 11 60 0 cache-control
0 11 60 0 x-accel-buffering
0 11 60 0 x-accel-expires
1 11 60 0
0 11 60 0 vary
0 11 60 0 session-header
0 11 60 0 site=1 setcookie:a
1 11 60 2
0 11 60 2 site=1 setcookie:b
0 11 60 0 site=1 setcookie:_
0 11 60 0 site=1 setcookie:own
1 11 60 0
0 11 60 0 site=1 setcookie:own
0 13 0 0 site=1 setcookie:foobar
0 11 60 0 site=1 status:404
0 11 60 0 site=1 too-big
0 11 60 3 site=1 setcookie:b left: b=2



=== TEST 5: a purge while a page is fetched, then a damaged file
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/p interval=100ms;
--- user_files eval
::p(["p", $::ONE], ["two", $::TWO], ["bad", $::TWO . "x"])
--- config eval
::t(q{
        local H = "Host: a.test\r\n"
        local slow = ngx.thread.spawn(function() return (answer("sleep=1&h_set-cookie=foobar%3D2")) end)
        ngx.sleep(0.1)
        c.put("two")
        ngx.say(c.wait(function() return body("GET /page", H):find("^1 21 ") end))
        local _, says = ngx.thread.wait(slow)
        ngx.say(says)
        -- a version long gone: the host's policy now
        ngx.say((answer("version=5&h_set-cookie=foobar%3D2")))
        c.put("bad")
        ngx.say(c.wait(function() return c.status().trouble ~= ngx.null end), " ", c.status().trouble)
        ngx.say(body("GET /page", H), " ", c.status().loaded.seq)
})
--- response_body
true
1 11 60 1
0 21 60 0 site=1 setcookie:foobar
true damaged: the checksum does not match
1 21 60 0 2



=== TEST 6: a relative path
--- http_config
    cfm_cache_policy p;
--- must_die
--- error_log
"cfm_cache_policy" directive needs an absolute path



=== TEST 7: twice
--- http_config
    cfm_cache_policy /a;
    cfm_cache_policy /b;
--- must_die
--- error_log
"cfm_cache_policy" directive is duplicate
