# ngx_cfm (modules/ngx_cfm/src/cache.rs): cfm_cache_policy and what CFM's Lua asks of it
# (NATIVE-CACHE.md, S1 and S2):
#   - not set: every answer "not reported" (-1), the status says off;
#   - a request as nginx has it: headers in several lines, with _ for -, empty ones; the host's
#     policy; the static files;
#   - an answer of the site's: its own headers, its Set-Cookie lines, the edge's, `strip`;
#   - a purge: the new version for the next request, the old one for the answer under way;
#   - a damaged file leaves what the worker has; the directive refuses what it cannot use.
#   - the copy: how long nginx takes it for good (keep), and an old one that goes (drop).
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
our $TRIAL = file(3, "h a.test 11 1 3600 0\nm 1\nend 1\n");
our $VIEWED = file(4, "h a.test 11 1 60 0\nr 1\nh b.test 12 1 60 0\nend 2\n");
our $TWO = file(2, "h a.test 21 1 60 0\nend 1\n");

our $HTTP = q{
    init_by_lua_block {
        package.preload["c"] = function()
            local ffi, base = require "ffi", require "resty.core.base"
            ffi.cdef [[
                int chmod(const char *path, unsigned int mode);
                int cfm_native_status_v1(unsigned char *out, size_t cap);
                typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;
                int cfm_cache_page_v1(void *r, cfm_cache_v1_t *out);
                int cfm_cache_asset_v1(void *r, cfm_cache_v1_t *out);
                int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len, int strip, cfm_cache_v1_t *out);
                int cfm_cache_keep_v1(void *r, int64_t secs);
                int cfm_cache_drop_v1(void *r);
                int cfm_cache_old_v1(void *r, int64_t secs);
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
            function M.keep(secs) return C.cfm_cache_keep_v1(base.get_request(), secs) end
            function M.old(secs) return C.cfm_cache_old_v1(base.get_request(), secs) end
            function M.window() return M.page() .. " old=" .. o.old end
            function M.drop() return C.cfm_cache_drop_v1(base.get_request()) end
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
0 12 7 0 strict:foo
1 12 7 0
1 11 60 0|1 13 0 0|0 12 7 0 unarmed|0 13 0 0 panel|2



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



=== TEST 8: how long a copy is good: the module's word, not proxy_cache_valid's
--- http_config
    cfm_cache_keep on;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z8 keys_zone=z8:1m;
--- config eval
q{
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z8;
        proxy_cache_key $uri;
        proxy_cache_valid 200 2s;
        header_filter_by_lua_block {
            local n = tonumber(ngx.var.arg_keep)
            ngx.header["X-Did"] = n and require("c").keep(n) or "-"
            ngx.header["X-Cache"] = ngx.var.upstream_cache_status
        }
    }
} . ::t(q{
        local function get(p) local h = c.ask("GET " .. p, "Host: a.test\r\n") return h:match("X%-Cache: (%u+)") .. "/" .. h:match("X%-Did: (%S+)") end
        ngx.say(get("/c/long?keep=60"), " ", get("/c/short?keep=1"), " ", get("/c/conf"), " ", get("/c/none?keep=0"))
        ngx.say(get("/c/long?keep=60"), " ", get("/c/short?keep=9"), " ", get("/c/conf"), " ", get("/c/none"))
        ngx.sleep(2.1) -- (nginx counts whole seconds: 1 s may be nearly 2)
        ngx.say(get("/c/short?keep=9"))
        ngx.sleep(1.1)
        ngx.say(get("/c/long?keep=1"), " ", get("/c/short"), " ", get("/c/conf"), " ", get("/c/none"))
        ngx.say(c.keep(5), " ", c.drop()) -- a request without a cache
})
--- response_body
MISS/1 MISS/1 MISS/- MISS/0
HIT/0 HIT/0 HIT/- HIT/-
EXPIRED/1
HIT/0 HIT/- EXPIRED/- EXPIRED/-
0 0



=== TEST 9: an old copy whose page may not be stored any more goes, and it can be stored again
--- http_config
    cfm_cache_keep on;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z9 keys_zone=z9:1m;
    lua_shared_dict st 1m;
--- config eval
q{
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z9;
        proxy_cache_key $uri;
        proxy_cache_valid 200 1s;
        proxy_cache_lock on;
        proxy_no_cache $arg_no;
        proxy_cache_use_stale updating;
        header_filter_by_lua_block {
            ngx.header["X-Did"] = ngx.var.arg_drop and require("c").drop() or "-"
            ngx.header["X-Cache"] = ngx.var.upstream_cache_status
        }
    }
} . ::t(q{
        local function get(a, enc) local h = c.ask("GET /c/x?h_vary=Accept-Encoding&" .. a, "Host: a.test\r\n" .. (enc and "Accept-Encoding: " .. enc .. "\r\n" or "")) return h:match("X%-Cache: (%u+)") .. "/" .. h:match("X%-Did: (%S+)") end
        local function files() local p = io.popen("find " .. c.dir .. "z9 -type f | wc -l") local n = p:read("*n") p:close() return n end
        ngx.say(get("a=1", "gzip"), " ", get("a=1", "br"), " ", get("a=1", "gzip"), " ", get("drop=1", "br"), " ", files())
        ngx.sleep(2.1)
        -- not dropped: whoever comes while it is fetched gets the old one, again and again
        ngx.say(get("no=1", "gzip"), " ", get("no=1", "gzip"), " ", files())
        -- dropped: gone. The other variant is there, but nginx finds it by the first one: it is
        -- fetched too
        ngx.say(get("no=1&drop=1", "gzip"), " ", get("no=1&drop=1", "gzip"), " ", files())
        ngx.say(get("no=1", "br"))
        -- while it is fetched the old one is still given, and after it none
        ngx.say(get("a=1", "gzip"), " ", get("a=1", "gzip"), " ", files())
        ngx.sleep(2.1)
        local slow = ngx.thread.spawn(get, "no=1&drop=1&sleep=0.6", "gzip")
        ngx.sleep(0.2)
        local during = get("a=1", "gzip")
        local _, s = ngx.thread.wait(slow)
        ngx.say(during, " ", s, " ", get("no=1", "gzip"), " ", files())
        for _ = 1, 50 do get("a=1", "gzip") end
        ngx.say(get("a=1", "gzip"), " ", files())
})
--- response_body
MISS/- MISS/- HIT/- HIT/0 2
EXPIRED/- EXPIRED/- 2
EXPIRED/1 MISS/0 1
MISS/-
MISS/- HIT/- 2
UPDATING/- EXPIRED/1 MISS/- 1
HIT/- 2
--- timeout: 20



=== TEST 10: without cfm_cache_keep they do nothing, and the status says so
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z10 keys_zone=z10:1m;
--- user_files eval
::p(["one", $::ONE])
--- config eval
q{
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z10;
        proxy_cache_key $uri;
        proxy_cache_valid 200 1s;
        header_filter_by_lua_block { ngx.header["X-Did"] = require("c").keep(60) .. require("c").drop() .. ngx.var.upstream_cache_status }
    }
} . ::t(q{
        local function get() local h = c.ask("GET /c/x", "Host: a.test\r\n") return h:match("X%-Did: (%S+)") end
        ngx.print(get(), " ") ngx.sleep(2.1)
        ngx.say(get(), " ", tostring(c.status().keep), " ", c.status().state)
})
--- response_body
00MISS 00EXPIRED false on



=== TEST 11: a purged path has its own version, for the request and for its answer
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
--- user_files eval
::p(["one", ::file(1, "h a.test 11 1 3600 0\np 15 /shop/*\np 14 /as%73et\nend 1\n")])
--- config eval
::t(q{
        local H = "Host: a.test\r\n"
        ngx.say(body("GET /page", H), "|", body("GET /shop/x?y", H), "|", body("GET /%73hop//x", H), "|", body("GET /asset", H))
        ngx.say((answer("version=15")), "|", (answer("version=11")), "|", (answer("version=9")))
})
--- response_body
1 11 3600 0|1 15 3600 0|1 15 3600 0|1 14 3600 0
1 15 3600 0|1 11 3600 0|1 11 3600 0



=== TEST 12: an old copy at once, for as long as the site says, and the new one behind it
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
    cfm_cache_keep on;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z12 keys_zone=z12:1m;
    lua_shared_dict seen 1m;
--- user_files eval
::p(["one", ::file(1, "h a.test 11 1 1 0\no 2\nv 12\nend 1\n")])
--- config eval
q{
    location = /window { content_by_lua_block { ngx.print(require("c").window(), "|", require("c").asset()) } }
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z12;
        proxy_cache_key $uri;
        proxy_cache_valid 200 1s;
        proxy_cache_lock on;
        proxy_no_cache $arg_no;
        proxy_cache_use_stale updating;
        proxy_cache_background_update off;
        header_filter_by_lua_block {
            local v, c = ngx.var, require("c")
            -- what the fetch behind says is not in its visitor's answer: noted here
            local s = v.upstream_cache_status
            if v.arg_old then c.old(tonumber(v.arg_old)) end
            if v.arg_drop then s = s .. c.drop() end
            ngx.shared.seen:rpush("s", (ngx.is_subrequest and "behind:" or "") .. s)
        }
    }
} . ::t(q{
        local q = ngx.shared.seen
        -- until the page is there: nginx closes the connection when the fetch behind it ends
        local function get(a)
            local s, t = assert(ngx.socket.tcp()), ngx.now()
            s:settimeout(5000)
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send("GET /c/x?" .. a .. " HTTP/1.0\r\nHost: a.test\r\n\r\n"))
            assert(s:receiveuntil("\r\n\r\nsite")())
            ngx.update_time()
            s:close()
            return ngx.now() - t < 0.4 and "at once" or "waits"
        end
        local function seen() local all = {}; while true do local s = q:lpop("s"); if not s then break end; all[#all + 1] = s end; return table.concat(all, " ") end
        ngx.say((body("GET /window", "Host: a.test\r\n")))
        get("old=3") ngx.sleep(2.1)
        ngx.say(get("old=3&sleep=0.5"), ": ", seen())
        ngx.sleep(0.2)
        ngx.say(get("old=3"), ": ", seen())                        -- still fetched
        ngx.sleep(0.6)
        ngx.say(get("old=3"), ": ", seen())                        -- the new one
        -- past its time, and with none: the one who fetches waits
        ngx.sleep(5.2)
        ngx.say(get("sleep=0.5"), ": ", seen())
        ngx.sleep(2.1)
        ngx.say(get("old=9&sleep=0.5"), ": ", seen())
        ngx.sleep(2.1)
        -- the page may not be stored any more: the old copy is given once, and gone
        ngx.say(get("no=1&drop=1"), ": ", seen())
        ngx.sleep(0.2)
        ngx.say(get("no=1"), ": ", seen())
})
--- response_body
1 12 5 0 old=2|1 11 5 0
at once: MISS STALE
at once: UPDATING
at once: behind:EXPIRED HIT
waits: EXPIRED
waits: EXPIRED
at once: STALE0
at once: behind:EXPIRED1 MISS
--- timeout: 25



=== TEST 13: a visitor who reads slowly does not keep the page old for the others
--- http_config
    cfm_cache_keep on;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z15 keys_zone=z15:1m;
    lua_shared_dict seen 1m;
--- config eval
q{
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z15;
        proxy_cache_key $uri;
        proxy_cache_valid 200 1s;
        proxy_no_cache $arg_no;
        proxy_cache_use_stale updating;
        proxy_cache_background_update off;
        header_filter_by_lua_block {
            require("c").old(60)
            ngx.shared.seen:rpush("s", (ngx.is_subrequest and "behind:" or "") .. ngx.var.upstream_cache_status)
        }
    }
} . ::t(q{
        local q = ngx.shared.seen
        local function seen() local all = {}; while true do local s = q:lpop("s"); if not s then break end; all[#all + 1] = s end; return table.concat(all, " ") end
        c.ask("GET /c/x?big=1", "Host: a.test\r\n")
        ngx.sleep(2.1)
        local slow = assert(ngx.socket.tcp())
        assert(slow:connect("127.0.0.1", ngx.var.server_port))
        assert(slow:setoption("rcvbuf", 4096))
        assert(slow:send("GET /c/x?big=1&no=1 HTTP/1.0\r\nHost: a.test\r\n\r\n"))
        assert(slow:receive(10))
        ngx.sleep(0.5)
        ngx.say(seen())
        c.ask("GET /c/x?big=1", "Host: a.test\r\n") ngx.sleep(0.3)
        ngx.say(seen())
        c.ask("GET /c/x?big=1", "Host: a.test\r\n")
        ngx.say(seen())
        slow:close()
})
--- response_body
MISS STALE behind:EXPIRED
STALE behind:EXPIRED
HIT
--- timeout: 20



=== TEST 14: what changed a site, for the log
--- http_config
    lua_shared_dict seen 1m;
--- config eval
q{
    location /w/ {
        rewrite ^/w(/.*)$ $1 break;
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        log_by_lua_block { ngx.shared.seen:rpush("s", ngx.var.cfm_cache_wrote or "-") }
    }
} . ::t(q{
        local IN = "Host: a.test\r\nCookie: a=1\r\nCookie: wordpress_logged_in_x=1\r\nContent-Length: 0\r\n"
        c.ask("POST /w/wp-admin/post.php?status=302&h_Location=/wp-admin/post.php%3Fpost=1", IN)
        c.ask("POST /w/wp-admin/post.php?status=302&h_Location=http://a.test/wp-login.php", IN)
        c.ask("GET /w/wp-admin/post.php", IN)
        c.ask("POST /w/wp-admin/post.php?status=403", IN)
        c.ask("PUT /w/wp-json/wc/v3/products/1", "Host: a.test\r\nAuthorization: Basic x\r\nContent-Length: 0\r\n")
        c.ask("POST /w/?wc-ajax=checkout", "Host: a.test\r\nCookie: wp_woocommerce_session_1=x\r\nContent-Length: 0\r\n")
        ngx.sleep(0.1)
        local all = {}
        while true do local s = ngx.shared.seen:lpop("s"); if not s then break end; all[#all + 1] = s end
        ngx.say(table.concat(all, " "))
})
--- response_body
1 - - - 1 2



=== TEST 15: an answer that went on elsewhere: nginx let the entry go, and nothing is done to it
--- http_config
    cfm_cache_keep on;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z14 keys_zone=z14:1m;
--- config eval
q{
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z14;
        proxy_cache_key $uri;
        proxy_cache_valid 200 1s;
    }
    location @on { return 200 "elsewhere"; }
    header_filter_by_lua_block {
        if ngx.var.arg_do then ngx.header["X-Did"] = ngx.var.upstream_cache_status .. require("c").keep(9) .. require("c").drop() end
    }
} . ::t(q{
        local function get(a) local h, b = c.ask("GET /c/x?" .. a, "Host: a.test\r\n") return (h:match("X%-Did: (%S+)") or "-") .. "/" .. #b end
        ngx.print(get("do=1&h_X-Accel-Redirect=@on"), " ", get("a=1"), " ")
        ngx.sleep(2.1)
        ngx.say(get("do=1&h_X-Accel-Redirect=@on"), " ", get("do=1&h_X-Accel-Redirect=@none"):match("^[^/]*"), " ", get("do=1"))
})
--- response_body
MISS00/9 -/4 EXPIRED00/9 EXPIRED00 EXPIRED11/4



=== TEST 16: a cookie of the site in a stored copy is another visitor's: it goes, and the edge's own stays
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
    proxy_cache_path $TEST_NGINX_HTML_DIR/z16 keys_zone=z16:1m;
--- user_files eval
::p(["one", $::ONE])
--- config eval
q{
    location /c/ {
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        proxy_cache z16;
        proxy_cache_key $uri;
        proxy_cache_valid 200 1s;
        proxy_ignore_headers Set-Cookie;
        proxy_cache_use_stale updating http_500;
        proxy_cache_bypass $arg_past;
        header_filter_by_lua_block {
            local v, set = ngx.var, ngx.header["Set-Cookie"]
            ngx.header["Set-Cookie"] = { "own=1", unpack(type(set) == "table" and set or { set }) }
            ngx.header["X-Says"] = v.upstream_cache_status .. " " .. require("c").answer(tonumber(v.arg_v or 11), "own=1", tonumber(v.arg_strip or 1))
        }
    }
} . ::t(q{
        local function get(a, host)
            local h = c.ask("GET /c/x?" .. a, "Host: " .. (host or "a.test") .. "\r\n")
            local left = {}
            for l in h:lower():gmatch("set%-cookie: ([^\r]*)") do left[#left + 1] = l end
            ngx.say(h:match("X%-Says: ([^\r]*)"), ": ", table.concat(left, ","))
        end
        local set = "h_set-cookie=WHMCSx%3D2&h_set-cookie=_ga%3D1"
        get(set) get(set) get("strip=0")
        get("v=99", "gone.test") -- its policy went while it waited
        ngx.sleep(2.1)
        get("status=500")
        get("past=1&" .. set)
})
--- response_body
MISS 0 11 60 1 site=1 setcookie:WHMCSx: own=1,whmcsx=2
HIT 0 11 60 1 site=1 setcookie:WHMCSx: own=1
HIT 0 11 60 1 site=1 setcookie:WHMCSx: own=1,whmcsx=2,_ga=1
HIT 2: own=1
STALE 0 11 60 1 site=1 status:500: own=1
BYPASS 0 11 60 1 site=1 setcookie:WHMCSx: own=1,whmcsx=2



=== TEST 17: the consent hidden from the site: it keeps no page out, and what is stored is nobody's answer
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
    cfm_cache_hide_consent on;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        location / { return 200 "[$http_cookie]"; }
        location /back { add_header Set-Cookie "$arg_n=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0; path=/"; return 200 "back"; }
    }
--- user_files eval
::p(["one", $::ONE])
--- config eval
q{
    location /c/ {
        rewrite ^/c(/.*)$ $1 break;
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        proxy_set_header Cookie $cfm_cache_cookie;
        header_filter_by_lua_block { ngx.header["X-Says"] = require("c").answer(11, "", 1) }
    }
} . ::t(q{
        local A = "Host: a.test\r\n"
        local C = A .. "Cookie: a=1; cmplz_marketing=allow\r\nCookie: b=2; wp_consent_marketing=allow\r\n"
        ngx.say(body("GET /page", C), " ", body("GET /page", C .. "Cookie: wordpress_logged_in_x=1\r\n"))
        ngx.say(body("GET /c/", C), body("GET /c/", A), body("GET /c/", A .. "Cookie: cmplz_x=1\r\n"), body("GET /c/", A .. "Cookie: b=2\r\n"))
        for _, x in ipairs({ { "_clck", C }, { "_clck", A }, { "_clck", A .. "Cookie: cmplz_marketing=deny\r\n" }, { "flash", C } }) do
            local all = c.ask("GET /c/back?n=" .. x[1], x[2])
            ngx.say(all:match("X%-Says: ([^\r]*)"), " ", all:match("Set%-Cookie: (%S*)") or "-")
        end
        ngx.say(tostring(c.status().hide_consent))
})
--- response_body
1 11 60 0 0 11 60 0 auth:wordpress_logged_in_x
[a=1; b=2][][][b=2]
1 11 60 1 -
0 11 60 0 site=1 setcookie:_clck _clck=deleted;
0 11 60 0 site=1 setcookie:_clck _clck=deleted;
0 11 60 0 site=1 setcookie:flash flash=deleted;
true



=== TEST 18: not hidden: the site has the cookies, and they keep the page out
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/one;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        location / { return 200 "[$http_cookie]"; }
    }
--- user_files eval
::p(["one", $::ONE])
--- config eval
q{
    location /c/ { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; proxy_set_header Cookie $cfm_cache_cookie; }
} . ::t(q{
        local C = "Host: a.test\r\nCookie: a=1; cmplz_marketing=allow\r\n"
        ngx.say(body("GET /page", C), " ", body("GET /c/", C), " ", tostring(c.status().hide_consent))
})
--- response_body
0 11 60 0 auth:cmplz_marketing [a=1; cmplz_marketing=allow] false



=== TEST 19: a trial: a page is never let in, the site's answer is judged, nothing is taken out of it
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/trial;
--- user_files eval
::p(["trial", $::TRIAL])
--- config eval
::t(q{
        local H = "Host: a.test\r\n"
        ngx.say(body("GET /page", H))
        ngx.say(body("GET /page", H .. "Cookie: PHPSESSID=1\r\n"))
        ngx.say(body("GET /asset", H))
        for _, a in ipairs{ "x=1", "h_set-cookie=PHPSESSID%3D1", "h_cache-control=no-store" } do ngx.say((answer(a))) end
        local says, h = answer("h_set-cookie=_ga%3D1")
        ngx.say(says, " ", h:match("[Ss]et%-[Cc]ookie: (%S+)"))
        local s = c.status().loaded
        ngx.say(s.pages, " ", s.opted_out, " ", s.unknown, " ", s.trial)
})
--- response_body
0 11 3600 0 trial
0 11 3600 0 auth:PHPSESSID
1 11 3600 0
1 11 3600 0
0 11 3600 0 site=1 setcookie:PHPSESSID
0 11 3600 0 cache-control
1 11 3600 1 _ga=1
0 0 0 1



=== TEST 20: WooCommerce's "recently viewed" list: ignored where the site says so, and hidden from the site whatever it says
--- http_config
    cfm_cache_policy $TEST_NGINX_HTML_DIR/viewed;
    cfm_cache_hide_consent on;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        location / { return 200 "[$http_cookie]"; }
        location /product { add_header Set-Cookie "woocommerce_recently_viewed=7; path=/"; return 200 "[$http_cookie]"; }
    }
--- user_files eval
::p(["viewed", $::VIEWED])
--- config eval
q{
    location /c/ {
        rewrite ^/c(/.*)$ $1 break;
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        proxy_set_header Cookie $cfm_cache_cookie;
        header_filter_by_lua_block { ngx.header["X-Says"] = require("c").answer(tonumber(ngx.var.arg_v), "", 1) }
    }
} . ::t(q{
        local V = "Cookie: a=1; woocommerce_recently_viewed=9%7C8\r\n"
        for _, h in ipairs({ "a", "b" }) do
            local H = "Host: " .. h .. ".test\r\n" .. V
            ngx.say(body("GET /page", H), " / ", body("GET /page", H .. "Cookie: woocommerce_items_in_cart=1\r\n"))
            local all, b = c.ask("GET /c/product?v=" .. (h == "a" and 11 or 12), H)
            ngx.say(all:match("X%-Says: ([^\r]*)"), " ", all:match("Set%-Cookie: (%S*)") or "-", " ", b)
        end
        ngx.say(c.status().loaded.viewed)
})
--- response_body
1 11 60 0 / 0 11 60 0 auth:woocommerce_items_in_cart
1 11 60 1 - [a=1]
0 12 60 0 auth:woocommerce_recently_viewed / 0 12 60 0 auth:woocommerce_recently_viewed
0 12 60 0 site=1 setcookie:woocommerce_recently_viewed woocommerce_recently_viewed=7; [a=1]
1
