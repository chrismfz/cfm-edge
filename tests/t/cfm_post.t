# ngx_cfm (modules/ngx_cfm/src/post.rs): cfm_post (NATIVE-FLOW.md, step 4). Who may have what is kept, how much of it, and what goes when
# there is no room are modules/cfm_flow's tests; CFM's whole way through a challenge is tests/cfm-conf.sh's ("a POST through a challenge").
#   1-3   without it; what the directive refuses at -t;
#   4-6   there and back: the address byte for byte, the type, the body (small, large, in pieces); only for its own path;
#   7     whose it is: another host's, another client's, a second time; a form on a page that came back itself;
#   8     what is not kept;
#   9     what does not get it: a POST, a GET with a body or half of one, one whose body was not read;
#   10    compare;
#   11    a reload keeps what waits;
#   12    there is no room;
#   13    what a path with a line end in it becomes.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(2);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $LUA = q{
    client_body_buffer_size 1m;
    set_real_ip_from unix:;
    real_ip_header X-IP;
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            int kill(int pid, int sig);
            int cfm_native_status_v1(unsigned char *out, size_t cap);
            typedef struct { const unsigned char *data; size_t len; } cfm_post_str_t;
            int cfm_post_keep_v1(void *r, unsigned char *token);
            int cfm_post_back_v1(void *r, cfm_post_str_t *body, cfm_post_str_t *uri);
            int cfm_post_same_v1(void *r, const cfm_post_str_t *token, const cfm_post_str_t *theirs, int n);
        ]]
        local C, tok, two = ffi.C, ffi.new("unsigned char[38]"), ffi.new("cfm_post_str_t[2]")
        local function r() return require("resty.core.base").get_request() end
        function keep() local rc = C.cfm_post_keep_v1(r(), tok) return rc, rc == 1 and ffi.string(tok, 38) or "-" end
        function back()
            local rc = C.cfm_post_back_v1(r(), two, two + 1)
            if rc ~= 1 then return rc end
            return rc, ffi.string(two[0].data, two[0].len), ffi.string(two[1].data, two[1].len)
        end
        function same(...)
            local a, c = { ... }, ffi.new("cfm_post_str_t[5]")
            for i = 1, 5 do c[i - 1].data, c[i - 1].len = ffi.cast("const unsigned char *", a[i]), #a[i] end
            return C.cfm_post_same_v1(r(), c, c + 1, 4)
        end
        function status(...)
            local b = ffi.new("unsigned char[8192]")
            local st = require("cjson").decode(ffi.string(b, C.cfm_native_status_v1(b, 8192))).post
            local o = {}
            for _, k in ipairs { ... } do o[#o + 1] = k .. "=" .. tostring(st[k]) end
            return table.concat(o, " ")
        end
        function reload()
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
            assert(C.kill(tonumber(f:read("*l")), 1) == 0)
            f:close()
        end
        -- one request on a connection of its own: the answer's body
        function send(head, body, more, old)
            local s = ngx.socket.tcp() s:settimeout(3000)
            assert(s:connect("unix:" .. ngx.config.prefix() .. "html/e.sock"))
            if old then assert(s:send(head .. "\r\n")) return s:receive("*a") or "" end
            assert(s:send(head .. "Connection: close\r\n" .. (more or "") .. "\r\n" .. (body or "")))
            local a = s:receive("*a") or "" s:close()
            return (a:gsub("^.-\r\n\r\n", ""):gsub("\n$", ""))
        end
        function post(uri, body, o)
            o = o or {}
            return send("POST " .. uri .. " HTTP/1.1\r\nHost: " .. (o.host or "a.example") .. "\r\nX-IP: " .. (o.ip or "192.0.2.1") .. "\r\n" ..
                (o.type == false and "" or "Content-Type: " .. (o.type or "text/plain") .. "\r\n"), body, (o.more or "") .. "Content-Length: " .. #body .. "\r\n")
        end
        function get(uri, o)
            o = o or {}
            return send((o.method or "GET") .. " " .. uri .. " HTTP/1.1\r\nHost: " .. (o.host or "a.example") .. "\r\nX-IP: " .. (o.ip or "192.0.2.1") .. "\r\n", o.body, o.more)
        end
        function with(uri, t) return uri .. (uri:find("?", 1, true) and "&" or "?") .. "cfm_rt=" .. t end
        function md5(s) return ngx.md5(s):sub(1, 6) end
    }
};
# the edge: a POST is kept, and its token is the answer; a GET with one goes on to the site, which says what it was sent
our $EDGE = q{
    server {
        listen unix:$TEST_NGINX_HTML_DIR/s.sock;
        client_max_body_size 8m;
        chunked_transfer_encoding off;
        location / { content_by_lua_block {
            ngx.req.read_body()
            local b, h = ngx.req.get_body_data() or "", ngx.req.get_headers()
            ngx.say(ngx.var.request_method, " ", ngx.var.request_uri, " ", h["Content-Type"] or "-", " ", h["Content-Length"] or "-", " ", #b, " ", md5(b))
        } }
    }
    server {
        listen unix:$TEST_NGINX_HTML_DIR/e.sock;
        client_max_body_size 8m;
        chunked_transfer_encoding off;
        location / {
            access_by_lua_block {
                if ngx.var.http_x_unread then ngx.say(back()) return ngx.exit(200) end
                ngx.req.read_body()
                if ngx.req.get_method() == "POST" and not ngx.var.http_x_back then
                    local rc, t = keep()
                    ngx.say(rc == 1 and t or rc)
                    return ngx.exit(200)
                end
                local rc, body, uri = back()
                ngx.header["X-Back"] = rc
                if rc == 1 then
                    assert(body == ngx.req.get_body_data() and uri == ngx.var.http_x_uri or not ngx.var.http_x_uri)
                    assert(ngx.req.get_method() == "POST" and ngx.var.request_method == "POST")
                    ngx.var.seen = ngx.var.uri .. " " .. (ngx.var.args or "-")
                end
            }
            set $seen "";
            proxy_pass http://unix:$TEST_NGINX_HTML_DIR/s.sock:;
        }
    }
};
sub http { my ($size) = @_; $LUA . ($size ? "    cfm_post $size;
" : "") . $EDGE }

run_tests();

__DATA__

=== TEST 1: without it
--- http_config eval: main::http("")
--- config
    location = /t { content_by_lua_block { ngx.say(status("state")) ngx.say(post("/a", "x")) ngx.say(same("n", "", "", "", "")) } }
--- request
GET /t
--- response_body
state=off
-1
-1



=== TEST 2: too small
--- http_config
    cfm_post 64k;
--- config
--- must_die
--- error_log
"cfm_post" directive has an invalid size (1m to 1g)



=== TEST 3: twice
--- http_config
    cfm_post 1m;
    cfm_post 1m;
--- config
--- must_die
--- error_log
"cfm_post" directive is duplicate



=== TEST 4: there and back, byte for byte
--- http_config eval: main::http("16m")
--- config
    location = /t { content_by_lua_block {
        for _, u in ipairs { "/a", "/a?x=1&y=%20&z", "/%CE%B1/%2e%2e%2Fb%20c?q=%3C'\"", "//two//slashes?a=b?c=d", "/dir/", "/x.php/info?&&=", "/a?" } do
            local t = post(u, "body of " .. u)
            local want = "POST " .. u .. " text/plain " .. #("body of " .. u) .. " " .. #("body of " .. u) .. " " .. md5("body of " .. u)
            local got = get(with(u, t), { more = "X-Uri: " .. u .. "\r\n" })
            ngx.say(#t, " ", got == want and "ok" or (got .. " / " .. want))
        end
        ngx.say(status("kept", "back", "waiting", "not_theirs", "refused", "pushed_out", "failed"))
    } }
--- request
GET /t
--- response_body
38 ok
38 ok
38 ok
38 ok
38 ok
38 ok
38 ok
kept=7 back=7 waiting=0 not_theirs=0 refused=0 pushed_out=0 failed=0



=== TEST 5: every length and type, also a body that comes in pieces
--- http_config eval: main::http("16m")
--- config
    location = /t { content_by_lua_block {
        local bad = 0
        for i, n in ipairs { 1, 4000, 4096, 65536, 70000, 334 * 1024, 512 * 1024 } do
            local b = {}
            for k = 1, math.ceil(n / 5) do b[k] = string.char((k * 7 + i) % 256, k % 251, 0, 10, 13) end
            b = table.concat(b):sub(1, n)
            local ty = ({ "application/x-www-form-urlencoded; charset=UTF-8", "Application/JSON", "multipart/form-data; boundary=\"--x y\"" })[i % 3 + 1]
            local got = get(with("/f", post("/f", b, { type = ty })))
            if got ~= "POST /f " .. ty .. " " .. n .. " " .. n .. " " .. md5(b) then bad = bad + 1 ngx.say(got:sub(1, 200)) end
        end
        -- sent in chunks: it has a length when it comes back
        local t = send("POST /c HTTP/1.1\r\nHost: a.example\r\nX-IP: 192.0.2.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n", "3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n")
        ngx.say(get("/c?cfm_rt=" .. t))
        ngx.say(bad, " ", status("kept", "back", "waiting"))
    } }
--- request
GET /t
--- response_body_like chop
^POST /c text/plain 7 7 [0-9a-f]{6}
0 kept=8 back=8 waiting=0$



=== TEST 6: the path and the arguments that everything behind it reads
--- http_config eval
main::http("16m") =~ s/proxy_pass .*?;/content_by_lua_block { ngx.say(ngx.var.seen, " | ", ngx.var.uri, " | ", ngx.var.args or "-", " | ", ngx.var.arg_x or "-", " | ", ngx.var.content_length, " | ", ngx.var.content_type, " | ", ngx.var.is_args) }/r
--- config
    location = /t { content_by_lua_block {
        ngx.say(get(with("/%61%20b?x=1&y=2", post("/%61%20b?x=1&y=2", "abc"))))
        ngx.say(get(with("/none", post("/none", "abc"))))
        -- only with the path that was sent, byte for byte
        for _, u in ipairs { "/other.php", "/%6fne.css", "//one.css", "/one.css/", "http://a.example" } do
            ngx.say(u, " ", (get(with(u, post("/one.css?x=3", "abcd"))):gsub("n%x%x%x%x%x%x+", "TOKEN")))
        end
        ngx.say(status("back", "unfit"))
    } }
--- request
GET /t
--- response_body
/a b x=1&y=2 | /a b | x=1&y=2 | 1 | 3 | text/plain | ?
/none - | /none | - | - | 3 | text/plain | 
/other.php  | /other.php | cfm_rt=TOKEN | - | nil | nil | ?
/%6fne.css  | /one.css | cfm_rt=TOKEN | - | nil | nil | ?
//one.css  | /one.css | cfm_rt=TOKEN | - | nil | nil | ?
/one.css/  | /one.css/ | cfm_rt=TOKEN | - | nil | nil | ?
http://a.example  | / | cfm_rt=TOKEN | - | nil | nil | ?
back=2 unfit=5



=== TEST 7: whose it is, and once
--- http_config eval: main::http("16m")
--- config
    location = /t { content_by_lua_block {
        local t = post("/a", "abc")
        local function is(o, u) return get(with(u or "/a", t), o):match("^%u+ ") end
        ngx.say("another client: ", is { ip = "192.0.2.2" })
        ngx.say("another host: ", is { host = "b.example" })
        ngx.say("another token: ", get("/a?cfm_rt=" .. t:sub(1, 37) .. (t:sub(38) == "0" and "1" or "0")):match("^%u+ "))
        ngx.say("the Lua's own: ", get("/a?cfm_rt=0123456789abcdef0123456789abcdef"):match("^%u+ "))
        ngx.say("theirs: ", is())
        ngx.say("again: ", is())
        ngx.say(status("back", "not_theirs"))
        -- a form without an address of its own, on a page that came back this way: the old token is in its address, in front
        local u = "/a?cfm_rt=" .. t
        local t2 = post(u, "defg")
        ngx.say("a second challenge: ", (get(u .. "&cfm_rt=" .. t2):gsub("n%x+", "OLD")))
        -- another visitor's IPv6 address in the same /64 is another client
        t = post("/a", "abc", { ip = "2001:db8::1" })
        ngx.say("the same /64: ", is { ip = "2001:db8::2" }, is { ip = "2001:db8::1" })
    } }
--- request
GET /t
--- response_body_like chop
^another client: GET 
another host: GET 
another token: GET 
the Lua's own: GET 
theirs: POST 
again: GET 
back=1 not_theirs=4
a second challenge: POST /a\?cfm_rt=OLD text/plain 4 4 [0-9a-f]{6}
the same /64: GET POST $



=== TEST 8: what is not kept
--- http_config eval: main::http("16m")
--- config
    location = /t { content_by_lua_block {
        ngx.say("no type: ", post("/a", "abc", { type = false }))
        ngx.say("another type: ", post("/a", "abc", { type = "application/octet-stream" }))
        ngx.say("no body: ", post("/a", ""))
        ngx.say("too long: ", post("/a", ("x"):rep(512 * 1024 + 1)))
        ngx.say("in a file: ", post("/a", ("x"):rep(1024 * 1024 + 100)))
        ngx.say(status("kept", "refused", "failed"))
    } }
--- request
GET /t
--- response_body
no type: 0
another type: 0
no body: 0
too long: 0
in a file: 0
kept=0 refused=0 failed=0



=== TEST 9: what does not get it
--- http_config eval: main::http("16m")
--- config
    location = /t { content_by_lua_block {
        local t = post("/a", "abc")
        local u = "/a?cfm_rt=" .. t
        ngx.say("a GET with a body: ", get(u, { more = "Content-Length: 2\r\n", body = "hi" }):match("^%u+ "))
        ngx.say("in chunks: ", get(u, { more = "Transfer-Encoding: chunked\r\n", body = "0\r\n\r\n" }):match("^%u+ "))
        ngx.say("a HEAD: ", get(u, { method = "HEAD" }) == "" and "nothing")
        ngx.say("a POST: ", post(u, "xy", { more = "X-Back: 1\r\n" }):match(" 2 2 ") and "its own body")
        ngx.say("HTTP/0.9: ", #send("GET " .. u, "", nil, true) > 0 and "an answer")
        ngx.say("not read: ", get(u, { more = "X-Unread: 1\r\n" }))
        ngx.say("the GET: ", (get(u, { more = "Content-Length: 0\r\nContent-Type: a/b\r\n" }):gsub(" %x+$", "")))
        ngx.say(status("back", "failed", "unfit"))
    } }
--- request
GET /t
--- response_body
a GET with a body: GET 
in chunks: GET 
a HEAD: nothing
a POST: its own body
HTTP/0.9: an answer
not read: 0
the GET: POST /a text/plain 3 3
back=1 failed=0 unfit=6



=== TEST 10: compared
--- http_config eval
main::http("16m") =~ s/local rc, body, uri = back\(\)/if ngx.var.arg_what then local w = ngx.unescape_uri(ngx.var.arg_what) ngx.say(same(ngx.var.arg_cfm_rt, w == "uri" and "\/b" or "\/a?z=1", w == "path" and "\/b" or "\/a", w == "type" and "a\/b" or "text\/plain", w == "body" and "abd" or "abc")) return ngx.exit(200) end local rc, body, uri = back()/r
--- config
    location = /t { content_by_lua_block {
        for _, w in ipairs { "none", "uri", "path", "type", "body" } do ngx.say(w, " ", get("/a?what=" .. w .. "&cfm_rt=" .. post("/a?z=1", "abc"))) end
        local t = post("/a?z=1", "abc")
        ngx.say("another's ", get("/a?what=none&cfm_rt=" .. t, { ip = "192.0.2.9" }))
        ngx.say("no token ", get("/a?what=none&cfm_rt=x"))
        ngx.say(status("same", "differ", "back", "waiting", "failed", "gone"))
    } }
--- request
GET /t
--- response_body
none 0
uri 1
path 1
type 1
body 1
another's 1
no token 1
same=1 differ=4 back=0 waiting=1 failed=0 gone=2
--- error_log
[cfm] post_differ in=uri
[cfm] post_differ in=path
[cfm] post_differ in=type
[cfm] post_differ in=body



=== TEST 11: a reload
--- http_config eval: main::http("16m")
--- config
    location = /t { content_by_lua_block {
        local t = post("/a", ("r"):rep(100000))
        reload() ngx.sleep(1)
        ngx.say((get("/a?cfm_rt=" .. t):gsub(" %x+$", "")))
        ngx.say(status("kept", "back", "waiting"))
    } }
--- request
GET /t
--- response_body
POST /a text/plain 100000 100000
kept=1 back=1 waiting=0
--- timeout: 5



=== TEST 12: no room
--- http_config eval: main::http("1m")
--- config
    location = /t { content_by_lua_block {
        ngx.say("half of it at the most: ", post("/a", ("x"):rep(512 * 1024)))
        local first = post("/a", ("x"):rep(60000), { ip = "192.0.2.100" })
        local last
        for i = 1, 40 do last = post("/a", ("y"):rep(60000), { ip = "192.0.2." .. i }) end
        ngx.say("the first: ", get("/a?cfm_rt=" .. first, { ip = "192.0.2.100" }):match("^%u+"))
        ngx.say("the last: ", get("/a?cfm_rt=" .. last, { ip = "192.0.2.40" }):match("^%u+"))
        ngx.say(status("kept", "refused", "pushed_out", "waiting"))
    } }
--- request
GET /t
--- response_body_like chop
^half of it at the most: 0
the first: GET
the last: POST
kept=41 refused=1 pushed_out=2[0-9] waiting=1[0-9]$



=== TEST 13: a line end in the path stays escaped, whatever comes with the token
--- http_config eval
main::http("16m") =~ s/ngx\.req\.read_body\(\)\s+if ngx\.req\.get_method/ngx.req.read_body() if ngx.var.arg_cut then ngx.req.set_uri_args((ngx.var.args:gsub("cut=1&?", ""))) end if ngx.req.get_method/r
--- config
    location = /t { content_by_lua_block {
        local p = "/x%20HTTP/1.1%0d%0aHost:%20b%0d%0a%0d%0aGET%20/y%20HTTP/1.1%0d%0aX:%20z"
        -- what cfm.lua does with cfm_nc: the arguments change, and nginx makes the address anew
        for _, u in ipairs { "/a", p } do
            ngx.say((get(u .. "?cut=1&cfm_rt=" .. post(p, "abc")):gsub("n%x%x%x%x%x%x+", "TOKEN"):gsub(" %x+$", "")))
        end
        ngx.say(status("back", "unfit"))
    } }
--- request
GET /t
--- response_body
GET /a?cfm_rt=TOKEN - - 0
POST /x%20HTTP/1.1%0D%0AHost:%20b%0D%0A%0D%0AGET%20/y%20HTTP/1.1%0D%0AX:%20z text/plain 3 3
back=1 unfit=1
