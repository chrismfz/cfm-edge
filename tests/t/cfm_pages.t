# ngx_cfm (modules/ngx_cfm/src/cache.rs `way`, get.rs): the pages of a site that has them in the Site Cache, without cfm.lua (NATIVE-FLOW.md,
# step 5.4, second dose). The rules are modules/cfm_cache's tests', the remembered pages its marks.rs'; that CFM's real config and Lua come to the same
# is tests/cfm-conf.sh's. This is the way:
#   1     fetched, then a copy; what has to be asked of the site; one that cannot be stored is remembered; a trial; a purge;
#   2     after a wait for the daemon, and a refusal by it: no copy is given;
#   3     a cleared client gets its own new cookie, with a copy too, and no copy has one;
#   4     a hit of the WAF (one that is only logged too), a form that comes back: cfm.lua's;
#   5     a request that nginx sent on inside (X-Accel-Redirect, a rewrite, an error_page) is not stored as another page;
#   6     many at once, on kept connections, every one answered and none left open;
#   7     who asked is gone: in the wait, and while the site answers;
#   8     a configuration without the page cache's variables, or with other locations: cfm.lua's;
#   9     MICRO_CACHE_ENFORCE = 0;
#   10    what one worker remembers the other knows; 11, and a reload does not forget;
#   12    a page that had a copy: a 5xx is not remembered, a 404 is; a site in trouble only for 5 s;
#   13    an old copy at once, and the new one fetched behind it;
#   14    without the cookies' guard a cleared client passes the cache by;
#   15    a configuration with other locations leaves the site to cfm.lua;
#   16    a request that the WAF has something against (mode `all`, hit.rs): no copy, and the log says why.
use Test::Nginx::Socket 'no_plan';
use Digest::SHA 'sha256', 'sha256_hex';
use FindBin;
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(2);
worker_connections(4096);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $TOKEN = "0123456789abcdef0123456789abcdef";
sub file { my ($magic, $rows) = @_; my $about = "1 1700000000"; "$magic $about " . sha256_hex("$about\n$rows") . "\n$rows" }
our $TABLES = do { local (@ARGV, $/) = ("$FindBin::Bin/../front.bin"); <> };
our @SWITCHES = ("s cookie_refresh 1", "s cookie_life 3600", "s cadence 0", "s policies 1");
sub node { my @l = (@main::SWITCHES, @_); file("CFMNODE1", join("", map { "$_\n" } @l) . "end " . @l . "\n") }
our $RULES = '{"version": 1, "window": 32768, "rules": [{"id": 301, "tag": "T301", "mode": "logonly", "tags": ["WAF_SQLI"], "cfm": {"pos": 60}, "phase": "request", '
    . '"where": [{"t": "query"}], "match": [{"op": "pm", "v": ["union"]}]}]}';
our $SITES = "h a.test 11 1 60 0\nh slow.test 12 1 60 0\nh block.test 13 1 60 0\nh trial.test 14 1 3600 0\nm 1\nh long.test 15 1 3600 0\no 30\nh old.test 16 1 5 0\no 30\nend 6\n";
our ($CRT, $KEY) = do { my $d = `mktemp -d`; chomp $d;
    system("openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=a.test -keyout $d/k -out $d/c >/dev/null 2>&1") == 0 or die "no certificate";
    my @f = map { local (@ARGV, $/) = ("$d/$_"); <> } "c", "k"; system("rm", "-rf", $d); @f };
our @FILES = (["t.bin", $TABLES], ["n", node("s site_cache 1", "s micro_cache 1")], ["x", file("CFMEXCL1", "end 0\n")], ["c", file("CFMCACHE1", $SITES)],
    ["token.lua", "return \"$TOKEN\"\n"], ["rules.json", $RULES], ["crt", $CRT], ["key", $KEY]);

our $MICRO = join "", map { qq{
    location \@cfm_micro_${_}s { internal; cfm_flow off; access_by_lua_block { return }
        set \$cfm_upstream cfm_apache_micro; set \$tier $_;
        proxy_pass http://127.0.0.1:\$TEST_NGINX_RAND_PORT_2; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Host \$host;
        proxy_cache pages; proxy_cache_bypass \$cfm_cache_skip; proxy_no_cache \$cfm_cache_skip \$cfm_sc_unsafe; proxy_ignore_headers Set-Cookie;
        proxy_cache_valid 200 2s; proxy_cache_use_stale updating; proxy_cache_key "g\$cfm_cache_gen|\$host\$request_uri"; proxy_cache_lock on; } } } 60, 300, 3600, 86400;
our $VARS = q{
    set $cfm_upstream "cfm_apache"; set $cfm_pass "-"; set $cfm_lua_ms "-"; set $cfm_micro_why "-"; set $cfm_flow ""; set $cfm_origin_conf "1"; set $cfm_middle "";
    set $cfm_cache_skip "1"; set $cfm_cache_gen "0"; set $cfm_force_challenge ""; set $cfm_body_buffered "1"; set $cfm_edge_sc ""; set $cf_xfp $scheme; set $tier "-";
};
our $PAGES = q{ set $cfm_micro_conf ""; set $cfm_micro_max "86400"; set $cfm_sc_unsafe "1"; };
our $HTTP = q{
    lua_shared_dict seen 1m;
    set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
    cfm_node $TEST_NGINX_HTML_DIR/n interval=100ms;
    cfm_waf_excludes $TEST_NGINX_HTML_DIR/x;
    cfm_cache_policy $TEST_NGINX_HTML_DIR/c interval=100ms; cfm_cache_keep on;
    cfm_waf_rules $TEST_NGINX_HTML_DIR/rules.json;
    cfm_throttle on;
    cfm_ask $TEST_NGINX_HTML_DIR/d.sock token=$TEST_NGINX_HTML_DIR/token.lua copies=64k timeout=300ms;
    map $http_x_front $front { default on; }
    map $http_x_mode $middle { default on; all all; }
    cfm_middle $middle;
    map $http_upgrade $cfm_ws_upgrade { default ""; websocket websocket; }
    proxy_cache_path $TEST_NGINX_HTML_DIR/../pages keys_zone=pages:1m;
    init_by_lua_block {
        ffi, base = require "ffi", require "resty.core.base"
        ffi.cdef [[
            void cfm_hit_told_v1(uint32_t push_secs, int redirect); void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget); int cfm_native_status_v1(unsigned char *out, size_t cap);
            typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;
            int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len, int strip, cfm_cache_v1_t *out);
            int cfm_cache_keep_v1(void *r, int64_t secs); int cfm_cache_old_v1(void *r, int64_t secs); int kill(int pid, int sig);
            int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len, const unsigned char *scope, size_t scope_len,
                const unsigned char *secret, size_t secret_len, int64_t exp, unsigned char *out, size_t cap);
        ]]
        -- what CFM's header filter does
        function filter()
            local v, o = ngx.var, ffi.new("cfm_cache_v1_t")
            if v.cfm_upstream ~= "cfm_apache_micro" then return end
            v.cfm_sc_unsafe = "1"
            local edge = v.cfm_edge_sc
            local rc = ffi.C.cfm_cache_answer_v1(base.get_request(), tonumber(v.cfm_cache_gen:match("^t2(%d+)$")) or 0, edge, #edge, 1, o)
            if rc >= 0 and o.site == 0 then v.cfm_sc_unsafe = "" end
            -- (the others' copies are good for the location's 2 s)
            if rc == 1 and v.host == "old.test" then ffi.C.cfm_cache_keep_v1(base.get_request(), o.ttl) ffi.C.cfm_cache_old_v1(base.get_request(), o.old) end
        end
        -- a request over TLS: status, body, what the headers say
        function ask(host, path, more, keep)
            local s = assert(ngx.socket.tcp())
            s:settimeout(5000)
            assert(s:connect("127.0.0.1", tonumber(ngx.var.tls_port)))
            assert(s:sslhandshake(nil, host, false))
            assert(s:send((more and more.method or "GET") .. " " .. path .. " HTTP/1.0\r\nHost: " .. host .. "\r\nCF-Connecting-IP: " .. (more and more.ip or "203.0.113.9") .. "\r\n" .. (more and more[1] or "") .. "\r\n"))
            if keep then return s end
            local h, b = (assert(s:receive("*a"))):match("^(.-\r\n)\r\n(.*)$")
            s:close()
            return b:gsub("\n", ""), h:match("X%-Says: ([^\r]*)") or h:match("^HTTP/%S+ (%d+)"), h
        end
        -- what became of it in the cache, and what it says
        function how(host, path)
            local body, says, h = ask(host, path)
            return (h:match("X%-Cache: ([^\r]*)") or "-") .. " " .. says, body, h:match("X%-Pid: (%d+)")
        end
        function two(host, path, more)
            local a, x = ask(host, path, more) local b, y = ask(host, path, more)
            ngx.say(path, " ", a == b and "copy" or "site", " [", x, "] [", y, "]")
        end
        -- this server's connections that are not closed
        function left()
            local n, port = 0, (":%04X"):format(tonumber(ngx.var.tls_port))
            for l in io.lines("/proc/net/tcp") do if l:match("^%s*%d+: %x+(:%x+) %x+:%x+ 0[18]") == port then n = n + 1 end end
            return n .. " left"
        end
        function flow()
            local b = ffi.new("unsigned char[16384]")
            local s = require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 16384))).flow
            local l = {}
            for k, v in pairs(s) do if (k:find("^left_") or k:find("^get_")) and v > 0 and k ~= "get_failed_at" then l[#l + 1] = k .. "=" .. v end end
            table.sort(l) return table.concat(l, " ")
        end
    }
    init_worker_by_lua_block { ffi.C.cfm_waf_told_v1(1, 1000, 2048) ffi.C.cfm_hit_told_v1(60, 1) }
    server { listen unix:$TEST_NGINX_HTML_DIR/d.sock; location / { content_by_lua_block {
        local h = ngx.var.arg_host or ""
        if h == "slow.test" then ngx.sleep(0.1) end
        local b = h == "block.test" and '{"ip_action":"block","vhost_action":"allow"}' or '{"ip_action":"allow","vhost_action":"allow"}'
        ngx.header["Content-Length"] = #b ngx.print(b)
    } } }
    # the site: every answer another one
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2; location / { content_by_lua_block {
        local u, d = ngx.var.uri, ngx.shared.seen
        if u == "/flip" and d:incr("flip" .. ngx.var.arg_s, 1, 0) > 1 then ngx.status = tonumber(ngx.var.arg_s)
        elseif u:find("^/own") then ngx.header["Set-Cookie"] = "PHPSESSID=1" elseif u == "/ad" then ngx.header["Set-Cookie"] = "_ga=1" elseif u == "/gone" then ngx.status = 404
        elseif u == "/ill" then ngx.status = 503 elseif u == "/sent" then ngx.header["X-Accel-Redirect"] = "/other" elseif u == "/late" then ngx.sleep(0.3) end
        ngx.say(u, " ", d:incr("site", 1, 0))
    } } }
};
our $TLS = q~
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate $TEST_NGINX_HTML_DIR/crt; ssl_certificate_key $TEST_NGINX_HTML_DIR/key;
~ . $VARS . $PAGES . q~
        cfm_clear_guard on;
        cfm_flow front $front;
        access_by_lua_block { ngx.header["X-Lua"] = "ran" }
        header_filter_by_lua_block { filter() }
        add_header X-Says "$cfm_upstream $tier $cfm_cache_gen $cfm_micro_why $sent_http_x_lua$sent_http_x_cfm_action" always;
        add_header X-Cache "$upstream_cache_status" always; add_header X-Pid "$pid" always;
        location /moved/ { rewrite ^/moved(/.*)$ $1 last; }
        location = /denied { error_page 403 = /instead; return 403; }
        location / { set $cfm_micro_conf "1"; proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; proxy_set_header Host $host; }
        location /app/ { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; proxy_set_header Host $host; }
~ . $MICRO . "}";
# the cases' own server, where the questions are asked from
sub t { my ($lua) = @_; 'set $tls_port $TEST_NGINX_RAND_PORT_1; location = /t { content_by_lua_block { ' . $lua . ' } }' }

add_block_preprocessor(sub {
    my $b = shift;
    my $http = $main::HTTP;
    # a case that is not about a daemon that is late, and asks so much at once that a busy machine's is: what it would refuse passes then
    if (defined $b->patient) { $http =~ s/timeout=300ms/timeout=8s/ or die "no cfm_ask timeout to change" }
    $b->set_value("http_config", $http . ($b->tls // $main::TLS));
    $b->set_value("user_files", [@main::FILES]) unless defined $b->user_files;
    $b->set_value("request", "GET /t") unless defined $b->request;
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: a copy, or why not
--- config eval
main::t(q{
    two("a.test", "/page") two("a.test", "/ad") two("long.test", "/page") two("a.test", "/page", { "", method = "HEAD" })
    -- remembered as not to be stored: the second does not wait for the cache. One in trouble is, for 5 s
    two("a.test", "/own") two("a.test", "/gone") two("a.test", "/ill")
    ask("a.test", "/gone?x=" .. ("y"):rep(3000)) two("a.test", "/gone?x=1")
    two("a.test", "/in", { "Cookie: wordpress_logged_in_x=1\r\n" }) two("a.test", "/app/x") two("a.test", "/ws", { "Upgrade: websocket\r\n" })
    two("trial.test", "/page") two("trial.test", "/in", { "Cookie: PHPSESSID=1\r\n" })
    ngx.say(flow())
})
--- response_body
/page copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
/ad copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
/page copy [cfm_apache_micro 86400 t215 - allow] [cfm_apache_micro 86400 t215 - allow]
/page copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
/own site [cfm_apache_micro 60 t211 - allow] [cfm_apache - 0 uncacheable:setcookie:PHPSESSID allow]
/gone site [cfm_apache_micro 60 t211 - allow] [cfm_apache - 0 uncacheable:status:404 allow]
/ill site [cfm_apache_micro 60 t211 - allow] [cfm_apache - 0 uncacheable:status:503 allow]
/gone?x=1 site [cfm_apache_micro 60 t211 - allow] [cfm_apache - 0 uncacheable:status:404 allow]
/in site [cfm_apache - 0 auth:wordpress_logged_in_x allow] [cfm_apache - 0 auth:wordpress_logged_in_x allow]
/app/x site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
/ws site [cfm_apache - 0 websocket allow] [cfm_apache - 0 websocket allow]
/page site [cfm_apache - t214 trial allow] [cfm_apache - t214 trial allow]
/in site [cfm_apache - 0 auth:PHPSESSID allow] [cfm_apache - 0 auth:PHPSESSID allow]
get_page=13 get_site=27
--- no_error_log
[error]



=== TEST 2: after the daemon's answer
--- config eval
main::t(q{
    two("slow.test", "/page") two("slow.test", "/own") two("block.test", "/page") ngx.say(flow())
})
--- response_body
/page copy [cfm_apache_micro 60 t212 - allow] [cfm_apache_micro 60 t212 - allow]
/own site [cfm_apache_micro 60 t212 - allow] [cfm_apache - 0 uncacheable:setcookie:PHPSESSID allow]
/page copy [cfm_block - 0 - block] [cfm_block - 0 - block]
get_page=3 get_refused=2 get_site=4
--- no_error_log
[error]



=== TEST 3: a cleared client
--- config eval
main::t(q{
    local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
    local function with(ip)
        local n = ffi.C.cfm_clear_mint_v1(ip, #ip, "a.test", 6, "web", 3, key, #key, ngx.time() + 60, b, 4096)
        return { "Cookie: cfm_clearance=" .. ffi.string(b, n) .. "\r\n", ip = ip }
    end
    local said, pages = {}, {}
    for _, ip in ipairs { "203.0.113.9", "203.0.113.12", "203.0.113.9" } do
        local page, says, h = ask("a.test", "/page", with(ip))
        local n, c = 0
        for line in h:gmatch("Set%-Cookie: ([^\r]*)") do n, c = n + 1, line end
        ngx.say(says, " ", n, " ", c and c:match("^cfm_clearance=[%w_-]+; Path=/; Max%-Age=3600; HttpOnly; SameSite=Lax; Secure$") and "its own" or c, " ", said[c] and "again" or "new")
        said[c], pages[page] = true, true
    end
    local page, says, h = ask("a.test", "/page")
    pages[page] = true
    local n = 0 for _ in pairs(pages) do n = n + 1 end
    ngx.say(says, " ", h:find("Set-Cookie", 1, true) and "a cookie" or "no cookie", ", ", n, " page")
    local p = assert(io.popen("grep -rlE 'cfm_clearance|KEY' " .. ngx.config.prefix() .. "pages | wc -l; grep -rl cfm_clearance " .. ngx.config.prefix() .. "pages | wc -l"))
    ngx.say((p:read("*a"):gsub("%s+", " ")))
})
--- response_body
cfm_apache_micro 60 t211 - allow_cookie 1 its own new
cfm_apache_micro 60 t211 - allow_cookie 1 its own new
cfm_apache_micro 60 t211 - allow_cookie 1 its own new
cfm_apache_micro 60 t211 - allow no cookie, 1 page
1 0 
--- no_error_log
[error]



=== TEST 4: cfm.lua's
--- config eval
main::t(q{
    two("a.test", "/page?x=union") two("a.test", "/page?cfm_rt=1") ngx.say(flow())
})
--- response_body
/page?x=union site [cfm_apache - 0 - ran] [cfm_apache - 0 - ran]
/page?cfm_rt=1 site [cfm_apache - 0 - ran] [cfm_apache - 0 - ran]
left_form=2 left_hit=2



=== TEST 5: sent on inside
--- config eval
main::t(q{
    two("a.test", "/sent") two("a.test", "/other") two("a.test", "/moved/page") two("a.test", "/denied") two("a.test", "/page") two("a.test", "/instead")
})
--- response_body
/sent site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
/other copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
/moved/page site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
/denied site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
/page copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
/instead copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
--- no_error_log
[error]



=== TEST 6: many at once
--- patient
--- config eval
main::t(q{
    local n, bad = 0, 0
    local function one(i)
        local s = assert(ngx.socket.tcp())
        s:settimeout(8000)
        assert(s:connect("127.0.0.1", tonumber(ngx.var.tls_port)))
        assert(s:sslhandshake(nil, "a.test", false))
        for k = 1, 6 do
            local h, p = ({ "slow.test", "a.test", "block.test" })[(i + k) % 3 + 1], ({ "/page", "/own", "/p" .. i })[k % 3 + 1]
            assert(s:send("GET " .. p .. " HTTP/1.1\r\nHost: " .. h .. "\r\nCF-Connecting-IP: 203.0.113.9\r\n\r\n"))
            local line, len, chunked = assert(s:receive("*l"))
            while true do
                local l = assert(s:receive("*l"))
                if l == "" then break end
                len, chunked = tonumber(l:match("^Content%-Length: (%d+)")) or len, chunked or l:find("chunked", 1, true)
            end
            local body = ""
            if chunked then repeat local c = tonumber(s:receive("*l"), 16) body = body .. s:receive(c + 2) until c == 0 else body = s:receive(len) end
            n = n + 1
            if h == "block.test" and not line:find(" 403 ") or h ~= "block.test" and body:sub(1, #p) ~= p then bad = bad + 1 ngx.say(h, p, ": ", line, " ", body:sub(1, 40)) end
        end
        s:close()
    end
    local t = {}
    for i = 1, 80 do t[i] = ngx.thread.spawn(one, i) end
    for i = 1, 80 do local ok, err = ngx.thread.wait(t[i]) if not ok or err then ngx.say(ok, err) end end
    ngx.sleep(0.2)
    ngx.say(n, " ", bad, " ", left())
})
--- response_body
480 0 0 left
--- no_error_log
[error]



=== TEST 7: who asked is gone
--- config eval
main::t(q{
    local open = ask("a.test", "/late?open", nil, true) ngx.sleep(0.05) ngx.say(left()) open:close()
    for _, w in ipairs { { "slow.test", "/page", 0.03 }, { "a.test", "/late", 0.1 }, { "slow.test", "/late", 0.2 } } do
        for _ = 1, 5 do
            local s = ask(w[1], w[2], nil, true)
            ngx.sleep(w[3]) s:close()
        end
    end
    ngx.sleep(0.6)
    ngx.say(left())
    two("slow.test", "/late") two("a.test", "/page")
})
--- response_body
1 left
0 left
/late copy [cfm_apache_micro 60 t212 - allow] [cfm_apache_micro 60 t212 - allow]
/page copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
--- no_error_log
[error]



=== TEST 8: no page cache in the configuration
--- tls eval
$main::TLS =~ s/set \$cfm_micro_max "86400";//r
--- config eval
main::t(q{ two("a.test", "/page") ngx.say(flow()) })
--- response_body
/page site [cfm_apache - 0 - ran] [cfm_apache - 0 - ran]
left_pages=2
--- no_error_log
[error]



=== TEST 9: the node's switches
--- user_files eval
[map { $_->[0] eq "n" ? ["n", main::node("s site_cache 1", "s micro_cache 0")] : $_ } @main::FILES]
--- config eval
main::t(q{ two("a.test", "/page") two("a.test", "/in", { "Cookie: PHPSESSID=1\r\n" }) two("a.test", "/ws", { "Upgrade: websocket\r\n" }) ngx.say(flow()) })
--- response_body
/page site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
/in site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
/ws site [cfm_apache - 0 websocket allow] [cfm_apache - 0 websocket allow]
get_site=6
--- no_error_log
[error]



=== TEST 10: what one worker remembers the other knows
--- config eval
main::t(q{
    ask("a.test", "/own/m")
    local pids, workers, known, other = {}, 0, 0, 0
    for _ = 1, 60 do
        local s = {}
        for i = 1, 20 do s[i] = ask("a.test", "/own/m", nil, true) end
        for i = 1, 20 do
            local a = assert(s[i]:receive("*a"))
            s[i]:close()
            local pid = a:match("X%-Pid: (%d+)")
            if not pids[pid] then pids[pid], workers = true, workers + 1 end
            if a:find("uncacheable:setcookie:PHPSESSID", 1, true) then known = known + 1 else other = other + 1 end
        end
        if workers > 1 then break end
    end
    ngx.say(workers, " workers, ", known > 0 and "known" or "not known", ", ", other, " not")
})
--- response_body
2 workers, known, 0 not
--- no_error_log
[error]



=== TEST 11: a reload does not forget
--- config eval
main::t(q{
    local _, _, before = how("a.test", "/own")
    local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
    local master = tonumber(f:read("*l"))
    f:close()
    local old = {}
    for _ = 1, 40 do local _, _, pid = how("a.test", "/app/x") old[pid] = true end
    assert(ffi.C.kill(master, 1) == 0)
    local says, pid
    for _ = 1, 100 do
        ngx.sleep(0.05)
        says, _, pid = how("a.test", "/own")
        if not old[pid] then break end
    end
    ngx.say(old[pid] and "the old worker" or "a new worker", ": ", says)
})
--- response_body
a new worker: - cfm_apache - 0 uncacheable:setcookie:PHPSESSID allow
--- no_error_log
[error]



=== TEST 12: a page that had a copy, and a site in trouble
--- config eval
main::t(q{
    for _, s in ipairs { "503", "404" } do
        local a = how("a.test", "/flip?s=" .. s)
        ngx.sleep(3.2) -- (nginx counts whole seconds: 2 are over after 3)
        ngx.say(s, " [", a, "] [", (how("a.test", "/flip?s=" .. s)), "] [", (how("a.test", "/flip?s=" .. s)), "]")
    end
    how("a.test", "/ill") how("a.test", "/gone")
    ngx.say((how("a.test", "/ill")), ", ", (how("a.test", "/gone")))
    ngx.sleep(5.3)
    ngx.say((how("a.test", "/ill")), ", ", (how("a.test", "/gone")))
})
--- response_body
503 [MISS cfm_apache_micro 60 t211 - allow] [EXPIRED cfm_apache_micro 60 t211 - allow] [EXPIRED cfm_apache_micro 60 t211 - allow]
404 [MISS cfm_apache_micro 60 t211 - allow] [EXPIRED cfm_apache_micro 60 t211 - allow] [- cfm_apache - 0 uncacheable:status:404 allow]
- cfm_apache - 0 uncacheable:status:503 allow, - cfm_apache - 0 uncacheable:status:404 allow
MISS cfm_apache_micro 60 t211 - allow, - cfm_apache - 0 uncacheable:status:404 allow
--- no_error_log
[error]



=== TEST 13: an old copy, and the new one behind it
--- config eval
main::t(q{
    local a, first = how("old.test", "/page")
    ngx.sleep(6.2)
    local b, old = how("old.test", "/page")
    ngx.sleep(0.2)
    local c, new = how("old.test", "/page")
    ngx.say(a) ngx.say(b, " ", old == first and "the same" or "another") ngx.say(c, " ", new ~= first and "a new one" or "the same")
    ngx.say(left())
})
--- response_body
MISS cfm_apache_micro 60 t216 - allow
STALE cfm_apache_micro 60 t216 - allow the same
HIT cfm_apache_micro 60 t216 - allow a new one
0 left
--- no_error_log
[error]



=== TEST 14: without the cookies' guard
--- tls eval
$main::TLS =~ s/cfm_clear_guard on;//r
--- config eval
main::t(q{
    local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
    local ip = "203.0.113.9"
    local n = ffi.C.cfm_clear_mint_v1(ip, #ip, "a.test", 6, "web", 3, key, #key, ngx.time() + 60, b, 4096)
    two("a.test", "/page", { "Cookie: cfm_clearance=" .. ffi.string(b, n) .. "\r\n" }) two("a.test", "/page")
})
--- response_body
/page site [cfm_apache - 0 clearance allow_cookie] [cfm_apache - 0 clearance allow_cookie]
/page copy [cfm_apache_micro 60 t211 - allow] [cfm_apache_micro 60 t211 - allow]
--- no_error_log
[error]



=== TEST 15: other locations in the configuration
--- tls eval
$main::TLS =~ s/set \$cfm_micro_max "86400";/set \$cfm_micro_max "3600";/r
--- config eval
main::t(q{ two("a.test", "/page") two("a.test", "/app/x") ngx.say(flow()) })
--- response_body
/page site [cfm_apache - 0 - ran] [cfm_apache - 0 - ran]
/app/x site [cfm_apache - 0 - allow] [cfm_apache - 0 - allow]
get_site=2 left_pages=2
--- no_error_log
[error]



=== TEST 16: what the WAF has something against comes from no copy, and makes none
--- config eval
main::t(q{
    two("a.test", "/page?x=union", { "X-Mode: all\r\n" }) two("other.test", "/page?x=union", { "X-Mode: all\r\n" }) ngx.say(flow())
})
--- response_body
/page?x=union site [cfm_apache - 0 waf logonly] [cfm_apache - 0 waf logonly]
/page?x=union site [cfm_apache - 0 - logonly] [cfm_apache - 0 - logonly]
get_site=4
--- no_error_log
[error]
