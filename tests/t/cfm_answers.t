# ngx_cfm (modules/ngx_cfm/src/answers.rs): what follows for an answer of a site with the page cache on, by cfm-edge, by CFM's Lua with cfm-edge's word held
# against it, and by the Lua alone (`$cfm_cache_answers`; NATIVE-FLOW.md, "Step 6"). Which answers may be stored is modules/cfm_cache's tests', and that CFM's
# real config and Lua come to the same is tests/cfm-conf.sh's ("the answers"). The Lua here does what CFM's cfm_cache.lua does. Each case asks the same of three
# hosts, one a mode, and wants one answer, by the headers that the visitor gets and by the bytes that are stored:
#   1     what is stored and what is not: no cookie, ads' alone, the site's, both, several lines, HEAD, statuses, headers;
#   2     the edge's own cookie: each visitor has their own, with a copy too, and no copy has one; one that nobody recorded keeps the page out;
#   3     a copy that holds more than it may by now: a cookie of the site's, a host whose policy is gone;
#   4     an old copy: fetched again, given at once with the fetch behind it, gone when its page may not be stored any more, kept while the site is in trouble;
#   5     304 and a part of a page;
#   6     a site that does not answer, an error_page, a page that is sent on inside;
#   7     subrequests;
#   8     by HTTP/2 and HTTP/3;
#   9     two workers, a reload: what is remembered and the counts stay;
#   10    many at once, each with a cookie of its own;
#   11    the header that shows it: the same text, for CFM's own only;
#   12    a site on trial;
#   13    the comparison sees each thing that a Lua can do otherwise;
#   14    a configuration without the variable; 15, and a server without the page cache;
#   16    a fault of ours (only the ASan build has one to ask for): nothing is stored, and nobody has another's cookie;
#   17    the challenge's cookie, which cfm_clear_guard takes out first.
use Test::Nginx::Socket 'no_plan';
use Digest::SHA 'sha256_hex';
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

sub file { my ($magic, $n, $rows) = @_; my $about = "$n 1700000000"; "$magic $about " . sha256_hex("$about\n$rows") . "\n$rows" }
our $TABLES = do { local (@ARGV, $/) = ("$FindBin::Bin/../front.bin"); <> };
our @SITES = map { my $m = $_; map { "$_->[0].$m.test $_->[1]" } ["a", "11 1 60 0"], ["old", "12 1 5 0\no 30"], ["short", "13 0 5 0"], ["try", "14 1 60 0\nm 1"], ["off", "15 1 - 0"] } qw(on compare lua);
sub sites { my ($n, @h) = @_; file("CFMCACHE1", $n, join("", map { "h $_\n" } @h) . "end " . @h . "\n") }
sub node { my @l = ("cookie_refresh 1", "cookie_life 3600", "cadence 0", "policies 1", "site_cache $_[0]", "micro_cache 1"); file("CFMNODE1", $_[1], join("", map { "s $_\n" } @l) . "end " . @l . "\n") }
our ($CRT, $KEY) = do { my $d = `mktemp -d`; chomp $d;
    system("openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=a.test -keyout $d/k -out $d/c >/dev/null 2>&1") == 0 or die "no certificate";
    my @f = map { local (@ARGV, $/) = ("$d/$_"); <> } "c", "k"; system("rm", "-rf", $d); @f };
our @FILES = (["t.bin", $TABLES], ["n", node(1, 1)], ["n2", node(0, 2)], ["c", sites(1, @SITES)], ["c2", sites(2, grep { !/^a\./ } @SITES)], ["crt", $CRT], ["key", $KEY]);

our $HTTP = q{
    lua_shared_dict seen 1m;
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
    cfm_node $TEST_NGINX_HTML_DIR/n interval=100ms;
    cfm_cache_policy $TEST_NGINX_HTML_DIR/c interval=100ms; cfm_cache_keep on;
    set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;
    proxy_cache_path $TEST_NGINX_HTML_DIR/../pages keys_zone=pages:1m use_temp_path=off;
    map $host $gen { "~^a\." t211; "~^old\." t212; "~^short\." t213; "~^try\." t214; "~^off\." t215; default 0; }
    map $upstream_status $non200 { default 1; "200" ""; "" ""; }
    init_by_lua_block {
        ffi, base, json = require "ffi", require "resty.core.base", require "cjson"
        ffi.cdef [[
            int cfm_native_status_v1(unsigned char *out, size_t cap); int cfm_tables_addr_v1(const unsigned char *ip, size_t len);
            typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;
            int cfm_cache_page_v1(void *r, cfm_cache_v1_t *out); int cfm_cache_asset_v1(void *r, cfm_cache_v1_t *out);
            int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len, int strip, cfm_cache_v1_t *out);
            int cfm_cache_keep_v1(void *r, int64_t secs); int cfm_cache_old_v1(void *r, int64_t secs); int cfm_cache_drop_v1(void *r);
            int cfm_cache_marked_v1(void *r, unsigned char *out, size_t cap); int kill(int pid, int sig); int chmod(const char *path, unsigned int mode);
        ]]
        P = ngx.config.prefix()
        -- what CFM's header filter does (cfm_cache.lua): `wrong` is for the comparison's case
        local C, o = ffi.C, ffi.new("cfm_cache_v1_t")
        local function ask(f, ...)
            local rc = f(...)
            if rc == 2 then return false end
            if rc < 0 then return nil end
            return { ok = rc == 1, gen = tonumber(o.version), secs = tonumber(o.ttl), old = tonumber(o.old), site = tonumber(o.site), why = ffi.string(o.why, o.why_len) }
        end
        local function counts(status) return not ({ ["400"] = 1, ["429"] = 1 })[status] and not status:find("^5") end
        function filter()
            local v, r = ngx.var, base.get_request()
            local st, wrong = v.upstream_cache_status, v.arg_wrong
            if not st and not v.upstream_status or v.cfm_cache_answers == "done" or wrong == "nothing" then return end
            local gen, edge = tonumber(v.cfm_cache_gen:match("^c?t2(%d+)$")) or 0, v.cfm_edge_sc
            if wrong == "version" then gen = gen + 1 end
            ngx.shared.seen:incr("lua:" .. v.host, 1, 0)
            if v.cfm_upstream ~= "cfm_apache_micro" then
                if v.cfm_micro_why ~= "trial" or v.upstream_status ~= "200" then return end
                local n = ask(C.cfm_cache_answer_v1, r, gen, edge, #edge, 0, o)
                if n and not n.ok then v.cfm_micro_why = wrong == "why" and "x" or ("uncacheable:" .. n.why):sub(1, 80) end
                return
            end
            v.cfm_sc_unsafe = "1"
            local n = ask(C.cfm_cache_answer_v1, r, gen, edge, #edge, wrong == "strip" and 0 or 1, o)
            local fetched = st == "MISS" or st == "EXPIRED"
            if fetched then ngx.ctx.no = not n and "not-reported" or not n.ok and n.why or false end
            if not n then return end
            if n.site == 0 and wrong ~= "store" then v.cfm_sc_unsafe = "" end
            if wrong == "cookies" then ngx.header["Set-Cookie"] = nil end
            if not fetched then return end
            if n.ok then
                if C.cfm_cache_keep_v1(r, n.secs + (wrong == "keep" and 1 or 0)) == 1 and n.old > 0 then C.cfm_cache_old_v1(r, n.old + (wrong == "old" and 1 or 0)) end
            elseif (st == "EXPIRED" and counts(v.upstream_status:match("%d%d%d%s*$"))) ~= (wrong == "drop") then C.cfm_cache_drop_v1(r) end
        end
        local b = ffi.new("unsigned char[8192]")
        function marked()
            local n = C.cfm_cache_marked_v1(base.get_request(), b, 96)
            return n > 0 and ffi.string(b, n) or nil
        end
        function observe()
            local v = ngx.var
            if (v.http_x_cfm_cache_debug or "") == "" or v.cfm_cache_answers == "done" or v.arg_wrong == "nothing" then return end
            if C.cfm_tables_addr_v1(v.remote_addr, #v.remote_addr) % 2 == 0 or v.arg_off then return end
            local r = base.get_request()
            local a = ask(C.cfm_cache_asset_v1, r, o)
            if not a then if a == nil then ngx.header["X-CFM-Cache"] = "not-reported" end return end
            local n = ask(C.cfm_cache_page_v1, r, o)
            local why
            if n.why == "unarmed" then n = nil else why = n.why ~= "" and n.why or marked() end
            local s = "observe static=" .. ((a.ok or a.why == "panel") and "on" or "off") .. " micro=" .. (n and n.secs .. "s" .. (n.old > 0 and "+" .. n.old .. "s" or "") or "off") .. " gen=" .. (n and n.gen or a.gen)
            local st = v.upstream_cache_status
            if st then s = s .. " status=" .. st end
            if (st == "MISS" or st == "EXPIRED") and v.cfm_upstream == "cfm_apache_micro" then s = s .. (ngx.ctx.no and " store=no:" .. ngx.ctx.no:sub(1, 64) or " store=yes") end
            if n then
                if not why and (v.cfm_micro_conf ~= "1" or v.cfm_upstream ~= "cfm_apache_micro" and ngx.req.is_internal()) then why = "location" end
                s = s .. (why and " microcache=bypass:" .. why or " microcache=would/" .. n.secs .. "s")
            end
            ngx.header["X-CFM-Cache"] = s .. (v.arg_wrong == "header" and "!" or "")
        end
        function status() return json.decode(ffi.string(b, C.cfm_native_status_v1(b, 8192))) end
        -- the counts that are not 0
        function said(but)
            local l = {}
            for k, n in pairs(status().answers) do if n ~= 0 and not k:find("_at$") and not (but and k:find(but)) then l[#l + 1] = k .. "=" .. n end end
            table.sort(l) return table.concat(l, " ")
        end
        function sh(cmd)
            local f = os.tmpname()
            os.execute("{ ( " .. cmd .. " ) >" .. f .. " 2>&1 </dev/null; : >" .. f .. ".done; } &")
            for _ = 1, 400 do
                local d = io.open(f .. ".done")
                if d then d:close() break end
                ngx.sleep(0.02)
            end
            local h = io.open(f) local all = h:read("*a") h:close()
            os.remove(f) os.remove(f .. ".done")
            return all
        end
        function put(from, to) assert(C.chmod(P .. "html/" .. from, 420) == 0) assert(os.rename(P .. "html/" .. from, P .. "html/" .. to)) end
        -- one request: its head and body
        function raw(host, path, more)
            local s = assert(ngx.socket.tcp())
            s:settimeout(6000)
            assert(s:connect("127.0.0.1", tonumber(ngx.var.edge_port)))
            assert(s:send((more and more.method or "GET") .. " " .. path .. " HTTP/1.0\r\nHost: " .. host .. "\r\n" .. (more and more[1] or "") .. "\r\n"))
            local all = s:receive("*a") or ""
            s:close()
            local h, b = all:match("^(.-\r\n)\r\n(.*)$")
            return h or all, b or ""
        end
        -- a visitor of one host: pages are a, b, … as they come; a cookie is its name, and `!` with it if it came with another page
        function visitor(host)
            local V, names, n = { host = host }, {}, 0
            function V.read(h, b, method)
                local page = b:match("^page (%d+)")
                if page and not names[page] then n = n + 1 names[page] = string.char(96 + n) end
                local c = {}
                for l in h:gmatch("\r\n[Ss][Ee][Tt]%-[Cc][Oo][Oo][Kk][Ii][Ee]: ([^\r]*)") do
                    local name, of = l:match("^([^=]+)=(%w*)")
                    -- (the edge's own says whose it is)
                    if name == "cfm_clearance" then c[#c + 1] = l:match("^[^;]*")
                    else c[#c + 1] = (name or l) .. (page and of ~= page and "!" or "") end
                end
                return (h:match("^HTTP/%S+ (%d+)") or "none") .. " " .. (h:match("X%-Cache: (%u+)") or "-") .. " " .. (page and names[page] or method == "HEAD" and "head" or "-") .. (#c > 0 and " [" .. table.concat(c, " ") .. "]" or "")
            end
            -- what the address is remembered as, by whoever wrote it down
            function V.mark(path) return raw(host, path, { "X-Mark: 1\r\n" }):match("X%-Marked: ([^\r]*)") end
            function V.shown(path, more)
                local all = {}
                for l in raw(host, path, { "X-CFM-Cache-Debug: 1\r\n" .. (more or "") }):gmatch("\n[Xx][%-_][Cc][Ff][Mm][%-_][Cc]ache: ([^\r]*)") do all[#all + 1] = l end
                return #all > 0 and table.concat(all, " + ") or "nothing"
            end
            function V.ask(path, more)
                local h, b = raw(host, path, more)
                return V.read(h, b, more and more.method), h, b
            end
            -- what is stored of an address: how many files, and the cookies in them
            function V.stored(path)
                local p = io.popen("cd " .. P .. "pages && grep -rlaF 'KEY: ' . | while read -r f; do grep -qaxF 'KEY: " .. host .. path .. "' $f && { echo FILE; grep -aoi '^set-cookie: [^=]*' $f; }; done")
                local files, c = 0, {}
                for l in p:lines() do if l == "FILE" then files = files + 1 else c[#c + 1] = l:sub(13) end end
                p:close()
                return files .. (#c > 0 and "(" .. table.concat(c, " ") .. ")" or "")
            end
            return V
        end
        -- the same by each mode, side by side; `f` gives the lines
        function trio(f, site)
            local t, got = {}, {}
            for i, mode in ipairs { "on", "compare", "lua" } do t[i] = ngx.thread.spawn(function() return f(visitor((site or "a") .. "." .. mode .. ".test"), mode) end) end
            for i = 1, 3 do local ok, l = ngx.thread.wait(t[i]) got[i] = ok and l or tostring(l) end
            ngx.say(got[1])
            for i = 2, 3 do if got[i] ~= got[1] then ngx.say(({ "", "compare", "lua" })[i], " has: ", got[i]) end end
        end
        function each(paths)
            return function(V)
                local l = {}
                for _, p in ipairs(paths) do
                    local a, b = V.ask(p), V.ask(p)
                    l[#l + 1] = p .. ": " .. a .. " | " .. b .. " | " .. V.stored(p)
                end
                return table.concat(l, "\n")
            end
        end
    }
    # the site: every page another one, and each cookie has the page's number
    server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2; lua_transform_underscores_in_response_headers off; location / { content_by_lua_block {
        local a, d = ngx.req.get_uri_args(), ngx.shared.seen
        local n, c = d:incr("n", 1, 0), {}
        -- `then_…`: from the second time that this address is asked for
        if d:incr(ngx.var.host .. ngx.var.request_uri, 1, 0) > 1 then for k, v in pairs(a) do local t = k:match("^then_(.*)") if t then a[t] = v end end end
        for _, name in ipairs(type(a.c) == "table" and a.c or { a.c }) do c[#c + 1] = name:find("=", 1, true) and name or name .. "=" .. n .. "; path=/" end
        if #c > 0 then ngx.header["Set-Cookie"] = c end
        for k, v in pairs(a) do local h = k:match("^h_(.*)") if h then ngx.header[h] = v end end
        if a.etag then ngx.header["ETag"] = '"1"' end
        if a.sleep then ngx.sleep(tonumber(a.sleep)) end
        if a.cut then ngx.status = 444 return ngx.exit(444) end
        ngx.status = tonumber(a.status or 200)
        local b = "page " .. n .. " " .. (ngx.var.http_cookie or "-") .. "\n"
        ngx.header["Content-Length"] = #b
        if ngx.req.get_method() ~= "HEAD" then ngx.print(b) end
    } } }
};
our $VARS = q{
    set $cfm_upstream "cfm_apache"; set $cfm_micro_why "-"; set $cfm_cache_skip "1"; set $cfm_cache_gen "0"; set $cfm_edge_sc "";
    set $cfm_micro_conf ""; set $cfm_micro_max "86400"; set $cfm_sc_unsafe "1"; set $cf_xfp $scheme;
};
our $MODES = q{ map $host $cfm_cache_answers { hostnames; default off; .on.test on; .compare.test compare; } };
our $IN = q{
        cfm_clear_guard on;
        access_by_lua_block {
            local v, c = ngx.var, ngx.var.http_x_clear
            if v.http_x_mark then ngx.header["X-Marked"] = marked() or "no" return ngx.exit(204) end
            if v.uri:find("^/try") then v.cfm_micro_why, v.cfm_cache_gen = "trial", v.gen end
            if c and c ~= "" then
                ngx.header["Set-Cookie"] = "cfm_clearance=" .. c .. "; Path=/"
                if not v.arg_silent then v.cfm_edge_sc = "cfm_clearance=" .. c .. "; Path=/" end
            end
        }
        header_filter_by_lua_block { filter() observe() }
        add_header X-Cache "$upstream_cache_status" always; add_header X-Why "$cfm_micro_why" always;
        proxy_set_header Host $host; proxy_set_header Cookie $http_cookie;
        location / { PAGES }
        location /err/ { PAGES error_page 502 503 = @oops; }
        location @oops { return 200 "page 0\n"; }
        location = /authed { auth_request /p?c=_ga&auth=1; return 200 "page 0\n"; }
        location = /capture { content_by_lua_block {
            local r = ngx.location.capture("/p?" .. ngx.var.args)
            ngx.header["Set-Cookie"] = r.header["Set-Cookie"] ngx.print(r.body)
        } }
        # the same address, stored by other rules than these
        location /raw/ {
            rewrite ^/raw(/.*)$ $1 break;
            proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; proxy_cache pages; proxy_ignore_headers Set-Cookie; proxy_cache_valid any 60s; proxy_cache_key "$host$uri$is_args$args";
        }
        location /try { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; }
        location /app/ { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; }
        location = /own { return 200 "page 0\n"; }
};
our $PAGES = q{
            set $cfm_micro_conf "1"; set $cfm_cache_skip "0"; set $cfm_cache_gen $gen; set $cfm_upstream cfm_apache_micro;
            proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2;
            proxy_cache pages; proxy_cache_bypass $cfm_cache_skip; proxy_no_cache $cfm_cache_skip $non200 $cfm_sc_unsafe; proxy_ignore_headers Set-Cookie;
            proxy_cache_valid 200 1s; proxy_cache_use_stale updating error timeout http_503; proxy_cache_key "$host$request_uri"; proxy_cache_lock on;
};
$IN =~ s/PAGES/$PAGES/g;
our $EDGE = q~ server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1; ~ . $VARS . $IN . "}";
# the cases' own server, where the questions are asked from
sub t { my ($lua) = @_; 'set $edge_port $TEST_NGINX_RAND_PORT_1; location = /t { content_by_lua_block { ' . $lua . ' } }' }

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("http_config", ($b->modes // $main::MODES) . $main::HTTP . ($b->edge // $main::EDGE));
    $b->set_value("user_files", [@main::FILES]) unless defined $b->user_files;
    $b->set_value("request", "GET /t") unless defined $b->request;
    $b->set_value("timeout", 40);
});

run_tests();

__DATA__

=== TEST 1: what is stored, and what is not
--- config eval
main::t(q{
    trio(each { "/p", "/p?c=_ga", "/p?c=_ga&c=_fbp&c=_gcl_au", "/p?c=PHPSESSID", "/p?c=_ga&c=PHPSESSID&c=_fbp", "/p?c=a&c=b", "/p?status=404", "/p?status=404&c=_ga", "/p?status=302&c=a",
        "/p?h_vary=*", "/p?h_cache-control=private", "/p?h_x-accel-buffering=no&c=_ga" })
    trio(function(V)
        -- a HEAD is fetched as a GET, and the next one's copy
        return V.ask("/h?c=_ga", { method = "HEAD" }) .. " | " .. V.ask("/h?c=_ga") .. " | " .. V.ask("/h?c=a", { method = "HEAD" }) .. " | " .. V.ask("/h?c=a") .. " | " .. V.stored("/h?c=_ga")
    end)
    trio(function(V) return V.mark("/p") .. ", " .. V.mark("/p?c=_ga&c=PHPSESSID&c=_fbp") .. ", " .. V.mark("/p?status=404") .. ", " .. V.mark("/p?h_vary=*") end)
    ngx.say(said())
    for _, h in ipairs { "a.on.test", "a.compare.test", "a.lua.test" } do ngx.print(ngx.shared.seen:get("lua:" .. h) or 0, " ") end ngx.say("by the Lua")
})
--- response_body
/p: 200 MISS a | 200 HIT a | 1
/p?c=_ga: 200 MISS b | 200 HIT b | 1(_ga)
/p?c=_ga&c=_fbp&c=_gcl_au: 200 MISS c | 200 HIT c | 1(_ga _fbp _gcl_au)
/p?c=PHPSESSID: 200 MISS d [PHPSESSID] | 200 MISS e [PHPSESSID] | 0
/p?c=_ga&c=PHPSESSID&c=_fbp: 200 MISS f [PHPSESSID] | 200 MISS g [PHPSESSID] | 0
/p?c=a&c=b: 200 MISS h [a b] | 200 MISS i [a b] | 0
/p?status=404: 404 MISS j | 404 MISS k | 0
/p?status=404&c=_ga: 404 MISS l | 404 MISS m | 0
/p?status=302&c=a: 302 MISS n [a] | 302 MISS o [a] | 0
/p?h_vary=*: 200 MISS p | 200 MISS q | 0
/p?h_cache-control=private: 200 MISS r | 200 MISS s | 0
/p?h_x-accel-buffering=no&c=_ga: 200 MISS t | 200 MISS u | 0
200 MISS head | 200 HIT a | 200 MISS head [a] | 200 MISS b [a] | 1(_ga)
no, uncacheable:setcookie:PHPSESSID, uncacheable:status:404, uncacheable:vary
cookies_out=18 copies=4 kept_out=20 same=28 state=on storable=4
0 28 28 by the Lua
--- no_error_log
[error]
answer_differ



=== TEST 2: the edge's own cookie
--- config eval
main::t(q{
    trio(function(V)
        local function as(who, path) return V.ask(path, { "X-Clear: " .. who .. "\r\n" }) end
        local l = {}
        for _, p in ipairs { "/p?c=_ga", "/p?c=a", "/p" } do
            l[#l + 1] = p .. ": " .. as("ann", p) .. " | " .. as("bob", p) .. " | " .. V.ask(p) .. " | " .. V.stored(p)
        end
        -- one that is nobody's word: the page is not stored
        l[#l + 1] = as("ann", "/p?silent=1") .. " | " .. V.ask("/p?silent=1") .. " | " .. V.stored("/p?silent=1")
        return table.concat(l, "\n")
    end)
})
--- response_body
/p?c=_ga: 200 MISS a [cfm_clearance=ann] | 200 HIT a [cfm_clearance=bob] | 200 HIT a | 1(_ga)
/p?c=a: 200 MISS b [cfm_clearance=ann a] | 200 MISS c [cfm_clearance=bob a] | 200 MISS d [a] | 0
/p: 200 MISS e [cfm_clearance=ann] | 200 HIT e [cfm_clearance=bob] | 200 HIT e | 1
200 MISS f | 200 HIT f | 1
--- no_error_log
[error]
answer_differ



=== TEST 3: a copy with more in it than it may have by now
--- config eval
main::t(q{
    trio(function(V)
        V.ask("/raw/x?c=PHPSESSID&c=_ga") V.ask("/raw/y?c=PHPSESSID&c=_ga")
        return V.ask("/x?c=PHPSESSID&c=_ga") .. " | " .. V.ask("/x?c=PHPSESSID&c=_ga", { "X-Clear: ann\r\n" }) .. " | " .. V.stored("/x?c=PHPSESSID&c=_ga")
    end)
    -- two files of policies later the host has none, nor had it in the one before
    for i, f in ipairs { "c2", "c3" } do
        put(f, "c")
        for _ = 1, 100 do local l = status().cache.loaded if l and l.seq == i + 1 then break end ngx.sleep(0.05) end
        ngx.sleep(0.3)
    end
    trio(function(V) return V.ask("/y?c=PHPSESSID&c=_ga") .. " | " .. V.ask("/y?c=PHPSESSID&c=_ga", { "X-Clear: ann\r\n" }) .. " | " .. V.ask("/z") .. " | " .. V.ask("/z") .. " | " .. V.mark("/z") end)
})
--- user_files eval
[@main::FILES, ["c3", main::sites(3, grep { !/^a\./ } @main::SITES)]]
--- response_body
200 HIT a | 200 HIT a [cfm_clearance=ann] | 1(PHPSESSID _ga)
200 HIT a | 200 HIT a [cfm_clearance=ann] | 200 MISS b | 200 MISS c | no
--- no_error_log
[error]
answer_differ



=== TEST 4: an old copy
--- config eval
main::t(q{
    local paths = { "/s", "/s?c=_ga&then_c=a", "/s?then_status=404", "/s?then_status=503&c=_ga", "/s?then_status=400" }
    local function life(V)
        local l = {}
        for i, p in ipairs(paths) do l[i] = p .. ": " .. V.ask(p) end
        -- (the location's second is over, and the site's five are not)
        ngx.sleep(2.5)
        for i, p in ipairs(paths) do l[i] = l[i] .. " | " .. V.ask(p) end
        ngx.sleep(4)
        for i, p in ipairs(paths) do l[i] = l[i] .. " | " .. V.ask(p) end
        ngx.sleep(0.4)
        for i, p in ipairs(paths) do l[i] = l[i] .. " | " .. V.ask(p) .. " | " .. V.stored(p) end
        for i, p in ipairs(paths) do l[i] = l[i] .. " | " .. V.mark(p) end
        return table.concat(l, "\n")
    end
    local t = ngx.thread.spawn(trio, life, "short")
    ngx.thread.wait(t)
    trio(life, "old")
})
--- response_body
/s: 200 MISS a | 200 HIT a | 200 EXPIRED f | 200 HIT f | 1 | no
/s?c=_ga&then_c=a: 200 MISS b | 200 HIT b | 200 EXPIRED g [a] | 200 MISS j [a] | 0 | uncacheable:setcookie:a
/s?then_status=404: 200 MISS c | 200 HIT c | 404 EXPIRED h | 404 MISS k | 0 | uncacheable:status:404
/s?then_status=503&c=_ga: 200 MISS d | 200 HIT d | 200 STALE d | 200 STALE d | 1(_ga) | no
/s?then_status=400: 200 MISS e | 200 HIT e | 400 EXPIRED i | 400 EXPIRED l | 1 | no
/s: 200 MISS a | 200 HIT a | 200 STALE a | 200 HIT f | 1 | no
/s?c=_ga&then_c=a: 200 MISS b | 200 HIT b | 200 STALE b | 200 MISS g [a] | 0 | uncacheable:setcookie:a
/s?then_status=404: 200 MISS c | 200 HIT c | 200 STALE c | 404 MISS h | 0 | uncacheable:status:404
/s?then_status=503&c=_ga: 200 MISS d | 200 HIT d | 200 STALE d | 200 STALE d | 1(_ga) | no
/s?then_status=400: 200 MISS e | 200 HIT e | 200 STALE e | 200 STALE e | 1 | no
--- no_error_log
[error]
answer_differ



=== TEST 5: a visitor who has the page, and one who wants a part
--- config eval
main::t(q{
    trio(function(V)
        local p, has, part = "/p?etag=1&c=_ga&h_accept-ranges=bytes", { 'If-None-Match: "1"\r\nX-Clear: ann\r\n' }, { "Range: bytes=0-3\r\n" }
        return V.ask(p, has) .. " | " .. V.ask(p, has) .. " | " .. V.ask(p) .. " | " .. V.ask(p, part) .. " | " .. V.ask("/p?etag=1&c=a", has) .. " | " .. V.ask("/p?etag=1&c=a")
    end)
})
--- response_body
304 MISS - [cfm_clearance=ann] | 304 HIT - [cfm_clearance=ann] | 200 HIT a | 206 HIT - | 304 MISS - [cfm_clearance=ann a] | 200 MISS b [a]
--- no_error_log
[error]
answer_differ



=== TEST 6: a site that does not answer, and a page that is sent on inside
--- config eval
main::t(q{
    trio(each { "/p?cut=1", "/err/p?cut=1", "/err/p?c=_ga", "/err/p?h_x-accel-redirect=/own&c=_ga", "/p?h_x-accel-redirect=/own&c=a", "/p?h_x-accel-redirect=/p&c=a" })
})
--- response_body
/p?cut=1: 502 MISS - | 502 MISS - | 0
/err/p?cut=1: 200 MISS a | 200 MISS a | 0
/err/p?c=_ga: 200 MISS b | 200 HIT b | 1(_ga)
/err/p?h_x-accel-redirect=/own&c=_ga: 200 MISS a [_ga!] | 200 MISS a [_ga!] | 0
/p?h_x-accel-redirect=/own&c=a: 200 MISS a [a!] | 200 MISS a [a!] | 0
/p?h_x-accel-redirect=/p&c=a: 200 MISS c [a!] | 200 MISS d [a!] | 0
--- no_error_log
answer_differ



=== TEST 7: subrequests
--- config eval
main::t(q{
    trio(each { "/capture?c=_ga", "/capture?c=a", "/authed" })
    ngx.say(said())
})
--- response_body
/capture?c=_ga: 200 - a | 200 - a | 1(_ga)
/capture?c=a: 200 - b [a] | 200 - c [a] | 0
/authed: 200 - d | 200 - d | 0
cookies_out=2 copies=1 kept_out=2 same=4 state=on storable=1
--- no_error_log
[error]
answer_differ



=== TEST 8: by HTTP/2 and HTTP/3
--- edge eval
q~ server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl; listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 quic reuseport; http2 on; http3 on;
    ssl_certificate $TEST_NGINX_HTML_DIR/crt; ssl_certificate_key $TEST_NGINX_HTML_DIR/key; ~ . $main::VARS . $main::IN . "}"
--- config eval
main::t(q{
    for _, how in ipairs { "--http2", "--http3-only" } do
        trio(function(V)
            local function one(path, who)
                local all = sh("curl -sk -i " .. how .. " --max-time 6 -H 'X-Clear: " .. who .. "' --resolve " .. V.host .. ":" .. ngx.var.edge_port .. ":127.0.0.1 'https://" .. V.host .. ":" .. ngx.var.edge_port .. path .. "'")
                local h, b = all:match("^(.-\r\n)\r\n(.*)$")
                return (all:match("^HTTP/(%S+)") or all) .. " " .. V.read((h or ""):gsub("x%-cache", "X-Cache"), b or "")
            end
            local l = {}
            for _, p in ipairs { "/p?c=_ga&by=" .. how, "/p?c=a&by=" .. how } do l[#l + 1] = one(p, "ann") .. " | " .. one(p, "bob") end
            return table.concat(l, "\n")
        end)
    end
})
--- response_body
2 200 MISS a [cfm_clearance=ann] | 2 200 HIT a [cfm_clearance=bob]
2 200 MISS b [cfm_clearance=ann a] | 2 200 MISS c [cfm_clearance=bob a]
3 200 MISS a [cfm_clearance=ann] | 3 200 HIT a [cfm_clearance=bob]
3 200 MISS b [cfm_clearance=ann a] | 3 200 MISS c [cfm_clearance=bob a]
--- no_error_log
[error]
answer_differ



=== TEST 9: a reload
--- config eval
main::t(q{
    local function marks() return trio(function(V) return V.mark("/p?c=a") .. ", " .. V.mark("/p") end) end
    trio(each { "/p", "/p?c=a" }) marks()
    local f = io.open(P .. "logs/nginx.pid") local master = f:read("*n") f:close()
    local was = said()
    ffi.C.kill(master, 1)
    ngx.sleep(1)
    ngx.say(raw("a.on.test", "/own") and sh("curl -s http://127.0.0.1:" .. ngx.var.server_port .. "/said") == was and "the counts stay")
    marks() trio(function(V) return V.ask("/p") end)
}) . ' location = /said { content_by_lua_block { ngx.print(said()) } }'
--- response_body
/p: 200 MISS a | 200 HIT a | 1
/p?c=a: 200 MISS b [a] | 200 MISS c [a] | 0
uncacheable:setcookie:a, no
the counts stay
uncacheable:setcookie:a, no
200 HIT a
--- no_error_log
[error]
answer_differ



=== TEST 10: many at once, each with a cookie of its own
--- config eval
main::t(q{
    local t, bad, seen = {}, 0, {}
    for i = 1, 360 do
        t[i] = ngx.thread.spawn(function()
            local V = visitor(({ "a.on.test", "a.compare.test", "a.lua.test" })[i % 3 + 1])
            local own = i % 4 == 0
            for k = 1, 3 do
                local who = i % 2 == 0 and "v" .. i or nil
                -- twelve pages that everyone may have, and some that nobody may
                local l = V.ask((own and "/own" .. i % 7 .. "?c=a&c=_ga" or "/many" .. i % 12 .. "?c=_ga&sleep=0.0" .. i % 5), who and { "X-Clear: " .. who .. "\r\n" })
                local c = l:match("%[(.-)%]") or ""
                local want = (who and "cfm_clearance=" .. who or "") .. (own and (who and " " or "") .. "a" or "")
                if not l:find("^200 ") or c ~= want then bad = bad + 1 if bad < 5 then ngx.say(l, ", not ", want) end end
                seen[l:match("^%S+ (%S+)")] = true
            end
        end)
    end
    for i = 1, 360 do local ok, err = ngx.thread.wait(t[i]) if not ok or err then ngx.say(ok, err) end end
    ngx.say(bad, " wrong; copies ", tostring(seen.HIT))
    local p = io.popen("cd " .. P .. "pages && grep -rlaE 'cfm_clearance|et-[Cc]ookie: a=' . | wc -l") ngx.say(p:read("*n"), " stored with somebody's")
    ngx.say(said("^[cks]") == "" and "nothing else")
})
--- response_body
0 wrong; copies true
0 stored with somebody's
nothing else
--- no_error_log
[error]
answer_differ



=== TEST 11: the header that shows it
--- config eval
main::t(q{
    trio(function(V)
        local l = {}
        for _, p in ipairs { "/p", "/p", "/p?c=a", "/p?c=a", "/p?status=404", "/app/x", "/own", "/p?h_x-cfm-cache=theirs", "/p?h_x-cfm-cache=theirs&h_x-cfm-cache=two", "/p?h_x_cfm_cache=theirs" } do l[#l + 1] = p .. ": " .. V.shown(p) end
        l[#l + 1] = "logged in: " .. V.shown("/p", "Cookie: PHPSESSID=1\r\n")
        l[#l + 1] = "a stranger: " .. V.shown("/p", "CF-Connecting-IP: 203.0.113.9\r\n") .. " | " .. V.shown("/p?h_x-cfm-cache=theirs", "CF-Connecting-IP: 203.0.113.9\r\n")
        return table.concat(l, "\n")
    end)
    trio(function(V) return V.shown("/p") .. "\n" .. V.shown("/p") end, "old")
    trio(function(V) return V.shown("/p") end, "off") trio(function(V) return V.shown("/p") end, "none")
    trio(function(V) return V.shown("/try?c=a") end, "try")
    ngx.say(said():match("looks=%d+"))
    -- SITE_CACHE = 0
    put("n2", "n")
    for _ = 1, 100 do local l = status().node.loaded if l and l.seq == 2 then break end ngx.sleep(0.05) end
    ngx.sleep(0.3)
    trio(function(V) return V.shown("/p?off=1") end)
})
--- response_body
/p: observe static=on micro=60s gen=11 status=MISS store=yes microcache=would/60s
/p: observe static=on micro=60s gen=11 status=HIT microcache=would/60s
/p?c=a: observe static=on micro=60s gen=11 status=MISS store=no:setcookie:a microcache=would/60s
/p?c=a: observe static=on micro=60s gen=11 status=MISS store=no:setcookie:a microcache=bypass:uncacheable:setcookie:a
/p?status=404: observe static=on micro=60s gen=11 status=MISS store=no:status:404 microcache=would/60s
/app/x: observe static=on micro=60s gen=11 microcache=bypass:location
/own: observe static=on micro=60s gen=11 microcache=bypass:location
/p?h_x-cfm-cache=theirs: observe static=on micro=60s gen=11 status=MISS store=yes microcache=would/60s
/p?h_x-cfm-cache=theirs&h_x-cfm-cache=two: observe static=on micro=60s gen=11 status=MISS store=yes microcache=would/60s
/p?h_x_cfm_cache=theirs: theirs + observe static=on micro=60s gen=11 status=MISS store=yes microcache=would/60s
logged in: observe static=on micro=60s gen=11 status=HIT microcache=bypass:auth:PHPSESSID
a stranger: nothing | theirs
observe static=on micro=5s+30s gen=12 status=MISS store=yes microcache=would/5s
observe static=on micro=5s+30s gen=12 status=HIT microcache=would/5s
observe static=on micro=off gen=15 status=MISS store=yes
nothing
observe static=on micro=60s gen=14 microcache=bypass:trial
looks=15
nothing
--- no_error_log
[error]
answer_differ



=== TEST 12: a site on trial
--- config eval
main::t(q{
    trio(function(V)
        local l = {}
        for _, p in ipairs { "/try", "/try?c=a", "/try?c=_ga", "/try?status=404&c=a", "/try?h_cache-control=private", "/try?c=" .. ("n"):rep(100) } do
            local a, h = V.ask(p)
            l[#l + 1] = a:sub(1, 40) .. " " .. h:match("X%-Why: ([^\r]*)")
        end
        return table.concat(l, "\n")
    end, "try")
    ngx.say(said())
})
--- response_body
200 - a trial
200 - b [a] uncacheable:setcookie:a
200 - c [_ga] trial
404 - d [a] trial
200 - e uncacheable:cache-control
200 - f [nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn uncacheable:setcookie:nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn
same=5 state=on trials=5
--- no_error_log
[error]
answer_differ



=== TEST 13: the comparison sees each thing that is done otherwise
--- config eval
main::t(q{
    local function tail()
        local f = io.open(P .. "logs/error.log") local all = f:read("*a") f:close()
        local last for l in all:gmatch("%[cfm%] answer_differ (%S+)") do last = l end
        return last
    end
    local V = visitor("a.compare.test")
    local old = visitor("old.compare.test")
    V.ask("/raw/x?c=PHPSESSID&wrong=cookies")
    local function one(what, V, path, head)
        local n = status().answers.differ
        ngx.sleep(1.1) -- (one line a second)
        if head then V.shown(path) else V.ask(path) end
        ngx.say(what, ": ", status().answers.differ - n, " ", tostring(tail()))
    end
    for _, w in ipairs { "nothing", "version", "strip", "store", "keep" } do one(w, V, "/p?c=_ga&wrong=" .. w) end
    one("drop", V, "/p?c=a&wrong=drop") one("cookies", V, "/p?c=a&wrong=cookies") one("old", old, "/p?wrong=old") one("header", V, "/p?wrong=header", true) one("no header", V, "/app/x?wrong=nothing", true)
    one("why", visitor("try.compare.test"), "/try?c=a&wrong=why")
    local n = status().answers.differ
    V.ask("/p?c=_ga") V.ask("/p?c=a") V.ask("/p?c=a&status=500")
    ngx.say(status().answers.differ - n)
})
--- response_body
nothing: 1 asked
version: 1 version,keep,old
strip: 1 strip,cookies
store: 1 store
keep: 1 keep
drop: 1 drop
cookies: 1 cookies
old: 1 old
header: 1 header
no header: 1 header
why: 1 why
0
--- no_error_log
[error]



=== TEST 14: without the variable, and in a server without a page cache
--- modes
--- edge eval
$main::EDGE . q~ server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3; header_filter_by_lua_block { ngx.header["X-Seen"] = "1" }
    location / { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; } } ~
--- config eval
main::t(q{ trio(each { "/p?c=_ga", "/p?c=a" }) ngx.say(said()) })
--- response_body
/p?c=_ga: 200 MISS a | 200 HIT a | 1(_ga)
/p?c=a: 200 MISS b [a] | 200 MISS c [a] | 0
state=off
--- no_error_log
[error]
answer_differ



=== TEST 15: another server of the same configuration
--- edge eval
$main::EDGE . q~ server { listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3;
    location / { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_2; proxy_set_header Host $host; } } ~
--- config eval
main::t(q{
    for _, h in ipairs { "a.on.test", "a.compare.test" } do
        local all = sh("curl -si -H 'Host: " .. h .. "' -H 'X-CFM-Cache-Debug: 1' 'http://127.0.0.1:$TEST_NGINX_RAND_PORT_3/p?c=_ga&c=a'")
        ngx.say(all:match("^HTTP/%S+ (%d+)"), " ", select(2, all:gsub("[Ss]et%-[Cc]ookie", "")), " cookies ", all:lower():find("x-cfm-cache", 1, true) and "shown" or "not shown")
    end
    ngx.say(said())
})
--- response_body
200 2 cookies not shown
200 2 cookies not shown
state=on
--- no_error_log
[error]
uninitialized



=== TEST 16: a fault of ours
--- config eval
main::t(q{
    trio(function(V)
        V.ask("/raw/x?c=PHPSESSID&c=_ga&cfm_fault=answer")
        local l = V.ask("/p?c=_ga&cfm_fault=answer") .. " | " .. V.ask("/p?c=_ga&cfm_fault=answer") .. " | " .. V.stored("/p?c=_ga&cfm_fault=answer")
        -- a copy, with what another visitor was given in it
        return l .. "\n" .. V.ask("/x?c=PHPSESSID&c=_ga&cfm_fault=answer", { "X-Clear: ann\r\n" }) .. "\n" .. V.mark("/p?c=_ga&cfm_fault=answer")
    end)
    ngx.say((said("^[cks]")))
})
--- response_body eval
($ENV{CFM_EDGE_ASAN} // "") eq "1" ? "200 MISS b [_ga] | 200 MISS c [_ga] | 0
200 HIT a [cfm_clearance=ann]
no
failed=12
" : "200 MISS b | 200 HIT b | 1(_ga)
200 HIT a [cfm_clearance=ann]
no

"
--- no_error_log
answer_differ



=== TEST 17: a site's line for the challenge's cookie is gone before this looks
--- config eval
main::t(q{
    trio(each { "/p?c=cfm_clearance%3Dgone", "/p?c=cfm_clearance%3Dgone&c=a" })
    trio(function(V) return V.ask("/p?c=cfm_clearance%3Dgone", { "X-Clear: ann\r\n" }) end)
    -- a copy stored without the guard's word: its line goes too
    trio(function(V) V.ask("/raw/x?c=cfm_clearance%3Dgone") return V.ask("/x?c=cfm_clearance%3Dgone") end)
})
--- response_body
/p?c=cfm_clearance%3Dgone: 200 MISS a | 200 HIT a | 1(cfm_clearance)
/p?c=cfm_clearance%3Dgone&c=a: 200 MISS b [a] | 200 MISS c [a] | 0
200 HIT a [cfm_clearance=ann]
200 HIT a
--- no_error_log
[error]
answer_differ
