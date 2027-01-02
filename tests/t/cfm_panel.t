# ngx_cfm (modules/ngx_cfm/src/panel.rs): cPanel's ports (NATIVE-PANEL.md, P2). Which end a request comes to is modules/cfm_flow's tests' (the real cfm_panel.lua made them),
# that CFM's real listeners and Lua do the same is tests/panel-conf.sh's, with either deciding. This is the way:
#   1     the ends, where cfm-edge decides: no Lua runs, and the daemon is asked about the port;
#   2     a solved challenge: for this port, this visitor; its cookie anew, and the daemon hears of it once;
#   3     a login waits for the daemon with its body unread, which arrives whole: every way that one can come;
#   4     one that leaves meanwhile;
#   5     more questions than a worker has connections do not open the door;
#   6     the daemon away, its page gone, its answers nonsense;
#   7     a list or a switch not there: that check is left out, and counted; the WAF's settings not there: as it ships;
#   8     the node's modes, a header line too many, an IPv6 address for a host;
#   9     compared: the same, another end, a question the Lua never put, another question to the WAF, and a verdict that counts once;
#   10    a fault of ours (the ASan build only): to cPanel;
#   11-14 the directive;
#   22-23 what the node sets for its WAF, from the daemon's file: no Lua told this worker anything.
use Test::Nginx::Socket 'no_plan';
use Digest::SHA 'sha256', 'sha256_hex';
use FindBin;
use MIME::Base64 ();
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(1);
worker_connections(4096);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $TOKEN = "0123456789abcdef0123456789abcdef";
sub file { my ($magic, $rows) = @_; my $about = "1 1700000000"; "$magic $about " . sha256_hex("$about\n$rows") . "\n$rows" }
# tests/front.bin with a list of denies: 203.0.113.66
our $TABLES = do { local (@ARGV, $/) = ("$FindBin::Bin/../front.bin"); my $b = <>;
    substr($b, 105, 1) = "\x02"; substr($b, 72 + 32 + 24, 4) = pack("V", 1); substr($b, 512 + 8, 0) = pack("VVCx3", 0xCB007142, 0, 32);
    substr($b, 16, 8) = pack("Q<", length $b); substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b };
sub node { my @l = ("s cookie_refresh 1", "s cookie_life 3600", "s cadence 0", "s policies 1", "s site_cache 1", "s micro_cache 1", "t 203.0.113.77", @_);
    file("CFMNODE1", join("", map { "$_\n" } @l) . "end " . @l . "\n") }
sub rule { my ($id, $word, $mode, $family, $pos) = @_; qq({"id": $id, "tag": "T$id", "mode": "$mode", "tags": ["$family"], "cfm": {"pos": $pos}, "phase": "request", )
    . qq("where": [{"t": "query"}], "match": [{"op": "pm", "v": ["$word"]}]}) }
our $RULES = '{"version": 1, "window": 32768, "rules": [' . rule(512, "login", "challenge_v2", "WAF_XMLRPC", 40) . ", " . rule(301, "union", "block", "WAF_SQLI", 60) . ", "
    . rule(302, "maybe", "logonly", "WAF_SQLI", 61) . "]}";
our @FILES = (["t.bin", $TABLES], ["n", node()], ["token.lua", "return \"$TOKEN\"\n"], ["rules.json", $RULES]);

our $HTTP = q{
    lua_shared_dict seen 1m;
    set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
    cfm_node $TEST_NGINX_HTML_DIR/n;
    cfm_waf_rules $TEST_NGINX_HTML_DIR/rules.json;
    cfm_throttle on;
    cfm_ask $TEST_NGINX_HTML_DIR/d.sock token=$TEST_NGINX_HTML_DIR/token.lua copies=64k timeout=300ms;
    map $http_x_mode $panel { default on; compare compare; off off; odd odd; }
    init_worker_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget); void cfm_waf_budgets_v1(const uint32_t *of, size_t n); void cfm_waf_headers_v1(int how); int cfm_waf_node_v1(const char *name, size_t name_len, const char *value, size_t value_len); void cfm_panel_gone_v1(void); int cfm_native_status_v1(unsigned char *out, size_t cap);"
        ffi.C.cfm_waf_node_v1("xmlrpc_post_threshold", 21, "8", 1)
        ffi.C.cfm_waf_told_v1(1, 1000, 2048)
        ffi.C.cfm_waf_budgets_v1(ffi.new("uint32_t[6]", 2048, 8192, 32768, 16384, 16384, 32768), 6)
    }
    server { listen unix:$TEST_NGINX_HTML_DIR/d.sock; location / { content_by_lua_block {
        local d, ip = ngx.shared.seen, ngx.var.arg_ip or ""
        if ngx.var.uri == "/nginx/ok/touch" then ngx.req.read_body() d:set("touch", (d:get("touch") or "") .. ngx.req.get_body_data()) return ngx.exit(200) end
        d:incr("n", 1, 0)
        d:set("q", ngx.var.request_uri)
        if ip == "203.0.113.40" then ngx.sleep(0.15) elseif ip == "203.0.113.41" then
            for _ = 1, 400 do if d:get("went") then break end ngx.sleep(0.01) end
        elseif ip == "203.0.113.42" then return ngx.exit(500) elseif ip == "203.0.113.45" then ngx.sleep(1) end
        local b = ({ ["203.0.113.41"] = '{"ip_action":"block","vhost_action":"allow"}', ["203.0.113.43"] = '{"ip_action":"block","vhost_action":"allow"}',
            ["203.0.113.44"] = '{"ip_action":"allow","vhost_action":"challenge","rule_action":"observe"}', ["203.0.113.46"] = '{"ip_action":"block","vhost_action":"allow","policy_deny":true}' })[ip]
            or '{"ip_action":"allow","vhost_action":"allow"}'
        ngx.header["Content-Length"] = #b ngx.print(b)
    } } }
    # cPanel's
    server { listen unix:$TEST_NGINX_HTML_DIR/p.sock; client_max_body_size 0; client_body_buffer_size 8m; location / { content_by_lua_block {
        ngx.req.read_body()
        local b = ngx.req.get_body_data() or ""
        ngx.header["Set-Cookie"] = "cpsession=1"
        ngx.say("cpsrvd ", ngx.var.request_method, " ", ngx.var.request_uri, " ", #b, " ", ngx.md5(b):sub(1, 6), " ", ngx.var.http_transfer_encoding or "-")
    } } }
};
our $SERVER = q{
    set $cfm_upstream "cfm_panel_2083";
    cfm_flow panel 2083 $panel;
    add_header X-Up "[$cfm_upstream]" always;
    access_by_lua_block { ngx.header["X-Lua"] = "ran" ngx.shared.seen:set("went", 1) }
    location / { proxy_pass http://unix:$TEST_NGINX_HTML_DIR/p.sock; proxy_http_version 1.1; proxy_request_buffering off; proxy_buffering off; }
    location = /seen { cfm_flow off; access_by_lua_block { return } content_by_lua_block { ngx.sleep(0.05) ngx.say(tostring(ngx.shared.seen:get(ngx.var.arg_k))) } }
    # what the log has of cPanel's ports so far, without the time and nginx's own end
    location = /log { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        for l in io.lines(ngx.config.prefix() .. "logs/error.log") do local m = l:match("%[cfm_panel[%w_]*%] .*") if m then ngx.say((m:gsub(", client: .*", ""))) end end ngx.say("end")
    } }
    location = /gone { cfm_flow off; access_by_lua_block { return } content_by_lua_block { require("ffi").C.cfm_panel_gone_v1() ngx.say("gone") } }
    location = /status { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        local b = ffi.new("unsigned char[16384]")
        local s = require("cjson").decode(ffi.string(b, ffi.C.cfm_native_status_v1(b, 16384))).flow.panel
        local function all(t) local l = {} for k, v in pairs(t) do l[#l + 1] = k .. "=" .. v end table.sort(l) return #l > 0 and table.concat(l, " ") or "-" end
        ngx.say("did ", all(s.did), "; same ", all(s.same), "; differ ", s.differ, " short ", s.short, " skipped ", s.skipped, " failed ", s.failed, " lacked ", s.lacked, " unasked ", s.unasked)
        if ngx.var.arg_row then ngx.say("in a row ", s.row) end
    } }
};
# cfm_panel.lua's part, and what it may do otherwise
our $UNTOLD = $HTTP =~ s/^ +ffi\.C\.cfm_waf_(node|told|budgets)_v1.*\n//mgr;
our $COMPARED = $HTTP . q{
    init_by_lua_block {
        local ffi, base = require "ffi", require "resty.core.base"
        ffi.cdef [[
            typedef struct { const unsigned char *data; size_t len; } str_t;
            typedef struct { uint32_t size, max_headers; str_t method, uri, raw_uri, query, host, cookie, body; size_t body_budget; uint32_t body_flags, reserved; size_t body_read;
                str_t client, peer, facts; uint32_t client_flags, reserved2; } in_t;
            typedef struct { uint32_t id, action, ttl, was; str_t reason; } ruling_t;
            typedef struct { uint32_t size, flags; str_t line; const uint32_t *skip; size_t skips; str_t count_as; size_t wide; uint32_t after_challenge, after_high_risk; } how_t;
            typedef struct { uint32_t size, hits, notes, silents, head, cleared, cleared_head, turned, uncounted, failed; const ruling_t *hit; const void *note; const uint32_t *silent; } out_t;
            int cfm_waf_decide_v1(void *r, const in_t *in, const how_t *how, out_t *out);
            void cfm_panel_said_v1(void *r, int what, int ip, int vhost, int rule, int policy);
            void cfm_panel_away_v1(void *r, int away);
            int cfm_panel_solved_v1(void *r);
        ]]
        local function give(to, s) to.data, to.len = ffi.cast("const unsigned char *", s), #s end
        local keep
        -- as cfm_panel.lua does it, or not
        function panel()
            local i, h, o, r = ffi.new("in_t"), ffi.new("how_t"), ffi.new("out_t"), base.get_request()
            local arg = ngx.req.get_uri_args()
            i.size, h.size, o.size = ffi.sizeof(i), ffi.sizeof(h), ffi.sizeof(o)
            keep = { ngx.req.get_method(), ngx.var.uri, arg.query or ngx.var.args or "", ngx.var.host, ngx.var.remote_addr, arg.cookie or ngx.var.http_cookie or "", "" }
            i.max_headers, i.body_budget, i.body_flags, i.body_read, h.wide, h.after_challenge, h.after_high_risk = 1000, 2048, 2, 32768, 32768, 1, 5
            give(i.method, keep[1]) give(i.uri, keep[2]) give(i.query, keep[3]) give(i.host, keep[4]) give(i.client, keep[5]) give(i.peer, keep[5]) give(i.cookie, keep[6]) give(i.body, keep[7])
            give(h.count_as, keep[5])
            if not arg.nowaf then
                ffi.C.cfm_waf_decide_v1(r, i, h, o)
                ngx.header["X-Waf"] = o.hits > 0 and o.hit[0].id or "-"
                if o.hits > 0 and o.hit[0].action == 5 then ngx.header["Cache-Control"] = "private, no-store" return ngx.exit(403) end
            end
            if arg.refuse then return ngx.exit(403) end
            if ngx.var.uri == "/" then
                ngx.header["X-CFM-Panel-Scope"], ngx.header["X-CFM-Panel-Clearance"] = "panel:2083", arg.word or "missing"
                if not arg.nosay then ffi.C.cfm_panel_said_v1(r, 0, 0, 0, 0, 0) end
                if arg.good then ngx.header["X-CFM-Panel-Clearance"], ngx.header["Set-Cookie"], ngx.var.cfm_upstream = "clearance_valid", "cfm_clearance_p2083=n", "cfm_panel_origin" return end
                if (ngx.var.http_user_agent or ""):find("Moz") then
                    ffi.C.cfm_panel_away_v1(r, arg.away and 1 or 0)
                    if not arg.away and not arg.nosolved and ffi.C.cfm_panel_solved_v1(r) == 1 then arg.away = true end
                    if not arg.away then
                        ngx.header["Cache-Control"] = "no-store"
                        return ngx.redirect(arg.to or "/__cfm_challenge?next=" .. ngx.escape_uri(ngx.var.request_uri), 307)
                    end
                end
            end
            ngx.var.cfm_upstream = "cfm_panel_origin"
        end
    }
};
our $WHO = "CF-Connecting-IP: 203.0.113.9";
# a good clearance of .9's for 2083
sub token { my $exp = time + 600; my $mac = Digest::SHA::hmac_sha256_hex("1|$exp|203.0.113.9|srv.example|panel:2083|n", $TOKEN);
    MIME::Base64::encode_base64url(qq({"v":"1","exp":$exp,"ip":"203.0.113.9","host":"srv.example","scope":"panel:2083","nonce":"n","hmac":"$mac"})) }
sub who { my ($ip, @more) = @_; join("\n", "CF-Connecting-IP: 203.0.113.$ip", "Host: srv.example", @more) }
our $MOZ = "User-Agent: Mozilla/5.0";

run_tests();

__DATA__

=== TEST 1: the ends
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- request eval
["GET /json-api/x", "GET /a.css", "GET /x?a=union", "GET /cpsess12/x?a=union", "GET /__cfm_verify", "GET /", "GET /seen?k=q", "GET /login/?a=1", "GET /", "GET /", "GET /", "GET /",
 "GET /json-api/x", "GET /x?a=maybe", "GET /status", "GET /log"]
--- more_headers eval
[main::who(9, $main::MOZ), main::who(9), main::who(9), main::who(9), main::who(9), main::who(9), "", main::who(9, $main::MOZ), main::who(43, $main::MOZ), main::who(46), main::who(66),
 main::who(44, $main::MOZ), main::who(9, "Authorization: Basic %%%"), main::who(9), "", ""]
--- error_code eval
[200, 200, 403, 200, 404, 200, 200, 307, 403, 403, 403, 307, 403, 200, 200, 200]
--- response_headers eval
["!X-Lua\nX-Up: [cfm_panel_passthrough]\n!X-CFM-Panel-Scope", "!X-Lua\nX-Up: [cfm_panel_origin]", "!X-Lua\nX-Up: [cfm_panel_2083]\nCache-Control: private, no-store", "X-Up: [cfm_panel_origin]",
 "!X-Lua\nX-Up: [cfm_panel_2083]\n!Cache-Control", "X-Up: [cfm_panel_origin]\nX-CFM-Panel-Scope: panel:2083\nX-CFM-Panel-Clearance: missing\n!Cache-Control", "!X-None",
 "!X-Lua\nX-Up: [cfm_panel_2083]\nX-CFM-Panel-Scope: panel:2083\nX-CFM-Panel-Clearance: missing\nCache-Control: no-store\nLocation: /__cfm_challenge?next=%2Flogin%2F%3Fa%3D1",
 "X-Up: [cfm_panel_2083]\nX-CFM-Panel-Scope: panel:2083\nCache-Control: private, no-store", "X-Up: [cfm_block_policy]\nX-CFM-Panel-Scope: panel:2083", "X-Up: [cfm_block_policy]",
 "X-Up: [cfm_panel_2083]\nCache-Control: no-store", "X-Up: [cfm_panel_2083]\n!X-CFM-Panel-Scope\nCache-Control: private, no-store", "X-Up: [cfm_panel_origin]", "!X-None", "!X-None"]
--- response_body_like eval
["^cpsrvd GET /json-api/x 0 ", "^cpsrvd GET /a.css ", "403", "^cpsrvd GET /cpsess12/x", "404", "^cpsrvd GET / ",
 qr{^/nginx/decision\?ip=203\.0\.113\.9&host=srv\.example&uri=%2F&qs=&method=GET&scheme=http&ua=-&country=&scope=panel%3A2083&px=1$}, "307", "403", "403", "403", "307", "403", "^cpsrvd GET /x.a=maybe",
 qr/^did bad_login=1 challenge=2 decision=3 internal=1 own=1 program=1 rest=3 waf=1; same -; differ 0 short 0 skipped 0 failed 0 lacked 0 unasked 0$/,
 "^" . quotemeta("[cfm_panel_waf] enforce=block scope=panel:2083 ip=203.0.113.9 host=srv.example uri=/x method=GET reason=WAF_SQLI:T301 rule_id=301 ua=-
[cfm_panel_decision] enforce=block scope=panel:2083 ip=203.0.113.43 host=srv.example uri=/ ip_action=block vhost_action=allow rule_action=- cached=0
[cfm_panel_decision] enforce=block scope=panel:2083 ip=203.0.113.46 host=srv.example uri=/ ip_action=block vhost_action=allow rule_action=- cached=0
[cfm_panel_decision] enforce=block scope=panel:2083 ip=203.0.113.66 host=srv.example uri=/ ip_action=block vhost_action=allow rule_action=- cached=0 policy_deny=edge
[cfm_panel_decision] logonly=would_enforce scope=panel:2083 ip=203.0.113.44 host=srv.example uri=/ ip_action=allow vhost_action=challenge rule_action=observe cached=0
[cfm_panel_waf] logonly=would_logonly scope=panel:2083 ip=203.0.113.9 host=srv.example uri=/x method=GET reason=WAF_SQLI:T302 rule_id=302 ua=-
end
") . "\$"]
--- no_error_log
[error]



=== TEST 2: a solved challenge
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef [[int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len, const unsigned char *scope, size_t scope_len,
            const unsigned char *secret, size_t secret_len, int64_t exp, unsigned char *out, size_t cap);
            int cfm_clear_check_v1(const unsigned char *t, size_t tl, const unsigned char *ip, size_t il, const unsigned char *h, size_t hl, const unsigned char *s, size_t sl, const unsigned char *k, size_t kl, int64_t now);]]
        local key, b = "0123456789abcdef0123456789abcdef", ffi.new("unsigned char[4096]")
        local function get(name, scope, ip, method, life)
            local n = ffi.C.cfm_clear_mint_v1("203.0.113.9", 11, "srv.example", 11, scope, #scope, key, #key, ngx.time() + (life or 60), b, 4096)
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send((method or "GET") .. " /login/ HTTP/1.0\r\nHost: srv.example\r\nUser-Agent: Mozilla\r\nCF-Connecting-IP: " .. ip .. "\r\nCookie: a=b; " .. name .. "=" .. ffi.string(b, n) .. "\r\n\r\n"))
            local a = assert(s:receive("*a"))
            local t, more = a:match("Set%-Cookie: cfm_clearance_p2083=([^;]+)(;[^\r]*)")
            ngx.say(a:match("^HTTP/1.1 (%d+)"), " ", a:match("X%-CFM%-Panel%-Clearance: (%S+)"), " ", a:match("X%-Lua") or "native", " ", a:match("cpsession=1") or "-", " ",
                t and ffi.C.cfm_clear_check_v1(t, #t, ip, #ip, "srv.example", 11, "panel:2083", 10, key, #key, ngx.time() + 3500) or "-", " ", more or "-")
        end
        get("cfm_clearance_p2083", "panel:2083", "203.0.113.9") get("cfm_clearance_p2083", "panel:2083", "203.0.113.9")
        get("cfm_clearance_p2083", "panel:2087", "203.0.113.9") get("cfm_clearance_p2083", "web", "203.0.113.9") get("cfm_clearance", "panel:2083", "203.0.113.9")
        get("cfm_clearance_p2083", "panel:2083", "203.0.113.8") get("cfm_clearance_p2083", "panel:2083", "203.0.113.9", "GET", -5)
        get("cfm_clearance_p2083", "panel:2083", "203.0.113.43")
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /go", "GET /seen?k=touch", "GET /status", "GET /log"]
--- response_body eval
["200 clearance_valid native cpsession=1 0 ; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax\n" x 2 . "307 scope_mismatch native - - -\n" x 2 . "307 missing native - - -\n307 ip_mismatch native - - -\n307 expired native - - -\n403 ip_mismatch native - - -\n",
 qq({"ip":"203.0.113.9","host":"srv.example","scope":"panel:2083","ttl_sec":3600}\n), "did challenge=5 cleared=2 decision=1; same -; differ 0 short 0 skipped 0 failed 0 lacked 0 unasked 0\n",
"[cfm_panel_trace] scope=panel:2083 ip=203.0.113.9 host=srv.example cookie_present=1 validator_reason=scope_mismatch
[cfm_panel_trace] scope=panel:2083 ip=203.0.113.8 host=srv.example cookie_present=1 validator_reason=ip_mismatch
[cfm_panel_trace] scope=panel:2083 ip=203.0.113.43 host=srv.example cookie_present=1 validator_reason=ip_mismatch
[cfm_panel_decision] enforce=block scope=panel:2083 ip=203.0.113.43 host=srv.example uri=/login/ ip_action=block vhost_action=allow rule_action=- cached=0
end
"]
--- no_error_log
[error]



=== TEST 3: a login that waits, with its body
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local function post(head, parts, n)
            local s = assert(ngx.socket.tcp())
            s:settimeout(5000)
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            local a = {}
            for i = 1, n or 1 do
                assert(s:send("POST /login/?" .. i .. " HTTP/1.1\r\nHost: srv.example\r\nCF-Connecting-IP: 203.0.113.40\r\n" .. head .. "\r\n\r\n"))
                for _, p in ipairs(parts) do if type(p) == "number" then ngx.sleep(p) else assert(s:send(p)) end end
                local code, len, chunked
                repeat
                    code = assert(s:receive("*l")):match("^HTTP/1.1 (%d+)")
                    repeat local l = assert(s:receive("*l")) len, chunked = tonumber(l:match("^Content%-Length: (%d+)")) or len, chunked or l:find("chunked", 1, true) until l == ""
                until code ~= "100"
                local b = ""
                if chunked then repeat local c = tonumber(s:receive("*l"), 16) b = b .. s:receive(c) s:receive(2) until c == 0 else b = s:receive(len) end
                a[i] = code .. " " .. b:gsub("\n", "")
            end
            ngx.say(table.concat(a, " | "))
        end
        local big = ("0123456789abcdef"):rep(65536) -- 1 MB
        ngx.say(ngx.md5("user=a&pass=b"):sub(1, 6), " ", ngx.md5(big):sub(1, 6))
        post("Content-Length: 13", { "user=a&pass=b" }, 3)              -- with the headers, on a kept connection
        post("Content-Length: 13", { 0.05, "user=a&", 0.05, "pass=b" }) -- while it waits
        post("Content-Length: 13", { "user=", 0.3, "a&pass=b" })        -- and after
        post("Content-Length: " .. #big, { big })
        post("Transfer-Encoding: chunked", { "7\r\nuser=a&\r\n", 0.05, "6\r\npass=b\r\n0\r\n\r\n" }, 2)
        post("Content-Length: 13\r\nExpect: 100-continue", { 0.3, "user=a&pass=b" })
        post("Content-Length: 0", {}, 2)
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /go", "GET /status"]
--- timeout: 15
--- response_body_like eval
[qr/^(\w+) (\w+)
200 cpsrvd POST \/login\/\?1 13 \1 - \| 200 cpsrvd POST \/login\/\?2 13 \1 - \| 200 cpsrvd POST \/login\/\?3 13 \1 -
200 cpsrvd POST \/login\/\?1 13 \1 -
200 cpsrvd POST \/login\/\?1 13 \1 -
200 cpsrvd POST \/login\/\?1 1048576 \2 -
200 cpsrvd POST \/login\/\?1 13 \1 chunked \| 200 cpsrvd POST \/login\/\?2 13 \1 chunked
200 cpsrvd POST \/login\/\?1 13 \1 -
200 cpsrvd POST \/login\/\?1 0 d41d8c - \| 200 cpsrvd POST \/login\/\?2 0 d41d8c -
$/, qr/^did program=11; .* failed 0 lacked 0 unasked 0$/]
--- no_error_log
[error]
[alert]



=== TEST 4: who asked is gone
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        for i, req in ipairs({ "GET / HTTP/1.1\r\n\r\n", "POST /login/ HTTP/1.1\r\nContent-Length: 5\r\n\r\n", "POST /login/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nab" }) do
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send((req:gsub("\r\n", "\r\nHost: srv.example\r\nCF-Connecting-IP: 203.0.113.40\r\n", 1))))
            ngx.sleep(0.05)
            s:close()
        end
        ngx.sleep(0.5)
        ngx.say("gone")
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /go", "GET /a.css"]
--- more_headers eval: main::who(9)
--- response_body_like eval
["gone", "^cpsrvd GET /a.css"]
--- no_error_log
[alert]



=== TEST 5: more questions than connections
--- http_config eval: $main::HTTP =~ s/timeout=300ms/timeout=8s/r
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local refused, sent, let_in, s = 0, 0, 0, {}
        for i = 1, 700 do
            s[i] = assert(ngx.socket.tcp())
            s[i]:settimeout(8000)
            assert(s[i]:connect("127.0.0.1", ngx.var.server_port))
            assert(s[i]:send("GET /?" .. i .. " HTTP/1.0\r\nHost: srv.example\r\nUser-Agent: Mozilla\r\nCF-Connecting-IP: 203.0.113.41\r\n\r\n"))
        end
        -- those that were not asked have their answer before the daemon says anything
        ngx.sleep(0.5)
        -- a program is let in without the daemon's word, as it is where the daemon says nothing of it
        local p = assert(ngx.socket.tcp())
        assert(p:connect("127.0.0.1", ngx.var.server_port))
        assert(p:send("GET /?p HTTP/1.0\r\nHost: srv.example\r\nUser-Agent: curl/8\r\nCF-Connecting-IP: 203.0.113.41\r\n\r\n"))
        local program = assert(p:receive("*a")):match("cpsrvd GET /%?p") or "refused"
        ngx.shared.seen:set("went", 1)
        for i = 1, 700 do
            local a = assert(s[i]:receive("*a"))
            if a:find("^HTTP/1.1 403") then refused = refused + 1 elseif a:find("^HTTP/1.1 307") then sent = sent + 1 else let_in = let_in + 1 end
        end
        ngx.say(refused + sent, " ", sent > 100 and "some sent to the challenge" or "all asked", ", let in: ", let_in, "; a program: ", program)
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /go", "GET /status", "GET /log"]
--- response_body_like eval
["^700 some sent to the challenge, let in: 0; a program: cpsrvd GET /\\?p\$", qr/failed 0 lacked 0 unasked 1\d\d$/, "no connection is left: its word is missing, and a browser meets the challenge"]
--- timeout: 20
--- no_error_log
[error]



=== TEST 6: the daemon away, its page gone, its answers nonsense
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [@main::FILES]
--- request eval
["GET /", "GET /", "GET /", "GET /gone", "GET /", "GET /", "GET /?x=union", "GET /", "GET /status", "GET /log"]
--- more_headers eval
[main::who(42, $main::MOZ), main::who(45, $main::MOZ), main::who(45), "", main::who(9, $main::MOZ), main::who(43, $main::MOZ), main::who(9, $main::MOZ), main::who(42, $main::MOZ), "", ""]
--- error_code eval
[307, 200, 200, 200, 200, 403, 403, 200, 200, 200]
--- response_headers eval
["X-Up: [cfm_panel_2083]", "X-Up: [cfm_panel_origin]\n!Cache-Control\nX-CFM-Panel-Clearance: missing", "X-Up: [cfm_panel_origin]", "!X-None", "X-Up: [cfm_panel_origin]", "X-Up: [cfm_panel_2083]",
 "X-Up: [cfm_panel_2083]", "X-Up: [cfm_panel_origin]", "!X-None", "!X-None"]
--- response_body_like eval
["307", "^cpsrvd", "^cpsrvd", "gone", "^cpsrvd", "403", "403", "^cpsrvd", qr/^did challenge=1 daemon_away=3 decision=1 program=1 waf=1; same -; differ 0 short 0 skipped 0 failed 0 lacked 0 unasked 0$/,
 "\\[cfm_panel\\] the daemon does not answer: browsers reach the panel's login without the challenge; said once a minute"]



=== TEST 7: nothing is there
--- http_config eval: $main::HTTP =~ s/ffi\.C\.cfm_waf_told_v1\(1, 1000, 2048\)//r =~ s/\.lua copies/.none copies/r
--- config eval: $main::SERVER
--- user_files eval: [["rules.json", $main::RULES]]
--- request eval
["GET /x?a=b", "GET /", "GET /cpsess1/x", "GET /status", "GET /log", "GET /x?a=union"]
--- more_headers eval
[main::who(9), main::who(9, $main::MOZ), main::who(9), "", "", main::who(9)]
--- error_code eval
[(200) x 5, 403]
--- response_headers eval
["!X-Lua\nX-Up: [cfm_panel_origin]", "!X-Lua\nX-Up: [cfm_panel_origin]\nX-CFM-Action: bypass_validator_degraded\nX-CFM-Panel-Clearance: missing_clearance_secret", "!X-Lua\nX-Up: [cfm_panel_origin]", "!X-None", "!X-None", "!X-Lua\nX-CFM-Action: block"]
--- response_body_like eval
["^cpsrvd", "^cpsrvd", "^cpsrvd", qr/^did no_secret=1 rest=2; same -; differ 0 short 0 skipped 0 failed 0 lacked [1-9]\d* unasked 0$/, quotemeta("[cfm_panel] no clearance can be checked (missing_clearance_secret)"), "403"]



=== TEST 8: the modes, header lines, an IPv6 address
--- http_config eval: $main::HTTP =~ s/told_v1\(1, 1000, 2048\)/told_v1(1, 5, 2048) ffi.C.cfm_waf_headers_v1(2)/r
--- config eval: $main::SERVER
--- user_files eval: [["t.bin", $main::TABLES], ["n", main::node("p waf logonly", "p decision off")], @main::FILES[2, 3]]
--- request eval
["GET /x?a=union", "GET /", "GET /x", "GET /seen?k=n", "GET /", "GET /status", "GET /log"]
--- more_headers eval
[main::who(9), main::who(43, $main::MOZ), main::who(9, map { "X-$_: 1" } 1 .. 6), "", "CF-Connecting-IP: 203.0.113.9\nHost: [2001:db8::1]:2083\n$main::MOZ", "", ""]
--- error_code eval
[200, 307, 200, 200, 307, 200, 200]
--- response_body_like eval
["^cpsrvd", "307", "^cpsrvd", "nil", "307", qr/^did challenge=2 rest=2;/,
 "^" . quotemeta("[cfm_panel_waf] logonly=would_block scope=panel:2083 ip=203.0.113.9 host=srv.example uri=/x method=GET reason=WAF_SQLI:T301 rule_id=301 ua=-
[cfm_panel_waf] logonly=would_block scope=panel:2083 ip=203.0.113.9 host=srv.example uri=/x method=GET reason=WAF_HEADER_LINES rule_id=- ua=-
end
") . "\$"]
--- no_error_log
[error]



=== TEST 9: compared
--- http_config eval: $main::COMPARED
--- config eval
$main::SERVER =~ s/ngx.header\["X-Lua"\] = "ran"/ngx.header["X-Lua"] = "ran" panel()/r
--- user_files eval: [@main::FILES]
--- request eval
["GET /x", "GET /", "GET /", "GET /x?a=union", ("GET /x?a=login") x 8, "GET /status", "GET /x?refuse=1", "GET /?nosay=1", "GET /?word=expired", "GET /?away=1", "GET /?to=/other", "GET /x?cookie=a", "GET /x?a=union&query=b", "GET /x?nowaf=1",
 "GET /x?a=union", "GET /status", "GET /log"]
--- more_headers eval
[map { $_ eq "" ? "" : "$_\nX-Mode: compare" } main::who(9), main::who(9), main::who(9, $main::MOZ), (main::who(9)) x 9, "", (main::who(9)) x 3, (main::who(9, $main::MOZ)) x 2, (main::who(9)) x 4, "", ""]
--- error_code eval
[200, 200, 307, 403, (200) x 8, 200, 403, 200, 200, 200, 307, 200, 200, 200, 403, 200, 200]
--- response_headers eval
# (our verdict is for our question only: who asks another, here without what hits, has an answer of its own)
# (the eighth login in 20 s is one too many; if each were counted twice, the fourth)
[("X-Lua: ran\nX-Waf: -") x 3, "X-Waf: 301", ("X-Waf: -") x 7, "X-Waf: 512", "!X-None", ("X-Lua: ran") x 6, "X-Lua: ran\nX-Waf: -", ("X-Lua: ran") x 2, "!X-None", "!X-None"]
--- response_body_like eval
["^cpsrvd", "^cpsrvd", "307", "403", ("^cpsrvd") x 8, qr/^did -; same challenge=1 program=1 rest=9 waf=1; differ 0 short 0 skipped 0 failed 0 lacked 0 unasked 0$/,
 "403", "^cpsrvd", "^cpsrvd", "^cpsrvd", "307", ("^cpsrvd") x 3, "403", qr/^did -; same challenge=1 program=1 rest=9 waf=2; differ 7 short 1 skipped 0 failed 0 lacked 0 unasked 0$/, qr/^\[cfm_panel\] native_differ in=/]
--- no_error_log
[error]



=== TEST 10: a fault of ours
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /go { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
        local function get(path)
            local s = assert(ngx.socket.tcp())
            assert(s:connect("127.0.0.1", ngx.var.server_port))
            assert(s:send("GET " .. path .. " HTTP/1.0\r\nHost: srv.example\r\nUser-Agent: Mozilla\r\nCF-Connecting-IP: 203.0.113.43\r\n\r\n"))
            local a = assert(s:receive("*a"))
            return a:match("^HTTP/1.1 (%d+)") .. " " .. a:match("X%-Up: (%S+)") .. " " .. (a:match("X%-Lua") or "native")
        end
        local there = get("/?cfm_fault=1")
        ngx.say(there == "200 [cfm_panel_origin] native" and "to cPanel" or there == "403 [cfm_panel_2083] native" and "a word like others" or there)
    } }
}
--- user_files eval: [@main::FILES]
--- request
GET /go
--- response_body_like eval
$ENV{CFM_EDGE_ASAN} ? "to cPanel" : "a word like others"



=== TEST 11: the directive needs a port
--- config
    set $cfm_upstream "";
    cfm_flow panel 0 $host;
--- must_die
--- error_log
"cfm_flow" directive needs a port



=== TEST 12: and a variable
--- config
    set $cfm_upstream "";
    cfm_flow panel 2083 on;
--- must_die
--- error_log
"cfm_flow" directive takes



=== TEST 13: front takes no port
--- config
    cfm_flow front 2083 $host;
--- must_die
--- error_log
"cfm_flow" directive takes



=== TEST 14: one is enough
--- config
    set $cfm_upstream "";
    cfm_flow panel 2083 $host;
    cfm_flow off;
--- must_die
--- error_log
"cfm_flow" directive is duplicate



=== TEST 15: other settings, which one of the two has first; and a mode that is none
--- http_config eval: $main::COMPARED
--- config eval
$main::SERVER =~ s/ngx.header\["X-Lua"\] = "ran"/ngx.header["X-Lua"] = "ran" panel()/r . q{
    location = /renew { cfm_flow off; access_by_lua_block { return } content_by_lua_block { assert(os.rename("$TEST_NGINX_HTML_DIR/n2", "$TEST_NGINX_HTML_DIR/n")) ngx.say("renewed") } }
    location = /wait { cfm_flow off; access_by_lua_block { return } content_by_lua_block { ngx.sleep(1.3) ngx.say("waited") } }
}
--- user_files eval: [@main::FILES, ["n2", main::node("p waf logonly")]]
--- request eval
["GET /x?a=union", "GET /renew", "GET /x?a=union&nowaf=1", "GET /wait", "GET /x?a=union", "GET /status", "GET /x?a=union", "GET /log"]
--- more_headers eval
["$main::WHO\nX-Mode: compare", "", "$main::WHO\nX-Mode: compare", "", "$main::WHO\nX-Mode: compare", "", "$main::WHO\nX-Mode: odd", ""]
--- error_code eval: [403, 200, 200, 200, 403, 200, 403, 200]
--- response_body_like eval
["403", "renewed", "^cpsrvd", "waited", "403", qr/^did -; same waf=1; differ 0 short 0 skipped 2 failed 0 lacked 0 unasked 0$/, "403", "^" . quotemeta('[cfm_panel] $cfm_panel_mode is "odd", which is none: cfm_panel.lua decides')]
--- no_error_log
[error]



=== TEST 16: a solved challenge whose cookie does not come back
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /__cfm_verify { cfm_flow solved 2083; access_by_lua_block { return } content_by_lua_block {
        ngx.header["Set-Cookie"] = ({ good = { "x=1", "cfm_clearance_p2083=a.b; Path=/" }, other = "cfm_clearance_p2087=a.b", web = "cfm_clearance=a.b", none = "cfm_clearance_p2083=; Path=/" })[ngx.var.arg_is]
        ngx.say("verify")
    } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /", "GET /__cfm_verify?is=other", "GET /__cfm_verify?is=web", "GET /__cfm_verify?is=no", "GET /", "GET /__cfm_verify?is=good", "GET /login/?a", "POST /login/\nuser=a", "GET /", "GET /", "GET /", "GET /x?a=union", "GET /", "GET /__cfm_verify?is=none", "GET /", "GET /status", "GET /log"]
--- more_headers eval
[(main::who(9, $main::MOZ)) x 8, main::who(9, "User-Agent: Mozilla/other"), main::who(10, $main::MOZ), main::who(43, $main::MOZ), main::who(9, $main::MOZ), "CF-Connecting-IP: 203.0.113.9\nHost: other.example\n$main::MOZ", (main::who(11, $main::MOZ)) x 2, "", ""]
--- error_code eval: [307, 200, 200, 200, 307, 200, 200, 200, 307, 307, 403, 403, 307, 200, 200, 200, 200]
--- response_body_like eval
["307", ("verify") x 3, "307", "verify", "^cpsrvd GET /login/", "^cpsrvd POST /login/ 6", "307", "307", "403", "403", "307", "verify", "^cpsrvd",
 qr/^did challenge=5 decision=1 solved=3 waf=1; same -; differ 0 short 0 skipped 0 failed 0 lacked 0 unasked 0$/,
 # (each of them once, and nobody else)
 qr/^(?:(?!.*came back).*\n)*\[cfm_panel\] scope=panel:2083 ip=203\.0\.113\.9 solved the challenge and came back without a good cookie: it reaches the panel's login; said once a minute of it\n(?:(?!.*came back).*\n)*\[cfm_panel\] scope=panel:2083 ip=203\.0\.113\.11 solved .*\n(?:(?!.*came back).*\n)*$/]
--- no_error_log
[error]



=== TEST 17: where the Lua decides, it asks that here
--- http_config eval: $main::COMPARED
--- config eval
$main::SERVER =~ s/ngx.header\["X-Lua"\] = "ran"/ngx.header["X-Lua"] = "ran" panel()/r . q{
    location = /__cfm_verify { cfm_flow solved 2083; access_by_lua_block { return } content_by_lua_block { ngx.header["Set-Cookie"] = "cfm_clearance_p2083=a.b; Path=/" ngx.say("verify") } }
}
--- user_files eval: [@main::FILES]
--- request eval
["GET /", "GET /__cfm_verify", "GET /", "GET /?nosolved=1", "GET /status"]
--- more_headers eval
[map { $_ ? "$_\nX-Mode: compare" : "" } (main::who(9, $main::MOZ)) x 4, ""]
--- error_code eval: [307, 200, 200, 307, 200]
--- response_body_like eval
["307", "verify", "^cpsrvd", "307", qr/^did -; same challenge=1 solved=1; differ 0 short 1 skipped 0 failed 0 lacked 0 unasked 0$/]
--- no_error_log
[error]



=== TEST 18: solved needs a port
--- config
    cfm_flow solved x;
--- must_die
--- error_log
"cfm_flow" directive needs a port



=== TEST 19: in a row, until one comes with a good cookie
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{ location = /__cfm_verify { cfm_flow solved 2083; access_by_lua_block { return } content_by_lua_block { ngx.header["Set-Cookie"] = "cfm_clearance_p2083=a.b; Path=/" ngx.say("verify") } } }
--- user_files eval: [@main::FILES]
--- request eval
["GET /__cfm_verify", "GET /__cfm_verify", "GET /", "GET /", "GET /", "GET /status?row=1", "GET /", "GET /status?row=1"]
--- more_headers eval
[main::who(9, $main::MOZ), main::who(10, $main::MOZ), main::who(9, $main::MOZ), main::who(9, $main::MOZ), main::who(10, $main::MOZ), "", main::who(9, $main::MOZ, "Cookie: cfm_clearance_p2083=" . main::token()), ""]
--- response_body_like eval
["verify", "verify", ("^cpsrvd") x 3, "in a row 2", "^cpsrvd", "in a row 0"]
--- no_error_log
[error]



=== TEST 20: a CFM from before `cfm_flow solved`, which does not ask
--- http_config eval: $main::COMPARED
--- config eval: $main::SERVER =~ s/ngx.header\["X-Lua"\] = "ran"/ngx.header["X-Lua"] = "ran" panel()/r
--- user_files eval: [@main::FILES]
--- request eval: ["GET /?nosolved=1", "GET /status"]
--- more_headers eval: [main::who(9, $main::MOZ) . "\nX-Mode: compare", ""]
--- error_code eval: [307, 200]
--- response_body_like eval: ["307", qr/^did -; same challenge=1; differ 0 short 0 /]
--- no_error_log
[error]



=== TEST 21: in a row, where the Lua decides; a port that is not compared counts for nothing there
--- http_config eval: $main::COMPARED
--- config eval
$main::SERVER =~ s/ngx.header\["X-Lua"\] = "ran"/ngx.header["X-Lua"] = "ran" panel()/r
    . q{ location = /__cfm_verify { cfm_flow solved 2083; access_by_lua_block { return } content_by_lua_block { ngx.header["Set-Cookie"] = "cfm_clearance_p2083=a.b; Path=/" ngx.say("verify") } } }
--- user_files eval: [@main::FILES]
--- request eval
[("GET /__cfm_verify") x 3, "GET /", "GET /", "GET /", "GET /", "GET /status?row=1", "GET /?good=1", "GET /status?row=1"]
--- more_headers eval
[map({ main::who($_, $main::MOZ) } 9, 10, 11), map({ main::who($_, $main::MOZ, "X-Mode: compare") } 9, 10, 9), main::who(11, $main::MOZ, "X-Mode: off"), "",
 main::who(9, $main::MOZ, "X-Mode: compare", "Cookie: cfm_clearance_p2083=" . main::token()), ""]
--- response_body_like eval
[("verify") x 3, ("^cpsrvd") x 4, qr/^did -; same solved=3; differ 0 short 0 .*\nin a row 2$/, "^cpsrvd", qr/^did -; same cleared=1 solved=3; differ 0 short 0 .*\nin a row 0$/]
--- no_error_log
[error]



=== TEST 22: what the node sets for its WAF, from the daemon's file: as it ships, from the first request on
--- http_config eval: $main::UNTOLD
--- config eval: $main::SERVER
--- user_files eval: [["t.bin", $main::TABLES], ["n", main::node("w on")], @main::FILES[2, 3]]
--- request eval
["GET /x?a=union", "GET /status"]
--- more_headers eval
[main::who(9), ""]
--- error_code eval
[403, 200]
--- response_body_like eval
["403", qr/^did waf=1; .* lacked 0 /]
--- no_error_log
[error]



=== TEST 23: and otherwise: a rule's mode; the WAF off; a file that does not say
--- http_config eval: $main::UNTOLD
--- config eval
$main::SERVER . q{ location = /put { cfm_flow off; access_by_lua_block { return } content_by_lua_block {
    local dir = ngx.config.prefix() .. "html/" assert(os.rename(dir .. ngx.var.arg_f, dir .. "n")) ngx.sleep(1.3) ngx.say("put") } } }
--- timeout: 10
--- user_files eval
[["t.bin", $main::TABLES], ["n", main::node("w on", "w 301 logonly")], ["n2", main::node("w on", "w enabled 0")], ["n3", main::node()], @main::FILES[2, 3]]
--- request eval
["GET /x?a=union", "GET /put?f=n2", "GET /x?a=union", "GET /status", "GET /put?f=n3", "GET /x?a=union", "GET /status", "GET /log"]
--- more_headers eval
[main::who(9), "", main::who(9), "", "", main::who(9), "", ""]
--- response_body_like eval
["^cpsrvd", "put", "^cpsrvd", qr/^did rest=2; .* lacked 0 /, "put", "^cpsrvd", qr/^did rest=3; .* lacked 1 /,
 quotemeta("[cfm_panel_waf] logonly=would_logonly scope=panel:2083") . ".* rule_id=301"]
--- no_error_log
[error]
