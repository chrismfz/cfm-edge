# ngx_cfm (modules/ngx_cfm/src/tables.rs): cfm_tables and what CFM's Lua asks of it
# (NATIVE-TABLES.md):
#   - not set: no timer, one info line, every answer "not reported" (-1);
#   - the answers are the shared ones (modules/cfm_tables/tests/tables.txt, which CFM's own
#     tests run on the same file);
#   - each worker has the file before it takes a connection, and another one within its
#     interval; a damaged, foreign or missing one leaves what it has;
#   - a reload, and a file that comes later;
#   - the directive refuses what it cannot use;
#   - the status says all of it.
# The file's own rules are cfm_tables' tests (cargo test) and its fuzzer's.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use FindBin;
use Digest::SHA qw(sha256);

master_on();
workers(2);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();
our $FIX = "$FindBin::Bin/../../modules/cfm_tables/tests";

sub slurp { my ($p) = @_; open(my $f, '<:raw', $p) or die "$p: $!"; local $/; my $b = <$f>; close $f; $b }
our $GOOD = slurp("$FIX/tables.bin");
sub seal { my ($b) = @_; substr($b, 16, 8) = pack("Q<", length $b); substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b }
# one banned address and nothing else
sub ban { my ($ip, $seq) = @_;
    my $b = "CFMTAB01" . pack("V V Q< Q< Q<", 512, 0, 0, $seq, 1700000000);
    $b .= "\0" x (72 - length $b) . pack("C C x6 Q< V x12", 1, 2, 1700000000, 1);
    $b .= "\0" x (512 - length $b) . pack("V V", unpack("N", pack("C4", split /\./, $ip)), 0);
    seal($b) }

our $HTTP = q{
    init_by_lua_block {
        package.preload["tab"] = function()
            local ffi = require "ffi"
            ffi.cdef [[
                int chmod(const char *path, unsigned int mode);
                int chown(const char *path, unsigned int owner, unsigned int group);
                int kill(int pid, int sig);
                int symlink(const char *target, const char *linkpath);
                int cfm_native_status_v1(unsigned char *out, size_t cap);
                int cfm_tables_ban_v1(const unsigned char *ip, size_t ip_len, int64_t now);
                int cfm_tables_revoked_v1(const unsigned char *ip, size_t ip_len, int64_t now);
                int cfm_tables_lockdown_v1(const unsigned char *host, size_t host_len, int64_t now);
                int cfm_tables_deny_v1(const unsigned char *ip, size_t ip_len,
                    const unsigned char *country, size_t country_len, int64_t asn, int64_t now);
                int cfm_tables_fp_v1(const unsigned char *tuple, size_t tuple_len, int64_t now, unsigned char *id);
                int cfm_tables_ua_v1(const unsigned char *ua, size_t ua_len, int64_t now,
                    unsigned char *out, size_t cap, size_t *out_len);
                int cfm_tables_addr_v1(const unsigned char *ip, size_t ip_len);
                int cfm_tables_client_v1(const unsigned char *ip, size_t ip_len, int count, unsigned char *out);
            ]]
            local C = ffi.C
            local M = { C = C, dir = ngx.config.prefix() .. "html/" }
            function M.reload()
                local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
                local pid = tonumber(f:read("*l"))
                f:close()
                assert(C.kill(pid, 1) == 0)
            end
            function M.put(from, mode)
                assert(C.chmod(M.dir .. from, mode or 420) == 0)
                assert(os.rename(M.dir .. from, M.dir .. "t.bin"))
            end
            function M.ban(ip, now) return C.cfm_tables_ban_v1(ip, #ip, now or 1700000050) end
            function M.revoked(ip, now) return C.cfm_tables_revoked_v1(ip, #ip, now) end
            function M.lockdown(h, now) return C.cfm_tables_lockdown_v1(h, #h, now) end
            function M.deny(ip, cc, asn, now) return C.cfm_tables_deny_v1(ip, #ip, cc, cc and #cc or 0, asn or -1, now) end
            function M.fp(tuple, now)
                local id = ffi.new("unsigned char[9]")
                return C.cfm_tables_fp_v1(tuple, #tuple, now, id), ffi.string(id)
            end
            function M.ua(ua, now, cap)
                local out, n = ffi.new("unsigned char[64]"), ffi.new("size_t[1]")
                local v = C.cfm_tables_ua_v1(ua, #ua, now, out, cap or 64, n)
                return v, ffi.string(out, n[0])
            end
            function M.addr(ip) return C.cfm_tables_addr_v1(ip, #ip) end
            function M.client(ip, count)
                local out = ffi.new("unsigned char[48]")
                local n = C.cfm_tables_client_v1(ip, #ip, count, out)
                return n < 0 and "?" or ffi.string(out, n)
            end
            function M.status()
                local b = ffi.new("unsigned char[4096]")
                return require("cjson").decode(ffi.string(b, C.cfm_native_status_v1(b, 4096))).tables
            end
            -- what both workers say of an address, by pid
            function M.all(ip)
                local seen, n = {}, 0
                for _ = 1, 200 do
                    local s = assert(ngx.socket.tcp())
                    assert(s:connect("127.0.0.1", $TEST_NGINX_RAND_PORT_4))
                    assert(s:send("GET /ban?" .. ip .. " HTTP/1.0\r\n\r\n"))
                    local pid, v = assert(s:receive("*a")):match("(%d+) (%-?%d+)\n$")
                    s:close()
                    if not seen[pid] then n = n + 1 end
                    seen[pid] = v
                    if n == 2 then break end
                end
                local out = {}
                for _, v in pairs(seen) do out[#out + 1] = v end
                table.sort(out)
                return table.concat(out, " ")
            end
            return M
        end
    }
    # reuseport: the kernel deals the connections out by their port, so both workers get
    # some; from one socket they may all go to the worker that has less to do
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_4 reuseport;
        location = /ban { content_by_lua_block { ngx.say(ngx.worker.pid(), " ", require("tab").ban(ngx.var.args)) } }
    }
};
our $BAN = q{
    location = /ban { content_by_lua_block { ngx.say(ngx.worker.pid(), " ", require("tab").ban(ngx.var.args)) } }
};
sub files { [map { [$_->[0], $_->[1]] } @_] }
sub t { my ($lua) = @_;
    "location = /t { content_by_lua_block {
        local g = require 'tab'
        $lua
    } }" }

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("request", "GET /t");
    if (defined $b->must_die) {
        $b->set_value("config", "") unless defined $b->config;
        return;
    }
    $b->set_value("http_config", $::HTTP . ($b->http_config // ""));
    $b->set_value("config", $::BAN . ($b->config // ""));
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: not set: nothing is reported, and the status says off
--- config eval
::t(q{
        ngx.say(g.ban("203.0.113.9"), g.revoked("192.0.2.4", 7), g.lockdown("example.com", 8), g.deny("1.2.3.4", "GR", 1, 2))
        ngx.say(g.status().state)
        -- loopback is left alone all the same, and an IPv6 client is banned as its /64; how it is counted is not known
        ngx.say(g.addr("127.0.0.1"), " ", g.addr("192.0.2.1"), " ", g.addr("fe80::1"), " ", g.client("2001:db8::1", 0), " ", g.client("192.0.2.1", 0), "|", g.client("2001:db8::1", 1))
})
--- response_body
-1-1-1-1
off
11 10 10 2001:db8::/64 |?
--- error_log
ngx_cfm: cfm_tables not set
--- no_error_log
[error]



=== TEST 2: the shared questions
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval: ::files(["t.bin", $::GOOD])
--- config eval
::t(qq{
        local name = { [-1] = "none", [0] = "no", "log", "enforce", nil, "unsure" }
        name[9], name[10] = "log/64", "enforce/64"
        local n, bad = 0, 0
        for l in io.lines("$::FIX/tables.txt") do
            if l:sub(1, 1) ~= "#" then
                local f = {}
                for x in l:gmatch("%S+") do f[#f + 1] = x end
                local now, v = tonumber(f[2])
                if f[1] == "ban" then v = g.ban(f[3], now)
                elseif f[1] == "revoked" then v = g.revoked(f[3], now)
                elseif f[1] == "lockdown" then v = g.lockdown(f[3], now)
                elseif f[1] == "alone" then name.x = g.addr(f[3]) % 2 == 1 and "yes" or "no"; v = "x"
                elseif f[1] == "proxy" then name.x = math.floor(g.addr(f[3]) / 4) % 2 == 1 and "yes" or "no"; v = "x"
                elseif f[1] == "count" then name.x = g.client(f[3], 1); if name.x == "" then name.x = f[3] end; v = "x"
                else v = g.deny(f[3], f[4] ~= "-" and f[4] or nil, f[5] ~= "-" and tonumber(f[5]) or nil, now) end
                n = n + 1
                if name[v] ~= f[#f] then
                    bad = bad + 1
                    ngx.log(ngx.ERR, l, ": ", v)
                end
            end
        end
        ngx.say(n > 95 and bad == 0 and "all" or bad .. " of " .. n)
})
--- response_body
all
--- no_error_log
[error]



=== TEST 3: what is no address, no host, no country
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval: ::files(["t.bin", $::GOOD])
--- config eval
::t(q{
        ngx.say(g.ban("unix:"), " ", g.ban(""), " ", g.C.cfm_tables_ban_v1(nil, 9, 0), " ", g.revoked("unix:", 7), " ", g.lockdown("", 8), " ", g.C.cfm_tables_lockdown_v1(nil, 9, 8))
        ngx.say(g.deny("unix:", "GR", 1, 2), " ", g.deny("8.8.8.8", "--", 1, 2), " ", g.deny("8.8.8.8", "GRC", 1, 2), " ", g.deny("8.8.8.8", "GR", 4294967296, 2))
        ngx.say(g.addr("unix:"), g.addr(""), g.C.cfm_tables_addr_v1(nil, 9), " ", g.client("unix:", 1), g.client("", 0), g.C.cfm_tables_client_v1(nil, 9, 1, nil), g.C.cfm_tables_client_v1("2001:db8::1", 11, 1, nil))
        ngx.say(g.client("2001:db8:0:5::9", 0), " ", g.client("2001:db8:0:5::9", 1), "|") -- its /64 has one left alone
})
--- response_body
0 0 0 0 0 0
0 4 4 4
000 00
2001:db8:0:5::/64 |
--- no_error_log
[error]



=== TEST 4: every worker has the file from its start, and another one within a second
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval: ::files(["t.bin", ::ban("192.0.2.1", 1)], ["n.bin", ::ban("192.0.2.2", 2)])
--- config eval
::t(q{
        ngx.say(g.all("192.0.2.1"), " ", g.all("192.0.2.2"))
        g.put("n.bin")
        ngx.sleep(1.3)
        ngx.say(g.all("192.0.2.1"), " ", g.all("192.0.2.2"))
})
--- response_body
2 2 0 0
0 0 2 2
--- no_error_log
[error]
[warn]



=== TEST 5: a damaged file, one others can write, one of another owner, a link, none at all: the list in place stays, and the good one after them is taken
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin interval=200ms;
--- user_files eval
::files(["t.bin", ::ban("192.0.2.1", 1)], ["cut", substr(::ban("192.0.2.9", 2), 0, 515)],
    ["bit", do { my $b = ::ban("192.0.2.9", 2); substr($b, 512, 1) = "\0"; $b }],
    ["open", ::ban("192.0.2.9", 2)], ["own", ::ban("192.0.2.9", 2)], ["far", ::ban("192.0.2.9", 2)], ["n.bin", ::ban("192.0.2.2", 3)])
--- config eval
::t(q{
        local function is(what)
            ngx.sleep(0.5)
            ngx.say(what, ": ", g.all("192.0.2.1"), " ", g.all("192.0.2.9"), " ", tostring(g.status().trouble))
        end
        g.put("cut"); is("cut")
        g.put("bit"); is("bit")
        g.put("open", 438); is("open")
        assert(g.C.chown(g.dir .. "own", 1, 0) == 0)
        g.put("own"); is("own")
        os.remove(g.dir .. "t.bin"); is("gone")
        assert(g.C.symlink(g.dir .. "far", g.dir .. "t.bin") == 0); is("link")
        os.remove(g.dir .. "t.bin")
        g.put("n.bin")
        ngx.sleep(0.5)
        ngx.say(g.all("192.0.2.1"), " ", g.all("192.0.2.2"), " ", g.status().trouble == require("cjson").null)
})
--- response_body
cut: 2 2 0 0 a length of 520 in a file of 515 bytes
bit: 2 2 0 0 damaged: the checksum does not match
open: 2 2 0 0 owned by uid 0 mode 666, not uid 0 and writable by its owner only
own: 2 2 0 0 owned by uid 1 mode 644, not uid 0 and writable by its owner only
gone: 2 2 0 0 No such file or directory (os error 2)
link: 2 2 0 0 a symlink, not followed
0 0 2 2 true
--- grep_error_log eval: qr/\[warn\].*?cfm_tables: \S+ not loaded: [a-z]+/
--- grep_error_log_out eval
qr/^(?:\[warn\][^\n]*\n){5,6}$/
--- no_error_log
[error]



=== TEST 6: no file at the start holds nobody up; it is taken when it comes, and kept over a reload
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin interval=200ms;
--- user_files eval: ::files(["n.bin", ::ban("192.0.2.1", 1)])
--- config eval
::t(q{
        ngx.say(g.all("192.0.2.1"), " ", g.status().loaded == require("cjson").null)
        g.put("n.bin")
        ngx.sleep(0.5)
        ngx.say(g.all("192.0.2.1"))
        g.reload()
        ngx.sleep(1)
        ngx.say(g.all("192.0.2.1"))
})
--- response_body
-1 -1 true
2 2
2 2
--- no_error_log
[error]



=== TEST 7: the status
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval: ::files(["t.bin", $::GOOD])
--- config eval
::t(q{
        local s = g.status()
        local l = s.loaded
        ngx.say(s.state, " ", s.path == g.dir .. "t.bin", " ", l.seq, " ", l.written, " ", math.abs(l.at - ngx.time()) < 5)
        ngx.say(l.bans, " ", l.denies, " ", l.policies, " ", l.lockdowns, " ", l.revoked, " ", l.ua, " ", l.alone, " ", l.proxies)
})
--- response_body
on true 7 1700000005 true
5 8 2 2 1 2 10 2
--- no_error_log
[error]



=== TEST 8: a file over max= is refused
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin max=64k;
--- user_files eval: ::files(["t.bin", $::GOOD . ("\0" x 65536)])
--- config eval
::t(q{ ngx.say(g.ban("203.0.113.10"), " ", g.status().trouble) })
--- response_body
-1 66568 bytes, over 65536
--- no_error_log
[error]



=== TEST 9: a daemon that stopped: its bans stay, its arms do not
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval: ::files(["t.bin", $::GOOD])
--- config eval
::t(q{
        for _, now in ipairs({ 1700000605, 1700000606 }) do
            ngx.say(g.ban("203.0.113.10", now), " ", g.revoked("192.0.2.4", now), " ", g.lockdown("example.com", now), " ", (g.fp("1|TLSv1.3|a|b|h2", now)), " ", (g.ua("x", now)))
        end
})
--- response_body
2 0 0 -1 0
2 0 0 -1 0
--- no_error_log
[error]



=== TEST 10: spare=: the newer of the two files, whichever it is
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin spare=$TEST_NGINX_HTML_DIR/s.bin interval=100ms;
--- user_files eval
sub at { my ($seq, $written) = @_; my $b = $::GOOD; substr($b, 24, 16) = pack("Q< Q<", $seq, $written); ::seal($b) }
::files(["t.bin", $::GOOD], ["s8", at(8, 1700000006)], ["t9", at(9, 1700000007)], ["s10", at(10, 1700000006)], ["t11", at(11, 1600000000)])
--- config eval
::t(q{
        local function put(from, to)
            assert(os.rename(g.dir .. from, g.dir .. to))
            ngx.sleep(0.35)
            local s = g.status()
            ngx.say(s.loaded.seq, " ", s.loaded.spare, " ", s.trouble)
        end
        local s = g.status()
        ngx.say(s.loaded.seq, " ", s.loaded.spare, " ", s.trouble) -- no spare: no trouble
        put("s8", "s.bin")
        put("t9", "t.bin")
        put("s10", "s.bin") -- older than what is there
        put("t11", "t.bin") -- its own file always counts
        ngx.say(g.ban("203.0.113.10", 1700000001))
})
--- response_body
7 false null
8 true null
9 false null
9 false null
11 false null
2
--- no_error_log
[error]



=== TEST 11: the fingerprints' ids and policies: CFM's own
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval
::files(["t.bin", do {
    # every fingerprint of 1..n denied: here the one id of the first line, by the shared file
    my ($id) = ::slurp("$::FIX/tls_id.txt") =~ /^1\|[^\n]*\t([0-9a-f]{8})$/m;
    my $b = "CFMTAB01" . pack("V V Q< Q< Q<", 512, 0, 0, 1, time); $b .= "\0" x (136 - length $b);
    $b .= pack("C C x6 Q< V x12", 1, 2, time, 1); $b .= "\0" x (512 - length $b);
    ::seal($b . pack("V V C C x2", hex $id, 0, 3, 0)) }])
--- config eval
::t(qq{
        local n, bad, denied = 0, 0, 0
        for l in io.lines("$::FIX/tls_id.txt") do
            if l:sub(1, 1) ~= "#" then
                local tuple, id = l:match("^(.*)\\t([^\\t]+)\$")
                local v, got = g.fp(tuple, ngx.time())
                n = n + 1
                if v == 3 then denied = denied + 1 end
                if got ~= (id == "-" and "" or id) or (id == "-" and v ~= 0) then bad = bad + 1; ngx.log(ngx.ERR, l, " ", got, " ", v) end
            end
        end
        ngx.say(n >= 25 and bad == 0 and "all" or bad .. " of " .. n, " ", denied)
        ngx.say(g.fp("1|TLSv1.3|a|b|h2", ngx.time() + 700))
})
--- response_body_like: ^all 3\n-1[0-9a-f]{8}$
--- no_error_log
[error]



=== TEST 12: the user agents' rules
--- http_config
    cfm_tables $TEST_NGINX_HTML_DIR/t.bin;
--- user_files eval: ::files(["t.bin", $::GOOD])
--- config eval
::t(q{
        for _, x in ipairs({ { "BadBot/1.0", 8 }, { "Mozilla/5.0 (X11) (compatible; badbot/2; +https://x)", 8 }, { "curl/8.1", 7 }, { "curl/8.1", 8 }, { "Mozilla/5.0", 7 }, { "", 7 } }) do
            local v, ua = g.ua(x[1], x[2])
            ngx.say(v, " ", ua)
        end
        ngx.say(g.ua("curl/8", 7, 3))
})
--- response_body
2 badbot
2 badbot
1 curl
0 
0 
0 
1
--- no_error_log
[error]



=== TEST 13: a relative path
--- must_die
--- http_config
    cfm_tables t.bin;
--- error_log
"cfm_tables" directive needs an absolute path



=== TEST 14: parameters it does not take
--- must_die
--- http_config
    cfm_tables /t.bin max=1k;
--- error_log
has an invalid max=



=== TEST 15: another
--- must_die
--- http_config
    cfm_tables /t.bin interval=1ms;
--- error_log
has an invalid interval=



=== TEST 16: twice
--- must_die
--- http_config
    cfm_tables /t.bin;
    cfm_tables /t.bin;
--- error_log
"cfm_tables" directive is duplicate
