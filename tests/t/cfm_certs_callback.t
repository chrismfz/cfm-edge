# own=on (NATIVE-CERTS.md, phase 4c): the native store answers every handshake
# from this module's own certificate callback; what it cannot answer gets the
# server's own certificate, never the Lua's.
#
# Three certificates tell who answered: the store's (real.crt, or ec.crt with
# its chain), the Lua's (lua.crt) and nginx's own default (default.crt). Each
# case makes real handshakes with openssl s_client, in the background: a
# handshake may land on the worker that waits for it.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(2);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $D = "$ENV{TEST_NGINX_CERT_DIR}";
sub slurp { open(my $f, '<', "$D/$_[0]") or die "$_[0]: $!"; local $/; my $b = <$f>; $b =~ s/\n/\\n/g; $b }
# a dump: name, certificate file, key file
sub dump_of { my ($v, @e) = @_;
    my @x; while (@e) { my ($n, $c, $k) = splice(@e, 0, 3);
        push @x, sprintf('{"host":"%s","cert_pem":"%s","key_pem":"%s","fingerprint":"x"}', $n, slurp($c), slurp($k)) }
    '{"version":"' . $v . '","complete":true,"exact":[' . join(",", @x) . '],"wild":[]}' }
our $ONE = dump_of("v1", "real.test", "real.crt", "real.key", "ec.test", "ec.chain.crt", "ec.key");

# the store, the TLS server with all three, and lua.crt set as CFM's set_cert
# does (clear, certificate, key), counted
sub http { my ($opts, %o) = @_;
    my $lua = $o{lua} // 'ngx.shared.n:incr("lua", 1, 0)
            local ssl = require "ngx.ssl"
            local function rd(f) local h = assert(io.open("' . $D . '/" .. f)); local b = h:read("*a"); h:close(); return b end
            assert(ssl.clear_certs())
            assert(ssl.set_cert(assert(ssl.parse_pem_cert(rd("lua.crt")))))
            assert(ssl.set_priv_key(assert(ssl.parse_pem_priv_key(rd("lua.key")))))';
    my $dir = $o{dir} // "cfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s $opts;";
    my $crt = $o{crt} // "";
    "lua_shared_dict n 1m;
    $dir
    ssl_session_cache off;
    ssl_session_tickets off;
    server {
        listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_certificate $D/default.crt;
        ssl_certificate_key $D/default.key;
        $crt
        ssl_certificate_by_lua_block { $lua }
        location / { return 200 ok; }
    }" }

# Lua for the test's own location: who(sni, args) = the CN served; sh(cmd)
our $FNS = '
            local D = "' . $D . '"
            local n = 0
            local function sh(cmd)
                n = n + 1
                local out = os.tmpname()
                os.execute("{ (" .. cmd .. ") >" .. out .. " 2>&1 </dev/null; mv " .. out .. " " .. out .. ".d; } &")
                for _ = 1, 100 do
                    ngx.sleep(0.05)
                    local f = io.open(out .. ".d")
                    if f then local b = f:read("*a"); f:close(); os.remove(out .. ".d"); return (b:gsub("%s+$", "")) end
                end
                return "timeout"
            end
            local function who(sni, args)
                return sh("timeout 4 openssl s_client -connect 127.0.0.1:$TEST_NGINX_RAND_PORT_1 " ..
                    (sni and ("-servername " .. sni) or "-noservername") .. " " .. (args or "") ..
                    " 2>/dev/null | openssl x509 2>/dev/null -noout -subject -nameopt multiline | sed -n \"s/.*commonName *= //p\"")
            end
            local ffi = require "ffi"
            pcall(ffi.cdef, [[
                int cfm_certs_callback_v1(void);
                int cfm_certs_own_v1(void);
                int cfm_certs_aside_v1(void);
                int cfm_certs_counts_v1(uint64_t *exact, uint64_t *wild);
                int kill(int pid, int sig);
            ]])
            local function put(from)
                local fs = require("cfm_test_fs")
                local dir = ngx.config.prefix() .. "html/"
                assert(fs.chmod(dir .. from, 420) == 0)
                assert(os.rename(dir .. from, dir .. "dump.json"))
            end
';
sub loc { "location = /t { content_by_lua_block { $FNS ngx.sleep(2.5)\n$_[0] } }" }

# Lua: hurt() damages the store's blob in shared memory (its magic). The write
# comes last, after the search
our $HURT = q{
            local function hurt()
                local mem, hits, at = assert(io.open("/proc/self/mem", "r+b")), 0, nil
                for l in io.lines("/proc/self/maps") do
                    local a, b, p = l:match("^(%x+)-(%x+) (%S+)")
                    if p == "rw-s" then
                        a, b = tonumber(a, 16), tonumber(b, 16)
                        -- in pieces that overlap: whole, the zones of cases side by
                        -- side take the machine's memory, and a worker is killed
                        while a < b do
                            assert(mem:seek("set", a))
                            local m = (mem:read(math.min(b - a, 1048576 + 7)) or ""):find("CFMCERT1", 1, true)
                            if m then
                                at = a + m - 1
                                hits = hits + 1
                            end
                            a = a + 1048576
                        end
                        collectgarbage()
                    end
                end
                assert(hits == 1, "halves found: " .. hits)
                assert(mem:seek("set", at)); assert(mem:write("X")); assert(mem:flush())
                mem:close()
            end
};

# Lua: die() makes a worker dead in the callback (the breaker's cases)
our $DIE = q{
            -- the header in shared memory, by its magic and this worker's own
            -- slot: its owner word, the pid and the start time (the pid's
            -- four bytes alone are also found in a length or a time before
            -- the slots); a slot further on is made a dead process's, marked
            -- as inside the callback
            local mem = assert(io.open("/proc/self/mem", "r+b"))
            local function le(v, k) local s = "" for _ = 1, k do s = s .. string.char(v % 256); v = math.floor(v / 256) end return s end
            local stat = assert(io.open("/proc/self/stat")):read("*a"):match("^.*%) (.*)$")
            local start = tonumber((stat:gsub("%S+ ", "", 19):match("^%d+")))
            local owner = le(ngx.worker.pid(), 4) .. le(start, 4)
            local at
            for l in io.lines("/proc/self/maps") do
                local a, b, p = l:match("^(%x+)-(%x+) (%S+)")
                if p == "rw-s" then
                    a, b = tonumber(a, 16), tonumber(b, 16)
                    mem:seek("set", a)
                    local s = mem:read(math.min(b - a, 1048576)) or ""
                    local m = s:find("ATRECMFC", 1, true)
                    local o = m and s:find(owner, m, true)
                    if o then at = a + o - 1 + 24 * 40 end
                end
            end
            assert(at, "no slot found")
            -- mark: what it was working on (8 bytes); without one, only that
            -- it was in the callback
            local function die(mark)
                mem:seek("set", at)
                mem:write(le(0x3FFFFFFF, 4), le(7, 4), le(0, 8), mark or le(1, 8))
                mem:flush()
                ngx.sleep(1.5)
            end
};

# Lua: word(name, key) = the mark of a worker working on that pair
# (callback.rs, pair_word)
our $WORD = q{
            local function word(crt, key)
                local function half(f)
                    local h = assert(io.open(D .. "/" .. f)); local b = h:read("*a"); h:close()
                    local s = require("resty.sha256"):new(); s:update(b)
                    local u = ffi.new("uint64_t[1]"); ffi.copy(u, s:final(), 8)
                    return u[0]
                end
                local bit = require "bit"
                local w = ffi.new("uint64_t[1]", bit.bxor(half(crt), bit.rol(half(key), 1)))
                return ffi.string(w, 8)
            end
};

our $FS = <<'_EOC_';
    init_by_lua_block {
        package.loaded["cfm_test_fs"] = (function()
            local ffi = require "ffi"
            pcall(ffi.cdef, "int chmod(const char *path, unsigned int mode);")
            return { chmod = ffi.C.chmod }
        end)()
    }
_EOC_

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("http_config", $b->http_config . $::FS);
    $b->set_value("request", "GET /t");
    $b->set_value("timeout", 60) unless defined $b->timeout;
});

run_tests();

__DATA__

=== TEST 1: own=on: the store's pair is served, RSA and ECDSA, TLS 1.2 and 1.3, with the whole chain and nothing of the default certificate left; an ssl_certificate_by_lua block does not run
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            for _, a in ipairs { "-tls1_2", "-tls1_3" } do
                ngx.say(who("real.test", a), " ", who("REAL.test.", a), " ", who("ec.test", a))
            end
            -- a client that takes only RSA finds none on an ECDSA name
            ngx.say("[", who("ec.test", "-tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256"), "]")
            local got = sh("timeout 4 openssl s_client -connect 127.0.0.1:$TEST_NGINX_RAND_PORT_1 -servername ec.test -showcerts 2>/dev/null | sed -n '/BEGIN CERT/,/END CERT/p' | cmp - " .. D .. "/ec.chain.crt && echo same")
            ngx.say("chain ", got)
            ngx.say("lua ran ", ngx.shared.n:get("lua") or 0)
})
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
real.cn real.cn ec.cn
real.cn real.cn ec.cn
[]
chain same
lua ran 0
--- error_log
own=on: this module's own callback on 1 TLS server(s)
--- no_error_log
[error]


=== TEST 2: without own=on the Lua's block answers everything, whatever a node's old drop-in says of the phases before it
--- http_config eval: ::http("serve=on parse=on callback=on alone=on")
--- config eval
::loc(q{
            ngx.say(who("real.test"), " ", who("nope.test"), " callback=", ffi.C.cfm_certs_callback_v1(), " own=", ffi.C.cfm_certs_own_v1())
})
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
lua.cn lua.cn callback=0 own=0
--- error_log
cfm_certs_shadow: ignored: serve parse callback alone (gone: own=on is the only switch for serving); without own=on the store answers no handshake
--- no_error_log
[error]
cfm_certs_callback


=== TEST 3: own=on: this module's own callback in place of the Lua's block, which never runs: RSA and ECDSA, TLS 1.2 and 1.3; a name the store lacks and no name get the server's own certificate
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            for _, v in ipairs { "-tls1_2", "-tls1_3" } do
                ngx.say(who("real.test", v), " ", who("ec.test", v), " ", who("nope.test", v), " ", who(nil, v))
            end
            local ok = 0
            for _ = 1, 150 do if who("real.test") == "real.cn" then ok = ok + 1 end end
            ngx.say(ok, " lua ran ", ngx.shared.n:get("lua") or 0, " own=", ffi.C.cfm_certs_own_v1(), " callback=", ffi.C.cfm_certs_callback_v1(), " aside=", ffi.C.cfm_certs_aside_v1())
})
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
real.cn ec.cn default.cn default.cn
real.cn ec.cn default.cn default.cn
150 lua ran 0 own=1 callback=1 aside=0
--- error_log
own=on: this module's own callback on 1 TLS server(s)
--- no_error_log
[error]


=== TEST 4: own=on without any ssl_certificate_by_lua block, over servers with contexts of their own: the store answers on each, a miss keeps that server's certificate, and one whose ssl_certificate has a variable is left to nginx
--- http_config eval
"cfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s own=on;
    ssl_session_cache off;
    ssl_session_tickets off;
    map \$ssl_server_name \$pick { default lua; }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl; ssl_certificate $::D/default.crt; ssl_certificate_key $::D/default.key; }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl; server_name two.test real.test; ssl_certificate $::D/test.crt; ssl_certificate_key $::D/test.key; }
    server { listen 127.0.0.1:\$TEST_NGINX_RAND_PORT_1 ssl; server_name var.test ec.test; ssl_certificate $::D/\$pick.crt; ssl_certificate_key $::D/\$pick.key; }
"
--- config eval
::loc(q{ ngx.say(who("nope.test"), " ", who("two.test"), " ", who("real.test"), " ", who("var.test"), " ", who("ec.test")) })
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
default.cn test.local real.cn lua.cn lua.cn
--- error_log
own=on: this module's own callback on 2 TLS server(s)
own=on: 1 server(s) with a variable in ssl_certificate keep nginx's own callback
--- no_error_log
[error]


=== TEST 5: a TLS 1.3 HelloRetryRequest (the callback runs for both hellos)
--- http_config eval: ::http("own=on", crt => "ssl_ecdh_curve X25519;")
--- config eval
::loc(q{ ngx.say(who("real.test", "-tls1_3 -groups P-256:X25519"), " ", who("nope.test", "-tls1_3 -groups P-256:X25519")) })
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
real.cn default.cn
--- no_error_log
[error]


=== TEST 6: a pair OpenSSL refuses (a 512-bit key, under the security level): said once, and the server's own certificate is whole again
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{ ngx.say(who("weak.test"), " ", who("weak.test"), " ", who("weak.test"), " ", who("weak.test")) })
--- user_files eval: ">>> dump.json\n" . ::dump_of("v1", "weak.test", "weak.crt", "weak.key")
--- response_body
default.cn default.cn default.cn default.cn
--- error_log
cfm_certs_callback: OpenSSL refuses a pair: the server's own certificate answers (sni=weak.test)


=== TEST 7: with two default certificates (RSA and ECDSA) a refused pair leaves both, a pair that is set leaves neither
--- http_config eval
::http("own=on", crt => "ssl_certificate $::D/ec.chain.crt; ssl_certificate_key $::D/ec.key;")
--- config eval
::loc(q{
            local rsa, ec = "-tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256", "-tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256"
            ngx.say(who("weak.test", rsa), " ", who("weak.test", ec), " ", who("weak.test", rsa), " ", who("weak.test", ec))
            ngx.say("[", who("real.test", rsa), "] [", who("real.test", ec), "]")
})
--- user_files eval
">>> dump.json\n" . ::dump_of("v1", "weak.test", "weak.crt", "weak.key", "real.test", "real.crt", "real.key")
--- response_body
default.cn ec.cn default.cn ec.cn
[real.cn] []


=== TEST 8: a key that is not its certificate's is refused at load, an entry with no key too, and each name keeps its pair; the dump's others are served
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            put("n.json")
            ngx.sleep(2.5)
            ngx.say(who("real.test"), " ", who("ec.test"), " ", who("new.test"))
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> n.json\n" . ::dump_of("v2", "real.test", "old.crt", "lua.key", "new.test", "ec.chain.crt", "ec.key")
    =~ s/"exact":\[/'"exact":[{"host":"ec.test","cert_pem":"' . ::slurp("old.crt") . '","key_pem":""},'/er
--- response_body
real.cn ec.cn ec.cn
--- error_log eval
[qr/loaded ver=v2 complete=1 mode=replace exact=3 wild=0 ok=1 fail=2 .* kept=2 /]
--- no_error_log
OpenSSL refuses


=== TEST 9: a new version is served to the next handshake
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            ngx.say(who("real.test"))
            put("n.json")
            ngx.sleep(2.5)
            ngx.say(who("real.test"), " ", who("ec.test"))
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> n.json\n" . ::dump_of("v2", "real.test", "ec.chain.crt", "ec.key", "ec.test", "real.crt", "real.key")
--- response_body
real.cn
ec.cn real.cn
--- no_error_log
[error]


=== TEST 10: handshakes while the store changes again and again: every one gets the pair of its name
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            local dir = ngx.config.prefix() .. "html/"
            local b = { a = "", b = "" }
            for k in pairs(b) do local f = assert(io.open(dir .. k .. ".json")); b[k] = f:read("*a"); f:close() end
            local stop
            local bad, good = 0, 0
            local function client()
                while not stop do
                    local s = ngx.socket.tcp()
                    if s:connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1) then
                        -- verified against real.crt's and ec's own roots
                        local ok = s:sslhandshake(false, good % 2 == 0 and "real.test" or "ec.test", false)
                        if ok ~= nil and ok ~= false then good = good + 1 else bad = bad + 1 end
                        s:close()
                    end
                end
            end
            local th = {}
            for i = 1, 6 do th[i] = ngx.thread.spawn(client) end
            for i = 1, 8 do
                local f = assert(io.open(dir .. "x.json", "w")); f:write((i % 2 == 0 and b.a or b.b):gsub("VER", "r" .. i), ""); f:close()
                put("x.json")
                ngx.sleep(1)
            end
            stop = true
            for i = 1, 6 do ngx.thread.wait(th[i]) end
            ngx.say("bad=", bad, " many=", good > 200, " ", who("real.test"), " ", who("ec.test"), " lua ran ", ngx.shared.n:get("lua") or 0)
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> a.json\n" . ::dump_of("VER", "real.test", "real.crt", "real.key", "ec.test", "ec.chain.crt", "ec.key")
  . "\n>>> b.json\n" . ::dump_of("VER", "ec.test", "ec.chain.crt", "ec.key", "real.test", "real.crt", "real.key", "more.test", "test.crt", "test.key")
--- response_body
bad=0 many=true real.cn ec.cn lua ran 0
--- no_error_log
[error]


=== TEST 11: an expired certificate is served, and the store's counts
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            ngx.say(who("real.test"), " ", who("old.test"))
            local c = ffi.new("uint64_t[2]")
            ngx.say("counts ", ffi.C.cfm_certs_counts_v1(c, c + 1), " ", tonumber(c[0]), " ", tonumber(c[1]))
})
--- user_files eval
">>> dump.json\n" . ::dump_of("v1", "old.test", "old.crt", "old.key", "real.test", "real.crt", "real.key")
--- response_body
real.cn old.cn
counts 1 2 0
--- no_error_log
[error]


=== TEST 12: a file the store does not take for 30 intervals: it goes on serving what it holds, says so, and says when it is up to date
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            put("bad.json")
            ngx.sleep(34)
            ngx.say(who("real.test"), " ", who("real.test"), " ", who("real.test"), " own=", ffi.C.cfm_certs_own_v1())
            put("n.json")
            ngx.sleep(2.5)
            ngx.say(who("real.test"), " lua ran ", ngx.shared.n:get("lua") or 0)
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> bad.json\n{\"version\":\n>>> n.json\n$::ONE"
--- response_body
real.cn real.cn real.cn own=1
real.cn lua ran 0
--- error_log
cfm_certs_callback: the store has not taken
it goes on serving what it holds
cfm_certs_callback: the store is up to date again
--- no_error_log
the store cannot serve this node
--- timeout: 70


=== TEST 13: own=on: whether the store can serve the node: not with nothing loaded, at once at the start; a file brings it back; a store behind its file can; a damaged one with no file to load cannot, after 5 s. Every handshake completes
--- http_config eval: ::http("own=on")
--- config eval
::loc($::HURT . q{
            ngx.say("start own=", ffi.C.cfm_certs_own_v1(), " ", who("real.test"))
            put("good.json")
            ngx.sleep(2.5)
            ngx.say("loaded own=", ffi.C.cfm_certs_own_v1(), " ", who("real.test"))
            put("bad.json")
            ngx.sleep(7)
            ngx.say("behind own=", ffi.C.cfm_certs_own_v1(), " ", who("real.test"))
            os.remove(ngx.config.prefix() .. "html/dump.json")
            hurt()
            local own, from, took
            for _ = 1, 200 do
                who("real.test")
                own = ffi.C.cfm_certs_own_v1()
                ngx.update_time()
                from = from or ngx.now()
                if own ~= 1 then took = ngx.now() - from break end
            end
            ngx.say("damaged own=", own, " ", who("real.test"), " waited ", took and took > 3 and took < 9 or tostring(took))
            put("again.json")
            ngx.sleep(2.5)
            ngx.say("back own=", ffi.C.cfm_certs_own_v1(), " ", who("real.test"), " lua ran ", ngx.shared.n:get("lua") or 0)
})
--- user_files eval
">>> good.json\n$::ONE\n>>> bad.json\n{\"version\":\n>>> again.json\n$::ONE"
--- response_body
start own=3 default.cn
loaded own=1 real.cn
behind own=1 real.cn
damaged own=4 default.cn waited true
back own=1 real.cn lua ran 0
--- error_log
own=on: nothing loaded at the start
own=on: the store cannot serve this node: the store is empty
own=on: the store cannot serve this node: the store is damaged
own=on: the store serves again


=== TEST 14: a new zone (a reload that changes max=): the workers load it before they take connections, so every handshake gets the store's pair; with no file, or a refused one, the store says at once that it cannot serve the node, until a good file comes
--- http_config eval: ::http("", dir => "include $ENV{TEST_NGINX_HTML_DIR}/drop.conf;")
--- config eval
"location = /a { content_by_lua_block { pcall(require('ffi').cdef, 'int cfm_certs_own_v1(void);'); ngx.print(require('ffi').C.cfm_certs_own_v1()) } }\n" . ::loc(q{
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid")); local pid = tonumber(f:read("*a")); f:close()
            local dir = ngx.config.prefix() .. "html/"
            local function reload(max)
                local f = assert(io.open(dir .. "drop.conf")); local b = f:read("*a"); f:close()
                os.remove(dir .. "drop.conf")
                f = assert(io.open(dir .. "drop.conf", "w")); f:write((b:gsub("max=%d+m", "max=" .. max .. "m"))); f:close()
                assert(ffi.C.kill(pid, 1) == 0)
            end
            local port = ngx.var.server_port
            -- asked of a worker that takes connections now: a new one
            local function says()
                local s = ngx.socket.tcp()
                assert(s:connect("127.0.0.1", port))
                s:send("GET /a HTTP/1.0\r\nHost: x\r\n\r\n")
                local b = s:receive("*a"); s:close()
                return b:match("(%d+)$")
            end
            reload(2)
            local ok = 0
            for _ = 1, 40 do if who("real.test") == "real.cn" then ok = ok + 1 end end
            ngx.say(ok, " lua ran ", ngx.shared.n:get("lua") or 0, " own=", says())
            os.rename(dir .. "dump.json", dir .. "keep.json")
            reload(3)
            ngx.sleep(0.7)
            ngx.say("no file: own=", says(), " ", who("real.test"))
            put("bad.json")
            reload(4)
            ngx.sleep(0.7)
            ngx.say("refused: own=", says(), " ", who("real.test"))
            put("none.json")
            reload(5)
            ngx.sleep(0.7)
            ngx.say("no names: own=", says(), " ", who("real.test"))
            put("keep.json")
            ngx.sleep(2.5)
            ngx.say("back: own=", says(), " ", who("real.test"))
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> bad.json\n{\"version\":\n>>> none.json\n{\"version\":\"v0\",\"complete\":true,\"exact\":[],\"wild\":[]}\n>>> drop.conf\ncfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s max=1m own=on;"
--- response_body
40 lua ran 0 own=1
no file: own=3 default.cn
refused: own=3 default.cn
no names: own=3 default.cn
back: own=1 real.cn
--- error_log
own=on: nothing loaded at the start
(the file cannot be read): every name gets its server's own certificate
(the file was not taken): every name gets its server's own certificate
(the file has no usable certificate): every name gets its server's own certificate


=== TEST 15: a file with no usable certificate, already loaded when a worker starts: that worker too says at once that it cannot serve the node
--- http_config eval: ::http("own=on")
--- config eval
"location = /w { content_by_lua_block { pcall(require('ffi').cdef, 'int cfm_certs_own_v1(void);'); ngx.print(ngx.worker.pid(), ' ', require('ffi').C.cfm_certs_own_v1()) } }\n" . ::loc(q{
            local port = ngx.var.server_port
            local me, old = ngx.worker.pid(), nil
            -- another worker than those of `not_`, and what it answers
            local function other(not_)
                local till = ngx.now() + 20
                while ngx.now() < till do
                    local s = ngx.socket.tcp()
                    assert(s:connect("127.0.0.1", port))
                    s:send("GET /w HTTP/1.0\r\nHost: x\r\n\r\n")
                    local b = s:receive("*a") or ""; s:close()
                    local p, a = b:match("(%d+) (%d+)$")
                    p = tonumber(p)
                    if p and p ~= me and p ~= not_ then return p, a end
                    ngx.sleep(0.005)
                end
                return nil, "no other worker"
            end
            local a
            old, a = other()
            ngx.say("from the start: ", a)
            -- the master starts another in its place
            assert(ffi.C.kill(old, 15) == 0)
            local _, b = other(old)
            ngx.say("started later: ", b)
})
--- user_files eval
">>> dump.json\n{\"version\":\"v0\",\"complete\":true,\"exact\":[],\"wild\":[]}"
--- response_body
from the start: 3
started later: 3
--- error_log
(the file has no usable certificate): every name gets its server's own certificate


=== TEST 16: a damaged blob is loaded again at the next tick; the handshake that meets it gets the server's own certificate
--- http_config eval
# The first damage is done by the handshake that is to meet it, in its
# ClientHello, just before the store is asked: damage done earlier may be
# mended by a tick (each looks at the store) before the handshake comes.
::http("own=on", crt => "ssl_client_hello_by_lua_block { $::HURT
            if ngx.shared.n:get('hurt') then
                ngx.shared.n:delete('hurt')
                hurt()
                ngx.shared.n:incr('hurts', 1, 0)
            end
        }")
--- config eval
::loc($::HURT . q{
            local function most(name) -- until a worker's handshake mends it
                for _ = 1, 60 do if who("real.test") == name then return name end end
                return "never"
            end
            ngx.say(who("real.test"))
            ngx.shared.n:set("hurt", true)
            ngx.say(who("real.test"), " hurts=", ngx.shared.n:get("hurts"), " ", most("real.cn"), " own=", ffi.C.cfm_certs_own_v1())
})
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
real.cn
default.cn hurts=1 real.cn own=1
--- error_log
check FAILED


=== TEST 17: one pair's bytes damaged in memory: the other names go on, and the file is loaded again
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            local crt = assert(io.open(D .. "/real.crt")):read("*a"):match("\n(%S+)\n")
            local mem, hits = assert(io.open("/proc/self/mem", "r+b")), 0
            for l in io.lines("/proc/self/maps") do
                local a, b, p = l:match("^(%x+)-(%x+) (%S+)")
                if p == "rw-s" then
                    a, b = tonumber(a, 16), tonumber(b, 16)
                    assert(mem:seek("set", a))
                    local m = (mem:read(b - a) or ""):find(crt, 1, true)
                    if m then
                        assert(mem:seek("set", a + m - 1)); assert(mem:write("!!!!")); assert(mem:flush())
                        hits = hits + 1
                    end
                end
            end
            mem:close()
            local first, other = who("real.test"), who("ec.test")
            local back
            for _ = 1, 60 do back = who("real.test"); if back == "real.cn" then break end end
            ngx.sleep(1.5)
            local all = 0
            for _ = 1, 20 do if who("real.test") == "real.cn" then all = all + 1 end end
            ngx.say(hits, " ", first, " ", other, " ", back, " ", all, " own=", ffi.C.cfm_certs_own_v1())
})
--- user_files eval: ">>> dump.json\n$::ONE"
--- response_body
1 default.cn ec.cn real.cn 20 own=1
--- error_log
does not parse
check FAILED


=== TEST 18: the breaker: two workers dead in the callback, on no one pair, turn it off in every worker and over a reload; a reload without own=on and one with it turn it on again
--- http_config eval: ::http("", dir => "include $ENV{TEST_NGINX_HTML_DIR}/drop.conf;")
--- config eval
::loc($::DIE . q{
            ngx.say(ffi.C.cfm_certs_callback_v1(), ffi.C.cfm_certs_own_v1(), " ", who("real.test"))
            die()
            ngx.say(ffi.C.cfm_certs_callback_v1(), ffi.C.cfm_certs_own_v1(), " ", who("real.test"))
            die()
            ngx.say(ffi.C.cfm_certs_callback_v1(), ffi.C.cfm_certs_own_v1(), " ", who("real.test"), " ", who("real.test"), " ", who("real.test"))
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid")); local pid = tonumber(f:read("*a")); f:close()
            local function reload(opt)
                if opt then
                    local f = assert(io.open(ngx.config.prefix() .. "html/drop.conf", "r+")); local b = f:read("*a"); f:close()
                    os.remove(ngx.config.prefix() .. "html/drop.conf")
                    f = assert(io.open(ngx.config.prefix() .. "html/drop.conf", "w")); f:write((b:gsub("own=%a+", "own=" .. opt))); f:close()
                end
                assert(ffi.C.kill(pid, 1) == 0)
                ngx.sleep(2.5)
                ngx.say(opt or "same", " ", who("real.test"))
            end
            reload()
            reload("off")
            reload("on")
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> drop.conf\ncfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s max=1m own=on;"
--- response_body
11 real.cn
11 real.cn
22 default.cn default.cn default.cn
same default.cn
off lua.cn
on real.cn
--- error_log
cfm_certs_callback: a worker died in the native certificate callback; another within 600s turns it off, or sets their pair aside if it is the same
cfm_certs_callback: OFF: two workers died in the native certificate callback within 600s
own=on: the store cannot serve this node: the breaker is open


=== TEST 19: own=on: two workers dead on the same pair set it aside, over a reload too, and the other names go on; its next content is served again; a death on another pair after that opens the breaker
--- http_config eval: ::http("own=on max=1m")
--- config eval
::loc($::DIE . $::WORD . q{
            local function all() return who("real.test") .. " " .. who("ec.test") .. " own=" .. ffi.C.cfm_certs_own_v1() .. " aside=" .. ffi.C.cfm_certs_aside_v1() end
            local real = word("real.crt", "real.key")
            die(real)
            ngx.say("one: ", all())
            die(real)
            ngx.say("two: ", all())
            die(real)
            ngx.say("late: ", all())
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid")); local pid = tonumber(f:read("*a")); f:close()
            assert(ffi.C.kill(pid, 1) == 0)
            ngx.sleep(2.5)
            ngx.say("reload: ", who("real.test"), " ", who("ec.test"))
            put("n.json")
            ngx.sleep(2.5)
            ngx.say("renewed: ", all())
            die(word("ec.chain.crt", "ec.key"))
            ngx.say("another: ", who("real.test"), " ", who("ec.test"), " callback=", ffi.C.cfm_certs_callback_v1(), " own=", ffi.C.cfm_certs_own_v1())
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> n.json\n" . ::dump_of("v2", "real.test", "test.crt", "test.key", "ec.test", "ec.chain.crt", "ec.key")
--- response_body
one: real.cn ec.cn own=1 aside=0
two: default.cn ec.cn own=1 aside=1
late: default.cn ec.cn own=1 aside=1
reload: default.cn ec.cn
renewed: test.local ec.cn own=1 aside=0
another: default.cn default.cn callback=2 own=2
--- error_log
or sets their pair aside if it is the same
two workers died on the same pair within 600s: it is set aside
another worker died on a pair already set aside
a pair two workers died on is asked for and not used: the server's own certificate answers (sni=real.test)
a pair set aside is no longer in the store: forgotten
own=on: every name gets its server's own certificate until own= is turned off and on again, or a restart
own=on: the store cannot serve this node: the breaker is open


=== TEST 20: own= switched by a reload, with the Lua's block in place: off, every name is the Lua's; on, the store's, and a miss the server's own; off also forgets the pairs set aside
--- http_config eval: ::http("", dir => "include $ENV{TEST_NGINX_HTML_DIR}/drop.conf;")
--- config eval
::loc($::DIE . $::WORD . q{
            local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid")); local pid = tonumber(f:read("*a")); f:close()
            local function own(to)
                local p = ngx.config.prefix() .. "html/drop.conf"
                local f = assert(io.open(p)); local b = f:read("*a"); f:close()
                os.remove(p)
                f = assert(io.open(p, "w")); f:write((b:gsub("own=%a+", "own=" .. to))); f:close()
                assert(ffi.C.kill(pid, 1) == 0)
                ngx.sleep(2.5)
                ngx.say(to, ": ", who("real.test"), " ", who("nope.test"))
            end
            local real = word("real.crt", "real.key")
            die(real)
            die(real)
            ngx.say("start: ", who("real.test"), " ", who("nope.test"))
            own("off")
            own("on")
})
--- user_files eval
">>> dump.json\n$::ONE\n>>> drop.conf\ncfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s max=1m own=on;"
--- response_body
start: default.cn default.cn
off: lua.cn lua.cn
on: real.cn default.cn
--- error_log
it is set aside
--- timeout: 70



=== TEST 21: a complete dump that shrank under two thirds is merged: a name it lost is still served, one it renewed gets its new certificate
--- http_config eval: ::http("own=on")
--- config eval
::loc(q{
            ngx.say(who("a.test"), " ", who("b.test"), " ", who("c.test"), " ", who("d.test"))
            put("small.json")
            ngx.sleep(2.5)
            ngx.say(who("a.test"), " ", who("b.test"), " ", who("c.test"), " ", who("d.test"), " own=", ffi.C.cfm_certs_own_v1())
})
--- user_files eval
my @r = ("real.crt", "real.key");
">>> dump.json\n" . ::dump_of("v1", "a.test", @r, "b.test", @r, "c.test", @r, "d.test", @r)
    . "\n>>> small.json\n" . ::dump_of("v2", "c.test", "ec.chain.crt", "ec.key")
--- response_body
real.cn real.cn real.cn real.cn
real.cn real.cn ec.cn real.cn own=1
--- timeout: 15
