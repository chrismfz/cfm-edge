# ngx_cfm (modules/ngx_cfm/src/geo.rs): cfm_geo_table and its variables
# $cfm_geo_cc and $cfm_asn, with two workers sharing the zone:
#   - not set: no zone, no timer, one info line per process, the variables
#     exist and are not reported (nil in Lua);
#   - the answers are the daemon's own (modules/cfm_geo/tests/fixtures: the
#     tables CFM's Go wrote, and what its Lookup says of every edge), with a
#     value, "looked up, no record" (-- and 0) and "not reported" (empty)
#     kept apart, for IPv4, IPv6 and each IPv6 prefix that carries an IPv4;
#   - one worker loads a file, once; another file replaces the table;
#   - a file that is not a good table, or not the daemon's, is refused once
#     and the table in place still answers;
#   - a reload keeps the table and judges a refused file again;
#   - the directive refuses what it cannot use.
# The table's own rules are cfm_geo's tests (cargo test) and its fuzzer's.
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
our $FIX = $ENV{TEST_NGINX_GEO_FIX} = "$FindBin::Bin/../../modules/cfm_geo/tests/fixtures";

sub slurp { my ($p) = @_; open(my $f, '<:raw', $p) or die "$p: $!"; local $/; my $b = <$f>; close $f; $b }
our %T = map { $_ => slurp("$FIX/$_.bin") } qw(both country asn odd);
# the table with its checksum made anew (the bytes 40..72, made with them zero)
sub sum { my ($b) = @_; substr($b, 40, 32) = "\0" x 32; substr($b, 40, 32) = sha256($b); $b }
sub change { my ($at, $new) = @_; my $b = $T{both}; substr($b, $at, length $new) = $new; $b }

our $HTTP = q{
    set_real_ip_from 127.0.0.1;
    set_real_ip_from ::1;
    real_ip_header X-Real-IP;
    init_by_lua_block {
        package.preload["geo_test"] = function()
            local ffi = require "ffi"
            ffi.cdef [[
                int chmod(const char *path, unsigned int mode);
                int chown(const char *path, unsigned int owner, unsigned int group);
                int kill(int pid, int sig);
                int symlink(const char *target, const char *linkpath);
                int mkfifo(const char *path, unsigned int mode);
            ]]
            local M = { C = ffi.C, dir = ngx.config.prefix() .. "html/" }
            -- SIGHUP to the master, whose pid nginx wrote
            function M.reload()
                local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
                local pid = tonumber(f:read("*l"))
                f:close()
                assert(ffi.C.kill(pid, 1) == 0)
            end
            -- a staged file renamed in, as the daemon writes it: 0644
            function M.put(from, mode)
                assert(ffi.C.chmod(M.dir .. from, mode or 420) == 0)
                assert(os.rename(M.dir .. from, M.dir .. "t.bin"))
            end
            -- what /ask says of each address, on one connection
            function M.ask(ips, to)
                local s = assert(ngx.socket.tcp())
                assert(s:connect(to or "127.0.0.1", not to and ngx.var.server_port or nil))
                local out = {}
                for i, ip in ipairs(ips) do
                    assert(s:send("GET /ask HTTP/1.1\r\nHost: x\r\nX-Real-IP: " .. ip .. "\r\n\r\n"))
                    local n
                    while true do
                        local l = assert(s:receive("*l"))
                        if l == "" then break end
                        n = tonumber(l:match("^Content%-Length: (%d+)$")) or n
                    end
                    out[i] = assert(s:receive(n))
                end
                s:close()
                return out
            end
            function M.one(ip) return M.ask({ ip })[1] end
            function M.address(hex)
                if #hex == 8 then
                    return (hex:gsub("%x%x", function(h) return tonumber(h, 16) .. "." end):sub(1, -2))
                end
                return (hex:gsub("%x%x%x%x", "%0:"):sub(1, -2))
            end
            return M
        end
    }
};
our $ASK = q{
    keepalive_requests 100000;
    location = /ask {
        content_by_lua_block {
            local cc, asn = ngx.var.cfm_geo_cc, ngx.var.cfm_asn
            local b = (cc or ".") .. " " .. (asn or ".")
            ngx.header["Content-Length"] = #b
            ngx.print(b)
        }
    }
};
# asks every address of a fixture's list and compares
sub parity { my ($name) = @_;
    "location = /t { content_by_lua_block {
        local g = require 'geo_test'
        ngx.sleep(1)
        local ips, want = {}, {}
        for l in io.lines('$FIX/$name.txt') do
            local hex, what = l:match('^(%x+) (.*)\$')
            -- (the realip module takes no 255.255.255.255)
            if hex ~= 'ffffffff' then
                ips[#ips + 1], want[#want + 1] = g.address(hex), what
            end
        end
        local got, bad = g.ask(ips), 0
        for i, w in ipairs(want) do
            if got[i] ~= w then
                bad = bad + 1
                ngx.log(ngx.ERR, ips[i], ': ', got[i], ', want ', w)
            end
        end
        ngx.say(#want > 400 and bad == 0 and 'the same' or bad .. ' of ' .. #want .. ' differ')
    } }" }
sub files { [map { [$_->[0], $_->[1]] } @_] }
sub t { my ($lua) = @_;
    "location = /t { content_by_lua_block {
        local g = require 'geo_test'
        ngx.sleep(1)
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
    $b->set_value("config", $::ASK . ($b->config // ""));
    $b->set_value("timeout", 15);
});

run_tests();

__DATA__

=== TEST 1: not set: nothing set up, each process says so, the variables are not reported
--- config eval: ::t("ngx.say(g.one('1.0.0.0'))")
--- response_body
. .
--- error_log
cfm_geo_table not set: no country and ASN table
--- no_error_log
cfm_geo_table: watching
[error]



=== TEST 2: both databases: every address as the daemon's Lookup, one load for two workers
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{both}])
--- config eval: ::parity("both")
--- response_body
the same
--- grep_error_log eval: qr/cfm_geo_table: loaded gen=\d+ bytes=\d+ ipv4=\d+ ipv6=\d+ pairs=\d+ country=\S+ asn=\S+/
--- grep_error_log_out
cfm_geo_table: loaded gen=1 bytes=836 ipv4=12 ipv6=11 pairs=12 country=MaxMind:1766534400 asn=MaxMind:1766620800
--- error_log
cfm_geo_table: watching
--- no_error_log
[error]



=== TEST 3: the country database alone: the ASN is not reported, never "no record"
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{country}])
--- config eval: ::parity("country")
--- response_body
the same
--- no_error_log
[error]



=== TEST 4: the ASN database alone
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{asn}])
--- config eval: ::parity("asn")
--- response_body
the same
--- no_error_log
[error]



=== TEST 5: IPv6 prefixes that carry an IPv4 address in one database only
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{odd}])
--- config eval: ::parity("odd")
--- response_body
the same
--- no_error_log
[error]



=== TEST 6: another file replaces the table; the same one is not read again
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{both}], ["n.bin", $::T{country}])
--- config eval
::t(q{
        ngx.say(g.one("1.0.0.0"), ", ", g.one("94.64.0.1"))
        ngx.sleep(1.5)
        g.put("n.bin")
        ngx.sleep(1.5)
        ngx.say(g.one("1.0.0.0"), ", ", g.one("94.64.0.1"))
        ngx.sleep(1.5)
})
--- response_body
-- 0, GR 0
-- ., GR .
--- grep_error_log eval: qr/cfm_geo_table: loaded gen=\d+/
--- grep_error_log_out
cfm_geo_table: loaded gen=1
cfm_geo_table: loaded gen=2
--- no_error_log
[error]



=== TEST 7: a file that is not a good table is refused, once, and the table in place answers
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval
::files(["t.bin", $::T{both}],
    ["1", substr($::T{both}, 0, 800)],
    ["2", $::T{both} . "x"],
    ["3", ""],
    ["4", "x" x 1000],
    # a byte of the last pair, the checksum as it was
    ["5", ::change(length($::T{both}) - 1, "\x55")],
    # the first IPv6 range names pair 99, the checksum made anew
    ["6", ::sum(::change(512 + 11 * 8 + 12 * 4, "\x63\0\0\0"))],
    # its second start below the first's
    ["7", ::sum(::change(512, "\1"))])
--- config eval
::t(q{
        for i = 1, 7 do
            g.put(tostring(i))
            ngx.sleep(1.3)
            ngx.print(g.one("94.64.0.1"), i < 7 and ", " or "\n")
        end
})
--- response_body
GR 0, GR 0, GR 0, GR 0, GR 0, GR 0, GR 0
--- grep_error_log eval: qr/(?:loaded gen=\d+|refused \S+: [^(]+)/
--- grep_error_log_out eval
qr/\Aloaded gen=1
refused \S+: 800 bytes, the header's counts need 836 
refused \S+: 837 bytes, the header's counts need 836 
refused \S+: 0 bytes: not a table 
refused \S+: not a CFMGEO01 table 
refused \S+: damaged: the checksum does not match 
refused \S+: IPv6 range 0 names no pair 
refused \S+: IPv6 range 0 is out of order 
\z/



=== TEST 8: only the daemon's file: not another owner's, not one others can write, never a link, never waiting on a FIFO; the good file loads after them
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval
::files(map { [$_, $::T{both}] } qw(1 2 3 4))
--- config eval
::t(q{
        local function wait()
            ngx.sleep(1.3)
            ngx.say(g.one("94.64.0.1"))
        end
        assert(g.C.chown(g.dir .. "1", 12345, 0) == 0)
        g.put("1")
        wait()
        g.put("2", 436) -- 0664
        wait()
        os.remove(g.dir .. "t.bin")
        assert(g.C.symlink(g.dir .. "3", g.dir .. "t.bin") == 0)
        wait()
        os.remove(g.dir .. "t.bin")
        assert(g.C.mkfifo(g.dir .. "t.bin", 420) == 0)
        wait()
        g.put("4")
        wait()
})
--- response_body
. .
. .
. .
. .
GR 0
--- grep_error_log eval: qr/(?:loaded gen=\d+|(?:refused \S+|\S+ not loaded): [^(]+)/
--- grep_error_log_out eval
qr/\A\S+ not loaded: No such file or directory 
refused \S+: owned by uid 12345 mode 644, not uid 0 and writable by its owner only 
refused \S+: owned by uid 0 mode 664, not uid 0 and writable by its owner only 
\S+ not loaded: a symlink, not followed 
refused \S+: not a regular file 
loaded gen=1
\z/



=== TEST 9: owner= says whose file it is
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s owner=12345;
--- user_files eval: ::files(["1", $::T{both}], ["2", $::T{both}])
--- config eval
::t(q{
        g.put("1")
        ngx.sleep(1.3)
        ngx.say(g.one("94.64.0.1"))
        assert(g.C.chown(g.dir .. "2", 12345, 0) == 0)
        g.put("2")
        ngx.sleep(1.3)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
. .
GR 0
--- error_log
owned by uid 0 mode 644, not uid 12345
loaded gen=1



=== TEST 10: a directory others can write is not trusted
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/d/t.bin interval=1s;
--- user_files eval: ::files(["1", $::T{both}])
--- config eval
::t(q{
        os.execute("mkdir " .. g.dir .. "d && mv " .. g.dir .. "1 " .. g.dir .. "d/t.bin && chmod 644 " .. g.dir .. "d/t.bin && chmod 777 " .. g.dir .. "d")
        ngx.sleep(1.3)
        ngx.say(g.one("94.64.0.1"))
        os.execute("chmod 755 " .. g.dir .. "d")
        ngx.sleep(1.3)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
. .
GR 0
--- error_log
its directory has mode 777: writable by others than its owner
loaded gen=1



=== TEST 11: a file over max= is refused
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s max=1m;
--- user_files eval: ::files(["t.bin", $::T{both} . ("x" x (1 << 20))])
--- config eval: ::t("ngx.say(g.one('94.64.0.1'))")
--- response_body
. .
--- error_log
1049412 bytes, over 1048576



=== TEST 12: a file that goes away keeps the table; said once, by one worker
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{both}])
--- config eval
::t(q{
        os.remove(g.dir .. "t.bin")
        ngx.sleep(3)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
GR 0
--- grep_error_log eval: qr/(?:loaded gen=\d+|not loaded: [^(]+)/
--- grep_error_log_out eval
"loaded gen=1\nnot loaded: No such file or directory \n"



=== TEST 13: a reload keeps the table, not read again
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{both}])
--- config eval
::t(q{
        g.reload()
        -- on a new connection: a new worker
        ngx.sleep(0.5)
        ngx.say(g.one("94.64.0.1"))
        ngx.sleep(1.5)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
GR 0
GR 0
--- grep_error_log eval: qr/(?:loaded gen=\d+|watching)/
--- grep_error_log_out eval
qr/\A(?:watching\n){1,2}loaded gen=1\n(?:watching\n){2,3}\z/
--- no_error_log
[error]



=== TEST 14: a reload judges a refused file again
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", ::change(600, "\x55")])
--- config eval
::t(q{
        ngx.sleep(1)
        g.reload()
        ngx.sleep(1.5)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
. .
--- grep_error_log eval: qr/refused \S+: damaged/
--- grep_error_log_out eval
qr/\A(?:refused \S+: damaged\n){2}\z/



=== TEST 15: a reload with another max= makes a new zone, and loads into it
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s max=2m;
--- user_files eval: ::files(["t.bin", $::T{both}])
--- config eval
::t(q{
        local p = ngx.config.prefix() .. "conf/nginx.conf"
        local f = assert(io.open(p))
        local c, n = f:read("*a"):gsub("max=2m", "max=3m", 1)
        f:close()
        assert(n == 1)
        f = assert(io.open(p, "w"))
        f:write(c)
        f:close()
        g.reload()
        ngx.sleep(1)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
GR 0
--- grep_error_log eval: qr/loaded gen=\d+/
--- grep_error_log_out
loaded gen=1
loaded gen=1



=== TEST 16: a client on a unix socket has no address: not reported
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
--- user_files eval: ::files(["t.bin", $::T{both}])
--- config eval
"listen unix:$ENV{TEST_NGINX_HTML_DIR}/s.sock;\n" . ::t(q{
        ngx.say(g.ask({ "94.64.0.1" }, "unix:" .. g.dir .. "s.sock")[1])
})
--- response_body
. .
--- no_error_log
[error]



=== TEST 17: a subrequest, the log phase and the request itself see one answer
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1s;
    log_format g "in the log: $cfm_geo_cc $cfm_asn";
--- user_files eval: ::files(["t.bin", $::T{both}])
--- config eval
q{
    location = /outer {
        content_by_lua_block {
            local b = ngx.location.capture("/ask").body
            b = b .. ", " .. ngx.var.cfm_geo_cc .. " " .. ngx.var.cfm_asn
            ngx.header["Content-Length"] = #b
            ngx.print(b)
        }
        log_by_lua_block {
            ngx.log(ngx.WARN, "in the log: ", ngx.var.cfm_geo_cc, " ", ngx.var.cfm_asn, ".")
        }
    }
} . ::t(q{
        local s = assert(ngx.socket.tcp())
        assert(s:connect("127.0.0.1", ngx.var.server_port))
        assert(s:send("GET /outer HTTP/1.0\r\nHost: x\r\nX-Real-IP: 94.64.0.1\r\n\r\n"))
        ngx.say((s:receive("*a"):match("\r\n\r\n(.*)$")))
})
--- response_body
GR 0, GR 0
--- error_log
in the log: GR 0.
--- no_error_log
[error]



=== TEST 18: with nothing loaded the file is looked for every second, whatever interval= says
--- http_config
    cfm_geo_table $TEST_NGINX_HTML_DIR/t.bin interval=1h;
--- user_files eval: ::files(["1", $::T{both}])
--- config eval
::t(q{
        ngx.say(g.one("94.64.0.1"))
        g.put("1")
        ngx.sleep(1.5)
        ngx.say(g.one("94.64.0.1"))
})
--- response_body
. .
GR 0
--- no_error_log
[error]



=== TEST 19: the directive refuses a relative path
--- http_config
    cfm_geo_table t.bin;
--- must_die
--- error_log
"cfm_geo_table" directive needs an absolute path



=== TEST 20: the directive refuses a max= out of its bounds
--- http_config
    cfm_geo_table /x/t.bin max=10k;
--- must_die
--- error_log
"cfm_geo_table" directive has an invalid max= (1m to 512m)



=== TEST 21: the directive refuses an interval= under a second
--- http_config
    cfm_geo_table /x/t.bin interval=10ms;
--- must_die
--- error_log
"cfm_geo_table" directive has an invalid interval= (1s or more)



=== TEST 22: the directive refuses an owner= that is no uid
--- http_config
    cfm_geo_table /x/t.bin owner=root;
--- must_die
--- error_log
"cfm_geo_table" directive has an invalid owner= (a numeric uid)



=== TEST 23: the directive refuses a parameter it does not know
--- http_config
    cfm_geo_table /x/t.bin serve=on;
--- must_die
--- error_log
"cfm_geo_table" directive has an unknown parameter (max=, interval=, owner=)



=== TEST 24: the directive once
--- http_config
    cfm_geo_table /x/t.bin;
    cfm_geo_table /x/t.bin;
--- must_die
--- error_log
"cfm_geo_table" directive is duplicate



=== TEST 25: the directive outside the http block's main level
--- config
    location = /t { cfm_geo_table /x/t.bin; return 200; }
--- must_die
--- error_log
"cfm_geo_table" directive is not allowed here
