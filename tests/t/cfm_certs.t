# ngx_cfm (modules/ngx_cfm/src/certs.rs): cfm_certs_shadow, the native
# certificate store's phase 1. It serves nothing; these cases check what it
# says it did, with two workers sharing the zone:
#   - not set: no zone, no timer, one info line per process;
#   - a dump is loaded by ONE worker and checked by EVERY worker;
#   - a refused file (bad JSON, too big for max=, unreadable) keeps what is
#     loaded, an incomplete one is loaded only into an empty store;
#   - a new file (renamed in, as the daemon writes it) is loaded again, the
#     same content renamed in again is not, and a dump with no usable
#     entry keeps what is loaded (the Lua's mode=none);
#   - a symlink or a FIFO in the file's place is refused, never followed,
#     never blocking a worker;
#   - a wildcard set_cert never reaches (one label) is no check failure;
#   - the directive refuses what it cannot use.
# The index's own answers are cfm_certs' tests (cargo test, the lookup
# fixture the edge Lua also runs).
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(2);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

sub pem { my ($t) = @_;
    ("-----BEGIN CERTIFICATE-----\\n$t\\n-----END CERTIFICATE-----\\n",
     "-----BEGIN PRIVATE KEY-----\\n$t\\n-----END PRIVATE KEY-----\\n") }
sub entry { my ($k, $n, $t) = @_; my ($c, $p) = pem($t);
    qq({"$k":"$n","cert_pem":"$c","key_pem":"$p","fingerprint":"x"}) }
our $DUMP = '{"version":"v1","complete":true,"generated_at":"2026-12-16T00:00:00Z","exact":['
  . entry("host", "a.example", "A") . "," . entry("host", "WWW.a.example.", "A")
  . '],"wild":[' . entry("suffix", "b.example", "B") . ']}';
our $DUMP2 = $DUMP =~ s/"v1"/"v2"/r =~ s/\],"wild"/,@{[entry("host", "c.example", "C")]}],"wild"/r;

add_block_preprocessor(sub {
    my $b = shift;
    $b->set_value("request", "GET /t") unless defined $b->request || defined $b->raw_request || defined $b->pipelined_requests;
    $b->set_value("config", 'location = /t { return 200 "ok\n"; }') unless defined $b->config;
});

run_tests();

__DATA__

=== TEST 1: not set: nothing set up, each process says so
--- response_body
ok
--- wait: 1.5
--- error_log
cfm_certs_shadow not set: no certificate store
--- no_error_log
watching
[error]



=== TEST 2: a dump is loaded once and checked by both workers
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
">>> dump.json\n$::DUMP"
--- response_body
ok
--- wait: 3
--- grep_error_log eval
qr/cfm_certs_shadow: (?:worker \d checked gen=\d+|loaded ver=\S+)/
--- grep_error_log_out eval
qr/\A(?:cfm_certs_shadow: (?:loaded ver=v1|worker [01] checked gen=1)\n){3}\z/
--- error_log
loaded ver=v1 complete=1 exact=2 wild=1 ok=3 fail=0 pairs=2
worker 0 checked gen=1 ver=v1 exact=2 wild=1 pairs=2 bad=0
worker 1 checked gen=1 ver=v1 exact=2 wild=1 pairs=2 bad=0
watching
(shadow: serves nothing)
--- no_error_log
[error]
no certificate store
took over the lock



=== TEST 3: an incomplete dump is loaded into an empty store
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
">>> dump.json\n" . ($::DUMP =~ s/"complete":true/"complete":false/r)
--- response_body
ok
--- wait: 2.5
--- error_log
loaded ver=v1 complete=0 exact=2 wild=1
--- no_error_log
[error]



=== TEST 4: bad JSON is refused, once
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
">>> dump.json\n" . substr($::DUMP, 0, 100)
--- response_body
ok
--- wait: 3.5
--- grep_error_log eval
qr/cfm_certs_shadow: refused \S+: syntax error/
--- grep_error_log_out eval
qr/\A(?:cfm_certs_shadow: refused \S+: syntax error\n){1}\z/
--- no_error_log
loaded ver=
checked gen=



=== TEST 5: a missing file: said once per worker, nothing loaded
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/none.json interval=1s;
--- response_body
ok
--- wait: 3
--- grep_error_log eval
qr/cfm_certs_shadow: cannot read \S+: No such file or directory/
--- grep_error_log_out eval
qr/\A(?:cfm_certs_shadow: cannot read \S+: No such file or directory\n){2}\z/
--- no_error_log
loaded ver=
[error]



=== TEST 6: a blob over max= is refused
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json max=1m interval=1s;
--- user_files eval
my $big = "Z" x 600000;
">>> dump.json\n" . ($::DUMP =~ s/\\nA\\n/\\n$big\\n/gr)
--- response_body
ok
--- wait: 2.5
--- error_log eval
qr/ver=v1 refused: \d+ bytes, over max=1048576 \(raise max=\)/
--- no_error_log
loaded ver=



=== TEST 7: a new file, renamed in as the daemon writes it, is loaded again
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t { return 200 "ok\n"; }
    location = /swap {
        content_by_lua_block {
            -- after the first tick has loaded v1 (1 s; worker 1 at 1.125 s)
            ngx.sleep(2.5)
            local dir = ngx.config.prefix() .. "html/"
            local f = assert(io.open(dir .. "dump.json.tmp", "w"))
            f:write([=[' . $::DUMP2 . ']=])
            f:close()
            assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            ngx.say("swapped")
        }
    }'
--- user_files eval
">>> dump.json\n$::DUMP"
--- request
GET /swap
--- response_body
swapped
--- timeout: 5
--- wait: 3
--- error_log
loaded ver=v1 complete=1 exact=2 wild=1
loaded ver=v2 complete=1 exact=3 wild=1 ok=4 fail=0 pairs=3
checked gen=2 ver=v2 exact=3 wild=1 pairs=3 bad=0
--- no_error_log
[error]



=== TEST 8: the directive refuses a relative path
--- http_config
    cfm_certs_shadow dump.json;
--- must_die
--- error_log
"cfm_certs_shadow" directive needs an absolute path



=== TEST 9: the directive refuses a bad max=
--- http_config
    cfm_certs_shadow /x/dump.json max=10k;
--- must_die
--- error_log
"cfm_certs_shadow" directive has an invalid max= (1m to 1g)



=== TEST 10: the directive outside the http block's main level
--- config
    location = /t { cfm_certs_shadow /x/dump.json; return 200; }
--- must_die
--- error_log
"cfm_certs_shadow" directive is not allowed here



=== TEST 11: a symlink in the file's place is refused, once, never followed
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/link.json interval=1s;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            ffi.cdef "int symlink(const char *target, const char *linkpath);"
            local dir = ngx.config.prefix() .. "html/"
            assert(ffi.C.symlink(dir .. "dump.json", dir .. "link.json") == 0)
            ngx.say("ok")
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP"
--- response_body
ok
--- wait: 3
--- grep_error_log eval
qr/cfm_certs_shadow: refused \S+: a symlink/
--- grep_error_log_out eval
qr/\A(?:cfm_certs_shadow: refused \S+: a symlink\n){1}\z/
--- no_error_log
loaded ver=



=== TEST 12: a FIFO in the file's place neither blocks a worker nor loads
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/fifo.json interval=1s;
--- config
    location = /mk {
        content_by_lua_block {
            local ffi = require "ffi"
            ffi.cdef "int mkfifo(const char *path, unsigned int mode);"
            assert(ffi.C.mkfifo(ngx.config.prefix() .. "html/fifo.json", 420) == 0)
            -- both workers' timers run meanwhile (1 s, 1.125 s, then each
            -- second): a blocking open would hang the worker serving this
            ngx.sleep(2.5)
            ngx.say("still serving")
        }
    }
--- request
GET /mk
--- response_body
still serving
--- timeout: 5
--- wait: 1
--- grep_error_log eval
qr/cfm_certs_shadow: refused \S+: not a regular file/
--- grep_error_log_out eval
qr/\A(?:cfm_certs_shadow: refused \S+: not a regular file\n){1}\z/
--- no_error_log
loaded ver=



=== TEST 13: a complete dump with no usable entry keeps what is loaded (the Lua's mode=none)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config
    location = /swap {
        content_by_lua_block {
            ngx.sleep(2.5)
            local dir = ngx.config.prefix() .. "html/"
            local f = assert(io.open(dir .. "dump.json.tmp", "w"))
            f:write('{"version":"v0","complete":true,"exact":[],"wild":[]}')
            f:close()
            assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            ngx.say("swapped")
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP"
--- request
GET /swap
--- response_body
swapped
--- timeout: 5
--- wait: 3
--- error_log
loaded ver=v1 complete=1 exact=2 wild=1
ver=v0 holds no usable entry (fail=0): kept what is loaded
--- no_error_log
loaded ver=v0
[error]



=== TEST 14: the same content renamed in again is not parsed again
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config
    location = /swap {
        content_by_lua_block {
            ngx.sleep(2.5)
            local dir = ngx.config.prefix() .. "html/"
            local f = assert(io.open(dir .. "dump.json", "rb"))
            local same = f:read("*a")
            f:close()
            f = assert(io.open(dir .. "dump.json.tmp", "wb"))
            f:write(same)
            f:close()
            assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            ngx.say("swapped")
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP"
--- request
GET /swap
--- response_body
swapped
--- timeout: 5
--- wait: 3
--- grep_error_log eval
qr/cfm_certs_shadow: (?:loaded ver=v1|\S+ changed name or time, not content: kept)/
--- grep_error_log_out eval
qr/\Acfm_certs_shadow: loaded ver=v1\ncfm_certs_shadow: \S+ changed name or time, not content: kept\n\z/
--- no_error_log
[error]



=== TEST 15: a wildcard of one label (set_cert never reaches it) is no check failure
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
">>> dump.json\n" . ($::DUMP =~ s/"suffix":"b.example"/"suffix":"localhost"/r)
--- response_body
ok
--- wait: 3
--- error_log
loaded ver=v1 complete=1 exact=2 wild=1
checked gen=1 ver=v1 exact=2 wild=1 pairs=2 bad=0
--- no_error_log
check FAILED
[error]
