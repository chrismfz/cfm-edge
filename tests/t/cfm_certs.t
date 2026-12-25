# ngx_cfm (modules/ngx_cfm/src/certs.rs): cfm_certs_shadow, the native
# certificate store's phase 1. It serves nothing; these cases check what it
# says it did, with two workers sharing the zone:
#   - not set: no zone, no timer, one info line per process;
#   - a dump is loaded by ONE worker and checked by EVERY worker;
#   - a refused file (bad JSON, too big for max=, unreadable) keeps what is
#     loaded;
#   - a new file (renamed in, as the daemon writes it) is loaded again, the
#     same content renamed in again is not, and a dump with no usable
#     entry keeps what is loaded (the Lua's mode=none);
#   - a symlink in the file's place is never followed, a FIFO never blocks
#     a worker;
#   - a wildcard set_cert never reaches (one label) is no check failure;
#   - only a file of owner= (root by default) is read, from a directory
#     only root or owner= can write, and an incomplete
#     dump is merged into what is loaded, as the Lua does;
#   - a reload keeps a blob loaded from a complete file without reading it
#     again, and re-reads one that came from a merge (reason=reload);
#   - the directive refuses what it cannot use;
#   - cfm_certs_lookup_v1 (phase 3a, the LuaJIT FFI) answers as set_cert,
#     copies into the caller's buffer, and says not configured or empty;
#     without the PEMs (opts 2, 3b) it copies the version and name only;
#     a generation the process found good answers as the full check;
#   - cfm_certs_serve_v1 says the 3b switch (serve=on in the drop-in).
#   - 3c step 3: blob=on loads the bound blob in place of the parse (a
#     merge for an incomplete dump), and parses the file for anything else;
#   - the shrink guard (the Lua's merge_shrink): a complete dump under two
#     thirds of the last one taken is merged for shrink_hold=, then taken;
#     a reload keeps the hold, a dump back to size ends it;
#   - 3c step 2: the daemon's blob and manifest are compared, never loaded:
#     blob=same for the golden fixture, none without a manifest, unbound /
#     replaced / noblob / differs / bad for each way they can disagree.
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
# the shrink guard's cases: a complete dump of one name (v4, under two thirds
# of $DUMP2's four), and a complete dump of $n exact names
our $SMALL = '{"version":"v4","complete":true,"exact":[' . entry("host", "c.example", "C2") . '],"wild":[]}';
# keep_old: a.example's entry has no key (refused, keeps its current pair),
# an entry with no name is refused with nothing to keep, the rest is good
our $KEEP = '{"version":"v10","complete":true,"exact":['
  . '{"host":"a.example","cert_pem":"' . (pem("Z"))[0] . '"},' . '{"host":"","cert_pem":"x","key_pem":"y"},'
  . entry("host", "WWW.a.example.", "A2") . "," . entry("host", "c.example", "C")
  . '],"wild":[' . entry("suffix", "b.example", "B") . ']}';
# parse=on needs real pairs: test-nginx.sh makes them ($TEST_NGINX_CERT_DIR:
# a self-signed certificate, its key, and the key encrypted). JSON-escaped.
sub jpem { my ($f) = @_; my $p = slurp("$ENV{TEST_NGINX_CERT_DIR}/$f"); $p =~ s/\n/\\n/g; $p }
our ($RCERT, $RKEY, $RENC) = map { jpem($_) } qw(test.crt test.key test.enc.key);
sub rentry { my ($n, $key) = @_;
    qq({"host":"$n","cert_pem":"$RCERT","key_pem":"$key","fingerprint":"x"}) }
sub big { my ($n, $v) = @_;
    '{"version":"' . $v . '","complete":true,"exact":['
    . join(",", map { entry("host", "n$_.big.test", "BIG$_") } 1 .. $n) . '],"wild":[]}' }

# chmod / chown for the Lua handlers that write the file (FFI: libc)
our $FS = q{
    init_by_lua_block {
        package.preload["cfm_test_fs"] = function()
            local ffi = require "ffi"
            ffi.cdef [[
                int chmod(const char *path, unsigned int mode);
                int chown(const char *path, unsigned int owner, unsigned int group);
                int kill(int pid, int sig);
                int symlink(const char *target, const char *linkpath);
            ]]
            -- reload: SIGHUP to the master, whose pid nginx wrote
            local function reload()
                local f = assert(io.open(ngx.config.prefix() .. "logs/nginx.pid"))
                local pid = tonumber(f:read("*l"))
                f:close()
                assert(ffi.C.kill(pid, 1) == 0)
            end
            return { chmod = ffi.C.chmod, chown = ffi.C.chown, symlink = ffi.C.symlink, reload = reload }
        end
    }
};

# A worker that dies in a load: while html/armed is there, each worker that
# starts has 10 ms of its own CPU, then _exit(26). An exit, not a signal: a
# signal is an [alert], which fails the case. The dump is moved in by a
# request, and takes far longer than that to load.
our $KILLED = q{
    init_worker_by_lua_block {
        local d = ngx.config.prefix() .. "html/"
        local f = io.open(d .. "armed")
        if not f then
            -- html/touch: the file is another one to stat, with the same content
            if os.remove(d .. "touch") then
                os.rename(d .. "dump.json", d .. "t.json")
                os.rename(d .. "t.json", d .. "dump.json")
            end
            return
        end
        f:close()
        local ffi = require "ffi"
        ffi.cdef [[
            void _exit(int);
            void *signal(int sig, void *fn);
            struct cfm_test_itv { long iv[2]; long va[2]; };
            int setitimer(int which, const struct cfm_test_itv *new, void *old);
        ]]
        ffi.C.signal(26, ffi.cast("void *", ffi.C._exit))
        local t = ffi.new("struct cfm_test_itv")
        t.va[1] = 10000
        assert(ffi.C.setitimer(1, t, nil) == 0)
    }
};
our $PLACE_ONCE = q{
    location = /put {
        content_by_lua_block {
            local d = ngx.config.prefix() .. "html/"
            os.remove(d .. "armed")
            assert(os.rename(d .. "big.json", d .. "dump.json"))
            ngx.say("put")
        }
    }
};

# phase 3c step 2: the daemon's blob and manifest next to the dump. The
# golden fixture is the dump and the blob cfm_certs' encoder writes for it
# (modules/cfm_certs/tests/fixtures); CFM's writer is pinned to the same.
use FindBin;
use Digest::SHA qw(sha256_hex);
use MIME::Base64 qw(encode_base64);
sub slurp { my ($p) = @_; open(my $f, '<:raw', $p) or die "$p: $!"; local $/; my $b = <$f>; close $f; $b }
our $FIX = "$FindBin::Bin/../../modules/cfm_certs/tests/fixtures";
our $PJSON = slurp("$FIX/blob_parity.json");
our $PBLOB = slurp("$FIX/blob_parity.blob");
our $PJSON2 = $PJSON =~ s/"v-blob-parity-1"/"v-blob-parity-2"/r;
# a dump with no refused entry and its blob (cfm_certs' examples/encode.rs):
# a complete dump with refused entries is parsed instead (keep_old)
our $CJSON = slurp("$FIX/blob_clean.json");
our $CBLOB = slurp("$FIX/blob_clean.blob");
sub cmanifest { manifest(json => $CJSON, blob => $CBLOB, version => "v-blob-clean-1", ok => 14, fail => 0, @_) }
# one real pair (OpenSSL parses it) and its blob: parse=on on the blob path
our $RJSON = slurp("$FIX/blob_real.json");
our $RBLOB = slurp("$FIX/blob_real.blob");
sub rmanifest { manifest(json => $RJSON, blob => $RBLOB, version => "v-blob-real-1", ok => 1, fail => 0, @_) }
# a manifest as CFM's snapshot_manifest.go writes it; %o overrides a field
sub manifest {
    my (%o) = @_;
    my $j = $o{json} // $PJSON;
    my $b = $o{blob} // $PBLOB;
    my $s = "cfm-certs-manifest 1\nversion " . ($o{version} // "v-blob-parity-1")
        . "\ncomplete " . ($o{complete} // 1) . "\nok " . ($o{ok} // 19)
        . "\nfail " . ($o{fail} // 6) . "\njson 1 2 " . length($j) . " " . sha256_hex($j) . "\n";
    $s .= "blob " . length($b) . " " . sha256_hex($b) . "\n" unless $o{noblob};
    $s . "made 1\n";
}
# the files a case starts with (Test::Nginx writes them raw, before nginx
# starts): name => content, an undef skipped
sub files {
    my (@kv) = @_;
    my @f;
    while (@kv) { my ($n, $c) = splice(@kv, 0, 2); push @f, [$n, $c] if defined $c }
    \@f;
}
# a /put location renaming staged files in after the first load, one step
# per list, a pause between steps (the daemon's order: blob, manifest, then the JSON)
sub ren_loc {
    my (@steps) = @_;
    my $lua = join "\n            ngx.sleep(1.5)\n", map {
        join "\n", map { "            ren(\"$_->[0]\", \"$_->[1]\", $_->[2])" } @$_
    } @steps;
    'location = /put {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function ren(from, to, mode)
                assert(fs.chmod(dir .. from, mode) == 0)
                assert(os.rename(dir .. from, dir .. to))
            end
            -- the first ticks (1 s, 1.125 s) load what the case starts with
            ngx.sleep(1.5)
' . $lua . '
            ngx.say("put")
        }
    }'
}

add_block_preprocessor(sub {
    my $b = shift;
    my $hc = $b->http_config // "";
    $b->set_value("http_config", $hc . $::FS) if $b->config && $b->config =~ /cfm_test_fs/;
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
loaded ver=v1 complete=1 mode=replace exact=2 wild=1 ok=3 fail=0 pairs=2
worker 0 checked gen=1 ver=v1 exact=2 wild=1 pairs=2 bad=0
worker 1 checked gen=1 ver=v1 exact=2 wild=1 pairs=2 bad=0
watching
(shadow: serves nothing)
--- no_error_log
[error]
no certificate store
has held the claim
not published:
reader slot



=== TEST 3: an incomplete dump is loaded into an empty store
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
">>> dump.json\n" . ($::DUMP =~ s/"complete":true/"complete":false/r)
--- response_body
ok
--- wait: 2.5
--- error_log
loaded ver=v1 complete=0 mode=replace exact=2 wild=1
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
'location = /swap {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                -- as the daemon writes it: 0644 (nginx runs with umask 0)
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP . ']=])
            -- the first ticks (1 s, 1.125 s) load v1
            ngx.sleep(2.5)
            put([=[' . $::DUMP2 . ']=])
            ngx.say("swapped")
        }
    }'
--- request
GET /swap
--- response_body
swapped
--- timeout: 5
--- wait: 3
--- error_log
loaded ver=v1 complete=1 mode=replace exact=2 wild=1
loaded ver=v2 complete=1 mode=replace exact=3 wild=1 ok=4 fail=0 pairs=3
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



=== TEST 11: a symlink in the file's place is never followed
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
--- error_log
a symlink, not followed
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
--- config eval
'location = /swap {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                -- as the daemon writes it: 0644 (nginx runs with umask 0)
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            put([=[{"version":"v0","complete":true,"exact":[],"wild":[]}]=])
            ngx.say("swapped")
        }
    }'
--- request
GET /swap
--- response_body
swapped
--- timeout: 5
--- wait: 3
--- error_log
loaded ver=v1 complete=1 mode=replace exact=2 wild=1
ver=v0 holds no usable entry (fail=0): kept what is loaded
--- no_error_log
loaded ver=v0
[error]



=== TEST 14: the same content renamed in again is not parsed again
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /swap {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                -- as the daemon writes it: 0644 (nginx runs with umask 0)
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            put([=[' . $::DUMP . ']=])
            ngx.say("swapped")
        }
    }'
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
loaded ver=v1 complete=1 mode=replace exact=2 wild=1
checked gen=1 ver=v1 exact=2 wild=1 pairs=2 bad=0
--- no_error_log
check FAILED
[error]



=== TEST 16: a file not owned by owner= (root by default) is refused: only the daemon's file is trusted
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local path = ngx.config.prefix() .. "html/dump.json"
            local f = assert(io.open(path, "w"))
            f:write([=[' . $::DUMP . ']=])
            f:close()
            assert(fs.chmod(path, 420) == 0)
            assert(fs.chown(path, 65534, 65534) == 0)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- wait: 3
--- error_log eval
qr/refused \S+: owned by uid 65534 mode 644, not uid 0 and writable by its owner only/
--- no_error_log
loaded ver=



=== TEST 17: an incomplete dump is merged into what is loaded (the Lua's merge_incomplete)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /swap {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                -- as the daemon writes it: 0644 (nginx runs with umask 0)
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            put([=[{"version":"v3","complete":false,"exact":[' . ::entry("host", "c.example", "C") . '],"wild":[]}]=])
            ngx.say("swapped")
        }
    }'
--- request
GET /swap
--- response_body
swapped
--- timeout: 5
--- wait: 3
--- error_log
loaded ver=v1 complete=1 mode=replace exact=2 wild=1
loaded ver=v3 complete=0 mode=merge exact=3 wild=1 ok=1 fail=0 pairs=3
checked gen=2 ver=v3 exact=3 wild=1 pairs=3 bad=0
--- no_error_log
[error]



=== TEST 18: a root file others can write is refused, and loaded once the operator fixes its mode (ctime)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local path = ngx.config.prefix() .. "html/dump.json"
            local f = assert(io.open(path, "w"))
            f:write([=[' . $::DUMP . ']=])
            f:close()
            assert(fs.chmod(path, 438) == 0)
            -- refused at the first ticks; a chmod changes only the ctime
            ngx.sleep(2.5)
            assert(fs.chmod(path, 420) == 0)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/refused \S+: owned by uid 0 mode 666, not uid 0 and writable by its owner only/,
 qr/loaded ver=v1 complete=1 mode=replace exact=2 wild=1/]



=== TEST 19: a reload keeps a blob loaded from a complete file: no second load; the new workers check it (one load, 2 + 2 checks)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local f = assert(io.open(dir .. "dump.json.tmp", "w"))
            f:write([=[' . $::DUMP . ']=])
            f:close()
            assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
            assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            ngx.sleep(2.5)
            fs.reload()
            -- the new workers tick (1 s, 1.125 s, then each second)
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 10
--- wait: 1
--- grep_error_log eval
qr/cfm_certs_shadow: (?:loaded ver=\S+|worker \d checked gen=\d+)/
--- grep_error_log_out eval
qr/\A(?=(?:[^\n]*\n)*?cfm_certs_shadow: loaded ver=v1\n)(?:cfm_certs_shadow: (?:loaded ver=v1|worker [01] checked gen=1)\n){5}\z/
--- error_log eval
[qr/reconfiguring/, qr/loaded ver=v1 complete=1 mode=replace [^\n]* reason=file/]
--- no_error_log
[error]
[emerg]
reason=reload



=== TEST 20: a reload re-reads a blob that came from a merge, and replaces it as the Lua's new workers seed from the file
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            put([=[{"version":"v3","complete":false,"exact":[' . ::entry("host", "c.example", "C") . '],"wild":[]}]=])
            ngx.sleep(2.5)
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 12
--- wait: 1
--- error_log
loaded ver=v1 complete=1 mode=replace exact=2 wild=1
loaded ver=v3 complete=0 mode=merge exact=3 wild=1 ok=1 fail=0 pairs=3
loaded ver=v3 complete=0 mode=replace exact=1 wild=0 ok=1 fail=0 pairs=1
reason=reload
--- no_error_log
[error]



=== TEST 21: a file that changed just before a reload replaces, as the Lua's new workers seed from it (not merged)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=5s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            -- v1 is there from the start (user_files): the first ticks (1 s,
            -- 1.625 s) load it whenever this request comes; the next are 5 s
            -- later
            ngx.sleep(2.5)
            -- an incomplete dump, then a reload before any tick reads it
            put([=[{"version":"v3","complete":false,"exact":[' . ::entry("host", "c.example", "C") . '],"wild":[]}]=])
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- user_files eval
">>> dump.json\n$::DUMP"
--- response_body
ok
--- timeout: 10
--- wait: 1
--- error_log
loaded ver=v1 complete=1 mode=replace exact=2 wild=1
loaded ver=v3 complete=0 mode=replace exact=1 wild=0 ok=1 fail=0 pairs=1
reason=reload
--- no_error_log
mode=merge
[error]



=== TEST 22: a reload with another max= starts a new store (a new zone) under the same claim: the new workers load it from the file
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local f = assert(io.open(dir .. "dump.json.tmp", "w"))
            f:write([=[' . $::DUMP . ']=])
            f:close()
            assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
            assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            ngx.sleep(2.5)
            -- the same configuration with max=2m: the main zone has another
            -- size, so nginx makes a new one; the claim zone (fixed size) is
            -- kept
            local conf = ngx.config.prefix() .. "conf/nginx.conf"
            local c = assert(io.open(conf)):read("*a")
            local n
            c, n = c:gsub("interval=1s;", "interval=1s max=2m;", 1)
            assert(n == 1)
            local w = assert(io.open(conf, "w"))
            w:write(c)
            w:close()
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 10
--- wait: 1
--- grep_error_log eval
qr/cfm_certs_shadow: loaded ver=\S+ [^\n]* reason=\w+/
--- grep_error_log_out eval
qr/\A(?:cfm_certs_shadow: loaded ver=v1 [^\n]* reason=file\n){2}\z/
--- error_log eval
[qr/reconfiguring/, qr/worker [01] checked gen=1 ver=v1/]
--- no_error_log
[error]
[emerg]
has held the claim



=== TEST 23: the claim's zone name is the module's: another zone of that name fails the configuration
--- http_config
    limit_req_zone $binary_remote_addr zone=cfm_certs_shadow_claim:1m rate=1r/s;
    cfm_certs_shadow /x/dump.json;
--- must_die
--- error_log
"cfm_certs_shadow" directive could not add its shared memory zone



=== TEST 24: cfm_certs_lookup_v1 (phase 3a, LuaJIT FFI) answers as set_cert: exact, normalised, wildcard, miss, a short buffer, a long name; without the PEMs (opts 2, 3b: an 11-byte buffer is enough); opts 1|2 and an unknown bit are bad arguments
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            assert(ffi.sizeof("cfm_certs_answer_v1_t") == 32)
            ngx.sleep(2.5)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            local function ask(sni, opts, cap)
                local rc = ffi.C.cfm_certs_lookup_v1(sni, #sni, buf, cap or 4096, opts, out)
                local v, n = tonumber(out.version_len), tonumber(out.name_len)
                local c, k = tonumber(out.cert_len), tonumber(out.key_len)
                if rc < 0 then
                    return string.format("rc=%d v=%d n=%d c=%d k=%d", rc, v, n, c, k)
                end
                local s = ffi.string(buf, v + n + c + k)
                return string.format("rc=%d gen=%d ver=%s kind=%d name=%s cert=%s key=%s flags=%d", rc,
                    tonumber(out.generation), s:sub(1, v), tonumber(out.kind),
                    s:sub(v + 1, v + n),
                    (s:sub(v + n + 1, v + n + c):match("\n(%w+)\n") or "-"),
                    (s:sub(v + n + c + 1):match("\n(%w+)\n") or "-"),
                    tonumber(out.flags))
            end
            ngx.say(ask("a.example", 0))
            ngx.say(ask("a.example", 1))
            ngx.say(ask(" WWW.A.example. ", 1))
            ngx.say(ask("x.b.example", 1))
            ngx.say(ask("b.example", 1))
            ngx.say(ask("nope.example", 1))
            ngx.say(ask("a.example", 1, 4))
            ngx.say(ask(string.rep("a", 250) .. ".b.example", 1))
            ngx.say(ask("", 1))
            ngx.say(ask("a.example", 2))
            ngx.say(ask("x.b.example", 2, 11))
            ngx.say(ask("a.example", 3))
            ngx.say(ask("a.example", 4))
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP"
--- response_body
rc=1 gen=1 ver=v1 kind=1 name=a.example cert=A key=- flags=0
rc=1 gen=1 ver=v1 kind=1 name=a.example cert=A key=A flags=0
rc=1 gen=1 ver=v1 kind=1 name=www.a.example cert=A key=A flags=0
rc=1 gen=1 ver=v1 kind=2 name=b.example cert=B key=B flags=0
rc=0 gen=1 ver=v1 kind=0 name= cert=- key=- flags=0
rc=0 gen=1 ver=v1 kind=0 name= cert=- key=- flags=0
rc=-4 v=2 n=9 c=56 k=56
rc=0 gen=1 ver=v1 kind=0 name= cert=- key=- flags=0
rc=0 gen=1 ver=v1 kind=0 name= cert=- key=- flags=0
rc=1 gen=1 ver=v1 kind=1 name=a.example cert=- key=- flags=0
rc=1 gen=1 ver=v1 kind=2 name=b.example cert=- key=- flags=0
rc=-6 v=0 n=0 c=0 k=0
rc=-6 v=0 n=0 c=0 k=0
--- timeout: 10
--- no_error_log
[error]



=== TEST 25: cfm_certs_lookup_v1 without the directive: not configured (the symbol is always there; the Lua then answers alone); bad arguments
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 64)
            ngx.say(ffi.C.cfm_certs_lookup_v1("a.example", 9, buf, 64, 1, out))
            ngx.say(ffi.C.cfm_certs_lookup_v1("a.example", 9, buf, 64, 1, nil))
            ngx.say(ffi.C.cfm_certs_lookup_v1(nil, 9, buf, 64, 1, out))
            ngx.say(ffi.C.cfm_certs_lookup_v1("a.example", 9, nil, 64, 1, out))
        }
    }
--- response_body
-1
-6
-6
-6
--- no_error_log
[error]



=== TEST 26: cfm_certs_lookup_v1 before anything is loaded: empty (the file is not there)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/none.json interval=1s;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 64)
            ngx.say(ffi.C.cfm_certs_lookup_v1("a.example", 9, buf, 64, 1, out))
        }
    }
--- response_body
-3
--- no_error_log
[error]



=== TEST 27: cfm_certs_lookup_v1 says a merged blob (an incomplete dump merged into what is loaded: MERGED|INCOMPLETE): the Lua's own store may differ then
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local fs = require("cfm_test_fs")
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            put([=[{"version":"v3","complete":false,"exact":[' . ::entry("host", "c.example", "C") . '],"wild":[]}]=])
            ngx.sleep(2.5)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            for _, sni in ipairs({"a.example", "c.example"}) do
                local rc = ffi.C.cfm_certs_lookup_v1(sni, #sni, buf, 4096, 0, out)
                ngx.say(sni, " rc=", rc, " gen=", tonumber(out.generation), " flags=", tonumber(out.flags))
            end
        }
    }'
--- response_body
a.example rc=1 gen=2 flags=3
c.example rc=1 gen=2 flags=3
--- timeout: 10
--- no_error_log
[error]



=== TEST 28: cfm_certs_lookup_v1 flags an incomplete dump that REPLACED (the first load: INCOMPLETE without MERGED) and a dump with a refused pair (PARTIAL)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local fs = require("cfm_test_fs")
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            local function ask(sni)
                local rc = ffi.C.cfm_certs_lookup_v1(sni, #sni, buf, 4096, 0, out)
                ngx.say(sni, " rc=", rc, " flags=", tonumber(out.flags))
            end
            -- the first load, of an incomplete dump: it replaces (nothing to
            -- merge into), and says INCOMPLETE
            put([=[{"version":"v1","complete":false,"exact":[' . ::entry("host", "a.example", "A") . '],"wild":[]}]=])
            ngx.sleep(2.5)
            ask("a.example")
            -- a complete dump with a pair the shape check refuses: PARTIAL
            put([=[{"version":"v2","complete":true,"exact":[' . ::entry("host", "a.example", "A") . ',{"host":"bad.example","cert_pem":"X","key_pem":"Y"}],"wild":[]}]=])
            ngx.sleep(2.5)
            ask("a.example")
            -- a complete, clean dump: nothing
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            ask("a.example")
        }
    }'
--- response_body
a.example rc=1 flags=2
a.example rc=1 flags=4
a.example rc=1 flags=0
--- timeout: 12
--- no_error_log
[error]



=== TEST 29: a directory others can write, or not owned by root or owner=, is refused (a renamed-in replay), and the file loads once the operator fixes it (no change to the file)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html"
            local path = dir .. "/dump.json"
            -- every step keeps the directory failing until the last: a tick
            -- may fall between any two calls
            -- group-writable (the snapshot directory before CFM #2123)
            assert(fs.chmod(dir, 504) == 0)
            local f = assert(io.open(path, "w"))
            f:write([=[' . $::DUMP . ']=])
            f:close()
            assert(fs.chmod(path, 420) == 0)
            ngx.sleep(2.5)
            -- world-writable (0757)
            assert(fs.chmod(dir, 495) == 0)
            ngx.sleep(2.5)
            -- not owned by root or owner= (chown first: 65534 0757, then 0755)
            assert(fs.chown(dir, 65534, 0) == 0)
            assert(fs.chmod(dir, 493) == 0)
            ngx.sleep(2.5)
            -- fixed: the file loads, though it never changed
            assert(fs.chown(dir, 0, 0) == 0)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 12
--- wait: 3
--- error_log eval
[qr/cannot read \S+: its directory has mode 770: writable by others than its owner/,
 qr/cannot read \S+: its directory has mode 757: writable by others than its owner/,
 qr/cannot read \S+: its directory is owned by uid 65534, not root or uid 0/,
 qr/loaded ver=v1 complete=1 mode=replace exact=2 wild=1/]



=== TEST 30: the 3b switch: cfm_certs_serve_v1 says serve=on, 0 when off or absent; every worker logs it at start
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s serve=on;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, "int cfm_certs_serve_v1(void);")
            ngx.say("serve=", ffi.C.cfm_certs_serve_v1())
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP"
--- response_body
serve=1
--- error_log
serve=on: the Lua may serve from it
--- no_error_log
[error]



=== TEST 31: the 3b switch off (serve=off, as when absent): 0
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s serve=off;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, "int cfm_certs_serve_v1(void);")
            ngx.say("serve=", ffi.C.cfm_certs_serve_v1())
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP"
--- response_body
serve=0
--- error_log
(shadow: serves nothing)
--- no_error_log
serve=on



=== TEST 32: without the directive cfm_certs_serve_v1 answers 0 (the symbol is always there)
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, "int cfm_certs_serve_v1(void);")
            ngx.say("serve=", ffi.C.cfm_certs_serve_v1())
        }
    }
--- response_body
serve=0
--- no_error_log
[error]



=== TEST 33: the directive refuses another value of serve=
--- http_config
    cfm_certs_shadow /x/dump.json serve=yes;
--- must_die
--- error_log
has an unknown parameter



=== TEST 34: the trusted generation answers as the full check: many lookups over two generations give the same answers each time (the first lookup of a generation checks it in full, the rest trust it)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local fs = require("cfm_test_fs")
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            local function run(snis)
                local seen = {}
                for i = 1, 200 do
                    for _, sni in ipairs(snis) do
                        local rc = ffi.C.cfm_certs_lookup_v1(sni, #sni, buf, 4096, 1, out)
                        local a = rc .. "/" .. tonumber(out.generation) .. "/" .. tonumber(out.kind)
                            .. "/" .. ffi.string(buf, out.version_len + out.name_len + out.cert_len + out.key_len)
                        seen[sni] = seen[sni] or a
                        if seen[sni] ~= a then return "differs at " .. i .. " for " .. sni end
                    end
                end
                local r = {}
                for _, sni in ipairs(snis) do r[#r + 1] = sni .. "=" .. seen[sni]:match("^([^/]*/[^/]*/[^/]*)") end
                return table.concat(r, " ")
            end
            local snis = { "a.example", "www.a.example", "x.b.example", "c.example", "nope.example" }
            put([=[' . $::DUMP . ']=])
            ngx.sleep(2.5)
            ngx.say(run(snis))
            put([=[' . $::DUMP2 . ']=])
            ngx.sleep(2.5)
            ngx.say(run(snis))
        }
    }'
--- response_body
a.example=1/1/1 www.a.example=1/1/1 x.b.example=1/1/2 c.example=0/1/0 nope.example=0/1/0
a.example=1/2/1 www.a.example=1/2/1 x.b.example=1/2/2 c.example=1/2/1 nope.example=0/2/0
--- timeout: 12
--- no_error_log
[error]



=== TEST 35: 3c step 2: the daemon's blob for this JSON, the same bytes as its own encoding: blob=same, nothing loaded from it
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-parity-1 complete=1 mode=replace exact=13 wild=3 ok=19 fail=6 pairs=9 bytes=\d+ gen=1 ms=\d+ reason=file blob=same blob_ms=\d+/
--- no_error_log
[error]
not compared



=== TEST 36: 3c step 2: no manifest (an older daemon): blob=none, quietly
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-parity-1 .* blob=none blob_ms=\d+/
--- no_error_log
[error]
not compared



=== TEST 37: 3c step 2: a manifest that names another JSON (left by an older write, or a downgrade): blob=unbound
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(json => $::PJSON . " "), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-parity-1 .* blob=unbound blob_ms=\d+/
--- no_error_log
[error]
not compared



=== TEST 38: 3c step 2: bound, dump.blob not the manifest's and older than it (a blob that stays wrong, not a write in progress): blob=mismatch, at error
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(blob => $::PBLOB . "x"), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/loaded ver=v-blob-parity-1 .* blob=mismatch blob_ms=\d+/,
 qr/\[error\] .*the daemon's blob \(mismatch\): a blob of another size or sha256, older than its unchanged manifest/]
--- no_error_log
not compared



=== TEST 39: 3c step 2: a blob the manifest names that is not this JSON's encoding (a PEM byte changed) and a count that differs: blob=differs, at error
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
my $b = $::PBLOB;
$b =~ s/-----BEGIN CERTIFICATE-----\nA\n/-----BEGIN CERTIFICATE-----\nZ\n/ or die "no A";
::files("dump.blob" => $b, "dump.manifest" => ::manifest(blob => $b, ok => 18), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/loaded ver=v-blob-parity-1 .* blob=differs blob_ms=\d+/,
 qr/\[error\] .*ver=v-blob-parity-1 the daemon's blob differs from this file's: bytes,ok(?![,\w])/]



=== TEST 40: 3c step 2: bound, and the daemon made no blob (past the reader's limits): blob=noblob
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.manifest" => ::manifest(noblob => 1), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-parity-1 .* blob=noblob blob_ms=\d+/
--- no_error_log
[error]
not compared



=== TEST 41: 3c step 2: a manifest not in its format, then a blob the edge's trust checks refuse (group-writable): blob=bad, said why, the JSON loaded as before
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.manifest" => "cfm-certs-manifest 1\nversion v1\n", "dump.json" => $::PJSON,
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(json => $::PJSON2), "s.json" => $::PJSON2)
--- config eval
::ren_loc([["s.blob", "dump.blob", 436], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 2
--- error_log eval
[qr/the daemon's blob not compared: manifest: not in its format/,
 qr/loaded ver=v-blob-parity-1 .* blob=bad blob_ms=\d+/,
 qr/ver=v-blob-parity-2 the daemon's blob not compared: blob: owned by uid 0 mode 664, not uid 0 and writable by its owner only/,
 qr/loaded ver=v-blob-parity-2 .* blob=bad blob_ms=\d+/]
--- no_error_log
[error]



=== TEST 42: 3c step 2: an incomplete dump is compared BEFORE its merge (the daemon's blob is the dump alone): mode=merge, blob=same
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
my $inc = $::PJSON =~ s/"complete": true/"complete": false/r;
::files("dump.json" => $::DUMP,
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(json => $inc, complete => 0), "s.json" => $inc)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 2
--- error_log eval
[qr/loaded ver=v1 complete=1 mode=replace .* blob=none/,
 qr/loaded ver=v-blob-parity-1 complete=0 mode=merge exact=15 wild=4 ok=19 fail=6 .* blob=same blob_ms=\d+/]
--- no_error_log
[error]
not compared



=== TEST 43: 3c step 2: the same bytes, a manifest count that is not this read's: blob=differs (fail)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(fail => 5), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/loaded ver=v-blob-parity-1 .* blob=differs blob_ms=\d+/,
 qr/\[error\] .*the daemon's blob differs from this file's: fail(?![,\w])/]



=== TEST 44: 3c step 2: the blob not at the manifest's version: blob=differs, at error
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(version => "v-other"), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/loaded ver=v-blob-parity-1 .* blob=differs blob_ms=\d+/,
 qr/\[error\] .*the daemon's blob \(differs\): the blob is not at the manifest's version/]



=== TEST 45: 3c step 2: dump.blob a symlink: never followed, blob=bad
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("real.blob" => $::PBLOB, "dump.manifest" => ::manifest(), "s.json" => $::PJSON)
--- config eval
'location = /put {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            assert(fs.symlink("real.blob", dir .. "dump.blob") == 0)
            assert(os.rename(dir .. "s.json", dir .. "dump.json"))
            ngx.say("put")
        }
    }'
--- request
GET /put
--- response_body
put
--- wait: 2
--- error_log eval
[qr/the daemon's blob not compared: blob: a symlink, not followed/,
 qr/loaded ver=v-blob-parity-1 .* blob=bad blob_ms=\d+/]
--- no_error_log
[error]



=== TEST 46: 3c step 2: a JSON this reader refuses, with a bound manifest naming a blob: said at error (step 3 must never load it unseen)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(json => "{"), "dump.json" => "{")
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/refused \S+dump.json: syntax error/,
 qr/\[error\] .*the daemon's manifest is bound to the refused \S+dump.json and names a blob \(blob=differs\)/]
--- no_error_log
loaded ver=



=== TEST 47: 3c step 2: bound, dump.blob not the manifest's but newer than it (the daemon's next write: blob first): blob=replaced, quietly
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("s.manifest" => ::manifest(blob => $::PBLOB . "x"), "s.blob" => $::PBLOB, "s.json" => $::PJSON)
--- config eval
'location = /put {
        content_by_lua_block {
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function ren(from, to)
                assert(fs.chmod(dir .. from, 420) == 0)
                assert(os.rename(dir .. from, dir .. to))
            end
            ren("s.manifest", "dump.manifest")
            ngx.sleep(0.05)
            -- a rename sets the blob ctime: newer than the manifest
            ren("s.blob", "dump.blob")
            ren("s.json", "dump.json")
            ngx.say("put")
        }
    }'
--- request
GET /put
--- response_body
put
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-parity-1 .* blob=replaced blob_ms=\d+/
--- no_error_log
[error]
not compared



=== TEST 48: 3c step 2: a dump with no usable entry keeps what is loaded, and says its blob word
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
my $zero = '{"version":"v0","complete":true,"exact":[{"host":"","cert_pem":"x","key_pem":"y"}],"wild":[]}';
::files("dump.json" => $::DUMP,
        "s.manifest" => ::manifest(json => $zero, version => "v0", ok => 0, fail => 1, noblob => 1), "s.json" => $zero)
--- config eval
::ren_loc([["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 2
--- error_log eval
[qr/loaded ver=v1 complete=1 mode=replace .* blob=none/,
 qr/ver=v0 holds no usable entry \(fail=1\): kept what is loaded \(blob=noblob\)/]
--- no_error_log
[error]



=== TEST 49: 3c step 2: a JSON this reader refuses, with a bound manifest that names no blob: only the refusal (nothing step 3 could load)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.manifest" => ::manifest(json => "{", noblob => 1), "dump.json" => "{")
--- response_body
ok
--- wait: 2
--- error_log eval
qr/refused \S+dump.json: syntax error/
--- no_error_log
bound to the refused
loaded ver=



=== TEST 50: 3c step 3: blob=on loads the daemon's bound blob in place of the parse, and every worker's check passes on it
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 3
--- error_log eval
[qr/watching \S+ every 1000ms \(shadow: serves nothing; blob=on: loads take the daemon's bound blob\)/,
 qr/loaded ver=v-blob-parity-1 complete=1 mode=replace exact=13 wild=3 ok=19 fail=6 pairs=9 bytes=\d+ gen=1 ms=\d+ reason=file blob=used blob_ms=\d+ kept=0 parse_ms=-$/m,
 qr/worker 0 checked gen=1 ver=v-blob-parity-1 exact=13 wild=3 pairs=9 bad=0/,
 qr/worker 1 checked gen=1 ver=v-blob-parity-1 exact=13 wild=3 pairs=9 bad=0/]
--- no_error_log
[error]
not used
not compared



=== TEST 51: 3c step 3: blob=on without a manifest (an older CFM): the file is parsed as before, and said
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/loaded ver=v-blob-parity-1 complete=1 mode=replace exact=13 wild=3 .* blob=none blob_ms=\d+/,
 qr/\[warn\] .*blob=on, but no dump.manifest next to \S+dump.json \(a CFM without the writer\): the file is parsed/]
--- no_error_log
[error]
not used



=== TEST 52: 3c step 3: blob=on with a manifest bound to another file: parsed, quietly (the compare says unbound)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(json => $::PJSON . " "), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-parity-1 .* blob=unbound blob_ms=\d+/
--- no_error_log
[error]
not used



=== TEST 53: 3c step 3: blob=on and a blob that is not the manifest's: not used, said; the file is parsed and the compare says mismatch
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.blob" => $::PBLOB, "dump.manifest" => ::manifest(blob => $::PBLOB . "x"), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/\[warn\] .*ver=v-blob-parity-1 blob=on: the daemon's blob not used \(mismatch: a blob of another size or sha256, older than its unchanged manifest\): the file is parsed/,
 qr/loaded ver=v-blob-parity-1 complete=1 mode=replace exact=13 wild=3 .* blob=mismatch blob_ms=\d+/]



=== TEST 54: 3c step 3: blob=on and an incomplete dump: the daemon's blob merged into what is loaded, as the parse would
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
my $inc = $::PJSON =~ s/"complete": true/"complete": false/r;
::files("dump.json" => $::DUMP,
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(json => $inc, complete => 0), "s.json" => $inc)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/loaded ver=v1 complete=1 mode=replace .* blob=none/,
 qr/loaded ver=v-blob-parity-1 complete=0 mode=merge exact=15 wild=4 ok=19 fail=6 .* blob=used blob_ms=\d+/,
 qr/checked gen=2 ver=v-blob-parity-1 exact=15 wild=4 pairs=\d+ bad=0/]
--- no_error_log
[error]
not used



=== TEST 55: 3c step 3: the directive refuses a blob= it does not know
--- http_config
    cfm_certs_shadow /x/dump.json blob=yes;
--- must_die
--- error_log
"cfm_certs_shadow" directive has an unknown parameter



=== TEST 56: 3c step 3: blob=on and a manifest with no blob (past the reader's limits): parsed, said at warn
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.manifest" => ::manifest(noblob => 1), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/blob=on: the daemon's blob not used \(the daemon made no blob for this file\): the file is parsed/,
 qr/loaded ver=v-blob-parity-1 .* blob=noblob blob_ms=\d+/]
--- no_error_log
[error]



=== TEST 57: 3c step 3: blob=on and a blob whose name table is out of order (it does not open): never published, parsed instead
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
# swap two exact names' bytes of equal length so the table is out of order
# but every range stays in bounds (open checks the sort: if it refuses, the
# case is "does not open"; either way the blob must not be used)
my $b = $::PBLOB;
$b =~ s/ec\.test/xc.test/ or die "no ec.test";
::files("dump.blob" => $b, "dump.manifest" => ::manifest(blob => $b), "dump.json" => $::PJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/blob=on: the daemon's blob not used \(/,
 qr/loaded ver=v-blob-parity-1 complete=1 mode=replace exact=13 wild=3 .* blob=differs blob_ms=\d+/]
--- no_error_log
blob=used



=== TEST 58: 3c step 3: in a merge, the daemon's blob wins a name both hold, as the parse's merge does (pairs=9: the older pair is gone)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
my $old = '{"version":"v0","complete":true,"exact":[' . ::entry("host", "example.com", "OLDPAIR") . '],"wild":[]}';
my $inc = $::PJSON =~ s/"complete": true/"complete": false/r;
::files("dump.json" => $old,
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(json => $inc, complete => 0), "s.json" => $inc)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/loaded ver=v0 complete=1 mode=replace exact=1 wild=0 ok=1 fail=0 pairs=1 /,
 qr/loaded ver=v-blob-parity-1 complete=0 mode=merge exact=13 wild=3 ok=19 fail=6 pairs=9 .* blob=used/]
--- no_error_log
[error]



=== TEST 59: 3c step 3: the same merge with blob off (the parse) publishes the same zone
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
my $old = '{"version":"v0","complete":true,"exact":[' . ::entry("host", "example.com", "OLDPAIR") . '],"wild":[]}';
my $inc = $::PJSON =~ s/"complete": true/"complete": false/r;
::files("dump.json" => $old,
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(json => $inc, complete => 0), "s.json" => $inc)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
qr/loaded ver=v-blob-parity-1 complete=0 mode=merge exact=13 wild=3 ok=19 fail=6 pairs=9 .* blob=same/
--- no_error_log
[error]



=== TEST 60: the shrink guard: a complete dump under two thirds of the last one taken is merged, not replacing (the Lua's merge_shrink)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => $::DUMP2, "s.json" => $::SMALL)
--- config eval
::ren_loc([["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/loaded ver=v2 complete=1 mode=replace exact=3 wild=1 /,
 qr/\[warn\] .*ver=v4 holds 1 names, the last taken 4: merged, not replaced \(held 0s; taken if it lasts 3600s\)/,
 qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 ok=1 fail=0 pairs=3 .* reason=file/,
 qr/checked gen=2 ver=v4 exact=3 wild=1 pairs=3 bad=0/]
--- no_error_log
[error]
mode=replace exact=1



=== TEST 61: the shrink guard: a shrink that lasts shrink_hold= is taken (the file is read again, then replaces)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s shrink_hold=2s;
--- user_files eval
::files("dump.json" => $::DUMP2, "s.json" => $::SMALL)
--- config eval
::ren_loc([["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 8
--- wait: 5
--- error_log eval
[qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 /,
 qr/the shrink has lasted \d+s \(shrink_hold=2s\): \S+ is read again, to be taken/,
 qr/ver=v4 holds 1 names, the last taken 4: the shrink has lasted \d+s \(shrink_hold=2s\): taken/,
 qr/loaded ver=v4 complete=1 mode=replace exact=1 wild=0 ok=1 fail=0 pairs=1 .* reason=file/]
--- no_error_log
[error]



=== TEST 62: the shrink guard: a dump back to its size ends the hold (replaces), and a new shrink starts a new one
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => $::DUMP2, "s1.json" => $::SMALL, "s2.json" => ($::DUMP2 =~ s/"v2"/"v5"/r),
        "s3.json" => ($::SMALL =~ s/"v4"/"v6"/r))
--- config eval
::ren_loc([["s1.json", "dump.json", 420]], [["s2.json", "dump.json", 420]], [["s3.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 10
--- wait: 3
--- error_log eval
[qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 /,
 qr/loaded ver=v5 complete=1 mode=replace exact=3 wild=1 /,
 qr/ver=v6 holds 1 names, the last taken 4: merged, not replaced \(held 0s;/,
 qr/loaded ver=v6 complete=1 mode=merge_shrink exact=3 wild=1 /]
--- no_error_log
[error]



=== TEST 63: the shrink guard: a reload during a hold keeps it, neither ended nor restarted (merged again, held counted from the first sighting, reason=reload)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP2 . ']=])
            ngx.sleep(2.5)
            put([=[' . $::SMALL . ']=])
            ngx.sleep(2.5)
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 12
--- wait: 1
--- error_log eval
[qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 [^\n]* reason=file/,
 qr/reconfiguring/,
 qr/ver=v4 holds 1 names, the last taken 4: merged, not replaced \(held [1-9]\d*s;/,
 qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 [^\n]* reason=reload/]
--- no_error_log
[error]
mode=replace exact=1



=== TEST 64: the shrink guard: under three names before, no guard (the Lua's SHRINK_GUARD_MIN): the dump replaces
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => '{"version":"v0","complete":true,"exact":[' . ::entry("host", "a.example", "A") . ","
          . ::entry("host", "c.example", "C") . '],"wild":[]}',
        "s.json" => $::SMALL)
--- config eval
::ren_loc([["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/loaded ver=v0 complete=1 mode=replace exact=2 wild=0 /,
 qr/loaded ver=v4 complete=1 mode=replace exact=1 wild=0 /]
--- no_error_log
[error]
merge_shrink
merged, not replaced



=== TEST 65: the shrink guard with blob=on: the daemon's blob of a shrunk dump is merged into what is loaded (blob=used)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.json" => ::big(30, "vbig"),
        "s.blob" => $::CBLOB, "s.manifest" => ::cmanifest(), "s.json" => $::CJSON)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/loaded ver=vbig complete=1 mode=replace exact=30 wild=0 .* blob=none/,
 qr/ver=v-blob-clean-1 holds 14 names, the last taken 30: merged, not replaced/,
 qr/loaded ver=v-blob-clean-1 complete=1 mode=merge_shrink exact=42 wild=2 ok=14 fail=0 .* blob=used blob_ms=\d+/,
 qr/checked gen=2 ver=v-blob-clean-1 exact=42 wild=2 pairs=\d+ bad=0/]
--- no_error_log
[error]
not used



=== TEST 66: the shrink guard with blob off: the daemon's blob is compared with the dump before the merge (blob=same, not differs)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => ::big(30, "vbig"),
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(), "s.json" => $::PJSON)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
qr/loaded ver=v-blob-parity-1 complete=1 mode=merge_shrink exact=43 wild=3 ok=19 fail=6 .* blob=same blob_ms=\d+/
--- no_error_log
[error]
blob=differs



=== TEST 67: the directive refuses a shrink_hold= out of its bounds (1s to 1d)
--- http_config
    cfm_certs_shadow /x/dump.json shrink_hold=2d;
--- must_die
--- error_log
"cfm_certs_shadow" directive has an invalid shrink_hold= (1s to 1d)



=== TEST 68: the directive refuses shrink_hold=0 (the lower bound)
--- http_config
    cfm_certs_shadow /x/dump.json shrink_hold=0;
--- must_die
--- error_log
"cfm_certs_shadow" directive has an invalid shrink_hold= (1s to 1d)



=== TEST 69: the shrink guard: cfm_certs_lookup_v1 flags a merge_shrink generation MERGED, not INCOMPLETE (3b's Lua then serves its own store), and a name the dump dropped still answers
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local fs = require("cfm_test_fs")
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP2 . ']=])
            ngx.sleep(2.5)
            put([=[' . $::SMALL . ']=])
            ngx.sleep(2.5)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            for _, sni in ipairs({"a.example", "c.example"}) do
                local rc = ffi.C.cfm_certs_lookup_v1(sni, #sni, buf, 4096, 0, out)
                ngx.say(sni, " rc=", rc, " gen=", tonumber(out.generation), " flags=", tonumber(out.flags),
                    " cert=", ffi.string(buf + out.version_len + out.name_len, out.cert_len):match("\\n(%w+)\\n"))
            end
        }
    }'
--- response_body
a.example rc=1 gen=2 flags=1 cert=A
c.example rc=1 gen=2 flags=1 cert=C2
--- timeout: 10
--- no_error_log
[error]



=== TEST 70: the shrink guard: an incomplete dump that is not a shrink itself ends the hold (as the Lua resets its timer), so the next shrink starts a new one instead of being taken
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s shrink_hold=3s;
--- user_files eval
::files("dump.json" => $::DUMP2, "s1.json" => $::SMALL,
        "s2.json" => ($::DUMP =~ s/"v1","complete":true/"v7","complete":false/r),
        "x.txt" => "x", "s3.json" => ($::SMALL =~ s/"v4"/"v8"/r))
--- config eval
::ren_loc([["s1.json", "dump.json", 420]], [["s2.json", "dump.json", 420]], [["x.txt", "y.txt", 420]],
          [["s3.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 12
--- wait: 2
--- error_log eval
[qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 /,
 qr/loaded ver=v7 complete=0 mode=merge /,
 qr/ver=v8 holds 1 names, the last taken 4: merged, not replaced \(held 0s;/,
 qr/loaded ver=v8 complete=1 mode=merge_shrink /]
--- no_error_log
[error]



=== TEST 71: the shrink guard: the baseline is the last dump taken, not the merged store (30 taken, 16 held, then 25 replaces: not a shrink against 30)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => ::big(30, "vbig"), "s1.json" => $::PJSON, "s2.json" => ::big(25, "vmid"))
--- config eval
::ren_loc([["s1.json", "dump.json", 420]], [["s2.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 8
--- wait: 3
--- error_log eval
[qr/loaded ver=v-blob-parity-1 complete=1 mode=merge_shrink exact=43 wild=3 /,
 qr/loaded ver=vmid complete=1 mode=replace exact=25 wild=0 /]
--- no_error_log
[error]
ver=vmid holds



=== TEST 72: the shrink guard: a reload during a hold with an incomplete file merges it, so the held names stay (without a hold it replaces: TEST 20/21)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=5s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            -- DUMP2 is there from the start (user_files), loaded at the first
            -- ticks; then the shrunk dump, loaded at the next (5 s later)
            ngx.sleep(1.8)
            put([=[' . $::SMALL . ']=])
            ngx.sleep(5.5)
            -- an incomplete dump of one name, then a reload before any tick
            -- reads it
            put([=[{"version":"v9","complete":false,"exact":[' . ::entry("host", "d.example", "D") . '],"wild":[]}]=])
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- user_files eval
">>> dump.json\n$::DUMP2"
--- response_body
ok
--- timeout: 15
--- wait: 1
--- error_log eval
[qr/loaded ver=v4 complete=1 mode=merge_shrink exact=3 wild=1 /,
 qr/loaded ver=v9 complete=0 mode=merge exact=4 wild=1 [^\n]* reason=reload/]
--- no_error_log
[error]
mode=replace exact=1



=== TEST 73: keep_old (the Lua's): a name whose entry is refused keeps its current pair, the lookup answers it (PARTIAL: a shape refusal), the dump's other names as it says
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local fs = require("cfm_test_fs")
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP2 . ']=])
            ngx.sleep(2.5)
            put([=[' . $::KEEP . ']=])
            ngx.sleep(2.5)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            for _, sni in ipairs({"a.example", "www.a.example", "c.example"}) do
                local rc = ffi.C.cfm_certs_lookup_v1(sni, #sni, buf, 4096, 0, out)
                ngx.say(sni, " rc=", rc, " flags=", tonumber(out.flags),
                    " cert=", ffi.string(buf + out.version_len + out.name_len, out.cert_len):match("\n(%w+)\n"))
            end
        }
    }'
--- response_body
a.example rc=1 flags=4 cert=A
www.a.example rc=1 flags=4 cert=A2
c.example rc=1 flags=4 cert=C
--- timeout: 10
--- error_log eval
[qr/\[warn\] .*ver=v10 fail=2: 1 names keep their current pair \(keep_old\): a\.example$/m,
 qr/loaded ver=v10 complete=1 mode=replace exact=3 wild=1 ok=3 fail=2 /]
--- no_error_log
[error]



=== TEST 74: keep_old: a refused name with no current pair keeps nothing (no keep line)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- user_files eval
::files("dump.json" => $::DUMP2,
        "s.json" => '{"version":"v11","complete":true,"exact":[' . join(",", ::entry("host", "a.example", "A"),
          ::entry("host", "WWW.a.example.", "A"), ::entry("host", "c.example", "C"),
          '{"host":"d.example","cert_pem":"x","key_pem":"y"}') . '],"wild":[' . ::entry("suffix", "b.example", "B") . ']}')
--- config eval
::ren_loc([["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
qr/loaded ver=v11 complete=1 mode=replace exact=3 wild=1 ok=4 fail=1 /
--- no_error_log
[error]
keep their current pair



=== TEST 75: keep_old with blob=on: a complete dump with refused entries over a loaded store is parsed (the blob does not name them); the daemon's blob is compared with the dump alone, before the keep (blob=same)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on;
--- user_files eval
::files("dump.json" => '{"version":"v0","complete":true,"exact":[' . ::entry("host", "nokey.test", "OLDK") . '],"wild":[]}',
        "s.blob" => $::PBLOB, "s.manifest" => ::manifest(), "s.json" => $::PJSON)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/\[warn\] .*ver=v-blob-parity-1 blob=on: the daemon's blob not used \(the dump has refused entries \(fail=6\): parsed, so that their names keep their current pairs\): the file is parsed/,
 qr/ver=v-blob-parity-1 fail=6: 1 names keep their current pair \(keep_old\): nokey\.test$/m,
 qr/loaded ver=v-blob-parity-1 complete=1 mode=replace exact=14 wild=3 ok=19 fail=6 .* blob=same blob_ms=\d+/]
--- no_error_log
[error]
blob=used



=== TEST 76: keep_old across a reload: a kept pair makes the store not the file's alone (kept_any), so the reload re-reads it (reason=reload) and keeps the pair again
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config eval
'location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            local function put(body)
                local f = assert(io.open(dir .. "dump.json.tmp", "w"))
                f:write(body)
                f:close()
                assert(fs.chmod(dir .. "dump.json.tmp", 420) == 0)
                assert(os.rename(dir .. "dump.json.tmp", dir .. "dump.json"))
            end
            put([=[' . $::DUMP2 . ']=])
            ngx.sleep(2.5)
            put([=[' . $::KEEP . ']=])
            ngx.sleep(2.5)
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }'
--- response_body
ok
--- timeout: 12
--- wait: 1
--- grep_error_log eval
qr/names keep their current pair \(keep_old\): \S+|loaded ver=v10 [^\n]* reason=\w+/
--- grep_error_log_out eval
qr/\Anames keep their current pair \(keep_old\): a\.example\nloaded ver=v10 [^\n]* reason=file\nnames keep their current pair \(keep_old\): a\.example\nloaded ver=v10 [^\n]* reason=reload\n\z/
--- no_error_log
[error]



=== TEST 77: parse=on: a pair OpenSSL does not parse is refused (as the Lua's store_pair), a real one loads
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s parse=on;
--- user_files eval
::files("dump.json" => '{"version":"v20","complete":true,"exact":[' . ::rentry("a.example", $::RKEY) . ","
          . ::entry("host", "b.example", "B") . '],"wild":[]}')
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/watching \S+ every 1000ms \(shadow: serves nothing; parse=on: every pair is parsed \(OpenSSL\) at load\)/,
 qr/\[warn\] .*ver=v20 parse=on: 1 entries refused, their pair does not parse \(as the Lua's store_pair\); 1 names have no other entry: b\.example$/m,
 qr/loaded ver=v20 complete=1 mode=replace exact=1 wild=0 ok=1 fail=1 .* kept=0 parse_ms=\d+$/m]
--- no_error_log
[error]



=== TEST 78: parse=on: an encrypted key is refused and its name keeps its current pair (keep_old); the lookup answers the old, unencrypted key, with no flag (the Lua refuses that name itself)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s parse=on;
--- user_files eval
::files("dump.json" => '{"version":"v21","complete":true,"exact":[' . ::rentry("a.example", $::RKEY) . ","
          . ::rentry("b.example", $::RKEY) . '],"wild":[]}',
        "s.json" => '{"version":"v22","complete":true,"exact":[' . ::rentry("a.example", $::RKEY) . ","
          . ::rentry("b.example", $::RENC) . '],"wild":[]}')
--- config
location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local fs = require("cfm_test_fs")
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            -- v21 is loaded at the first ticks (1 s, 1.125 s)
            ngx.sleep(1.5)
            assert(fs.chmod(dir .. "s.json", 420) == 0)
            assert(os.rename(dir .. "s.json", dir .. "dump.json"))
            ngx.sleep(2.5)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 16384)
            -- opts 1: the key too
            local rc = ffi.C.cfm_certs_lookup_v1("b.example", 9, buf, 16384, 1, out)
            local v, n, c, k = tonumber(out.version_len), tonumber(out.name_len), tonumber(out.cert_len), tonumber(out.key_len)
            local key = ffi.string(buf + v + n + c, k)
            ngx.say("b.example rc=", rc, " flags=", tonumber(out.flags), " encrypted=", key:find("ENCRYPTED", 1, true) ~= nil,
                " key=", key:find("BEGIN PRIVATE KEY", 1, true) ~= nil)
        }
    }
--- response_body
b.example rc=1 flags=0 encrypted=false key=true
--- timeout: 10
--- error_log eval
[qr/loaded ver=v21 complete=1 mode=replace exact=2 wild=0 /,
 qr/ver=v22 parse=on: 1 entries refused, their pair does not parse \(as the Lua's store_pair\); 1 names have no other entry: b\.example$/m,
 qr/ver=v22 fail=1: 1 names keep their current pair \(keep_old\): b\.example$/m,
 qr/loaded ver=v22 complete=1 mode=replace exact=2 wild=0 ok=1 fail=1 .* kept=1 parse_ms=\d+$/m]
--- no_error_log
[error]



=== TEST 79: parse=on with blob=on: a daemon's blob whose pairs do not parse is not used; the parse refuses every pair, and what is loaded stays
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on parse=on;
--- user_files eval
::files("dump.json" => '{"version":"v23","complete":true,"exact":[' . ::rentry("a.example", $::RKEY) . '],"wild":[]}',
        "s.blob" => $::CBLOB, "s.manifest" => ::cmanifest(), "s.json" => $::CJSON)
--- config eval
::ren_loc([["s.blob", "dump.blob", 420], ["s.manifest", "dump.manifest", 420], ["s.json", "dump.json", 420]])
--- request
GET /put
--- response_body
put
--- timeout: 5
--- wait: 3
--- error_log eval
[qr/loaded ver=v23 complete=1 mode=replace exact=1 wild=0 /,
 qr/ver=v-blob-clean-1 blob=on: the daemon's blob not used \(parse=on: a pair does not parse\): the file is parsed/,
 qr/ver=v-blob-clean-1 parse=on: 14 entries refused/,
 qr/ver=v-blob-clean-1 holds no usable entry \(every pair refused\): kept what is loaded \(blob=same\)/]
--- no_error_log
[error]
loaded ver=v-blob-clean-1



=== TEST 80: the directive refuses a parse= it does not know
--- http_config
    cfm_certs_shadow /x/dump.json parse=yes;
--- must_die
--- error_log
"cfm_certs_shadow" directive has an unknown parameter



=== TEST 81: parse=on: a name twice in a dump, a good pair then an encrypted key: the dump's good entry stays (as the Lua's: a later failure keeps nothing over it), nothing is kept from before
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s parse=on;
--- user_files eval
::files("dump.json" => '{"version":"v24","complete":true,"exact":[' . ::rentry("a.example", $::RKEY) . ","
          . ::rentry("a.example", $::RENC) . '],"wild":[]}')
--- config
location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            ngx.sleep(2)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 16384)
            local rc = ffi.C.cfm_certs_lookup_v1("a.example", 9, buf, 16384, 1, out)
            local v, n, c, k = tonumber(out.version_len), tonumber(out.name_len), tonumber(out.cert_len), tonumber(out.key_len)
            local key = ffi.string(buf + v + n + c, k)
            ngx.say("a.example rc=", rc, " flags=", tonumber(out.flags), " encrypted=", key:find("ENCRYPTED", 1, true) ~= nil)
        }
    }
--- response_body
a.example rc=1 flags=0 encrypted=false
--- timeout: 10
--- error_log eval
[qr/ver=v24 parse=on: 1 entries refused, their pair does not parse \(as the Lua's store_pair\); 0 names have no other entry: $/m,
 qr/loaded ver=v24 complete=1 mode=replace exact=1 wild=0 ok=1 fail=1 /]
--- no_error_log
[error]
keep their current pair



=== TEST 82: parse=on: a chain is read to its end: two good certificates pass, a good one followed by a block that does not decode is refused (as the Lua's parse_pem_cert)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s parse=on;
--- user_files eval
my $bad = "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n";
::files("dump.json" => '{"version":"v25","complete":true,"exact":['
          . qq({"host":"x.example","cert_pem":"$::RCERT$::RCERT","key_pem":"$::RKEY"},)
          . qq({"host":"y.example","cert_pem":"$::RCERT$bad","key_pem":"$::RKEY"}) . '],"wild":[]}')
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/ver=v25 parse=on: 1 entries refused, their pair does not parse \(as the Lua's store_pair\); 1 names have no other entry: y\.example$/m,
 qr/loaded ver=v25 complete=1 mode=replace exact=1 wild=0 ok=1 fail=1 /]
--- no_error_log
[error]



=== TEST 83: parse=on turned on by a reload re-reads what is loaded (the mode is part of the load): the fake pairs are refused, what is loaded stays
--- http_config
    include $TEST_NGINX_HTML_DIR/certs.conf;
--- user_files eval
::files("dump.json" => $::DUMP,
        "certs.conf" => "cfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s;\n")
--- config
location = /t {
        content_by_lua_block {
            local fs = require("cfm_test_fs")
            local dir = ngx.config.prefix() .. "html/"
            ngx.sleep(2)
            local f = assert(io.open(dir .. "certs.conf", "w"))
            f:write("cfm_certs_shadow " .. dir .. "dump.json interval=1s parse=on;\n")
            f:close()
            fs.reload()
            ngx.sleep(3)
            ngx.say("ok")
        }
    }
--- response_body
ok
--- timeout: 10
--- wait: 1
--- error_log eval
[qr/loaded ver=v1 complete=1 mode=replace exact=2 wild=1 [^\n]* reason=file [^\n]* parse_ms=-$/m,
 qr/reconfiguring/,
 qr/ver=v1 parse=on: 3 entries refused/,
 qr/ver=v1 holds no usable entry \(every pair refused\): kept what is loaded/]
--- no_error_log
[error]



=== TEST 84: parse=on: a refused entry a later good entry of the same name replaces is still counted (fail=, the warn line), as the Lua's ingest counts it
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s parse=on;
--- user_files eval
::files("dump.json" => '{"version":"v26","complete":true,"exact":[' . ::rentry("a.example", $::RENC) . ","
          . ::rentry("a.example", $::RKEY) . '],"wild":[]}')
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/ver=v26 parse=on: 1 entries refused, their pair does not parse \(as the Lua's store_pair\); 0 names have no other entry: $/m,
 qr/loaded ver=v26 complete=1 mode=replace exact=1 wild=0 ok=1 fail=1 /]
--- no_error_log
[error]



=== TEST 85: the directive takes every parameter at once (the path and seven)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json max=8m interval=1s owner=0 serve=on blob=on shrink_hold=1h parse=on;
--- user_files eval
::files("dump.json" => '{"version":"v27","complete":true,"exact":[' . ::rentry("a.example", $::RKEY) . '],"wild":[]}')
--- response_body
ok
--- wait: 2
--- error_log eval
[qr/watching \S+ every 1000ms \(serve=on: the Lua may serve from it; blob=on: loads take the daemon's bound blob; parse=on: every pair is parsed \(OpenSSL\) at load\)/,
 qr/loaded ver=v27 complete=1 mode=replace exact=1 wild=0 ok=1 fail=0 /]
--- no_error_log
[error]
[emerg]



=== TEST 86: parse=on with blob=on: a blob whose pairs all parse is used, and its loaded line says parse_ms=<ms> (the parse ran on the blob path too)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s blob=on parse=on;
--- user_files eval
::files("dump.blob" => $::RBLOB, "dump.manifest" => ::rmanifest(), "dump.json" => $::RJSON)
--- response_body
ok
--- wait: 2
--- error_log eval
qr/loaded ver=v-blob-real-1 complete=1 mode=replace exact=1 wild=0 ok=1 fail=0 [^\n]* blob=used blob_ms=\d+ kept=0 parse_ms=\d+$/m
--- no_error_log
[error]
parse_ms=-
not used



=== TEST 87: lookups while the store is published again and again (v1 and v2 by turns, either worker loading): every answer is whole and of one publish, the generation never goes back, none is BUSY, and no publish waits on a reader (the protocol's interleavings are cfm_certs tests/readers.rs's)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            pcall(ffi.cdef, [[
                typedef struct { uint64_t generation; uint32_t version_len, name_len, cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
                int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf, size_t cap, int opts, cfm_certs_answer_v1_t *out);
            ]])
            local dir = ngx.config.prefix() .. "html/"
            local fs = require("cfm_test_fs")
            local function slurp(f)
                local h = assert(io.open(dir .. f))
                local b = h:read("*a")
                h:close()
                return b
            end
            local dumps = { slurp("d1.json"), slurp("d2.json") }
            local function put(i)
                local f = assert(io.open(dir .. "next.json", "w"))
                f:write(dumps[i])
                f:close()
                -- the loader refuses a file group- or world-writable
                assert(fs.chmod(dir .. "next.json", 420) == 0)
                assert(os.rename(dir .. "next.json", dir .. "dump.json"))
            end
            put(1)
            ngx.sleep(1.5)
            local out = ffi.new("cfm_certs_answer_v1_t")
            local buf = ffi.new("unsigned char[?]", 4096)
            local n, busy, bad, last, gens = 0, 0, 0, 0, {}
            local t0 = ngx.now()
            local turn = 1
            while ngx.now() - t0 < 5 do
                for _ = 1, 200 do
                    local rc = ffi.C.cfm_certs_lookup_v1("a.example", 9, buf, 4096, 1, out)
                    n = n + 1
                    if rc == -2 then
                        busy = busy + 1
                    else
                        local v, nl = tonumber(out.version_len), tonumber(out.name_len)
                        local c, k = tonumber(out.cert_len), tonumber(out.key_len)
                        local s = ffi.string(buf, v + nl + c + k)
                        local g = tonumber(out.generation)
                        if rc ~= 1 or (s:sub(1, v) ~= "v1" and s:sub(1, v) ~= "v2")
                            or s:sub(v + 1, v + nl) ~= "a.example"
                            or s:sub(v + nl + 1, v + nl + c):match("\n(%w+)\n") ~= "A"
                            or s:sub(v + nl + c + 1):match("\n(%w+)\n") ~= "A"
                            or g < last then
                            bad = bad + 1
                        end
                        last = g
                        gens[g] = true
                    end
                end
                ngx.update_time()
                ngx.sleep(0.002)
                if ngx.now() - t0 > turn * 0.6 then
                    turn = turn + 1
                    put(turn % 2 + 1)
                end
            end
            local ng = 0
            for _ in pairs(gens) do ng = ng + 1 end
            ngx.say("busy=", busy, " bad=", bad, " many=", tostring(n > 5000),
                " generations>=3=", tostring(ng >= 3))
        }
    }
--- user_files eval
">>> dump.json\n$::DUMP\n>>> d1.json\n$::DUMP\n>>> d2.json\n$::DUMP2"
--- response_body
busy=0 bad=0 many=true generations>=3=true
--- timeout: 15
--- no_error_log
[error]
reader slot
not zeroed yet
not published:



=== TEST 88: the shrink guard with a current half that fails its checksum: the shrunk dump is taken and said, and the baseline stays (the next shrunk dump is merged against it)
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s max=1m;
--- user_files eval
::files("dump.json" => $::DUMP2, "s.json" => $::SMALL, "s2.json" => $::SMALL =~ s/"v4"/"v6"/r)
--- config eval
my $loc = ::ren_loc([["s.json", "dump.json", 420]], [["s2.json", "dump.json", 420]]);
# one byte of a certificate changed in the current half, in shared memory,
# before the first rename: the checksum then fails at the next load
my $hurt = 'ngx.sleep(1.5)
            local hits = 0
            local mem = assert(io.open("/proc/self/mem", "r+b"))
            for l in io.lines("/proc/self/maps") do
                local a, b, p = l:match("^(%x+)-(%x+) (%S+)")
                if p == "rw-s" then
                    a, b = tonumber(a, 16), tonumber(b, 16)
                    assert(mem:seek("set", a))
                    local s = mem:read(b - a) or ""
                    local m = s:find("CFMCERT1", 1, true)
                    if m then
                        local at = assert(s:find("\\nA\\n", m, true))
                        assert(mem:seek("set", a + at))
                        assert(mem:write("X"))
                        assert(mem:flush())
                        hits = hits + 1
                    end
                end
            end
            mem:close()
            assert(hits == 1, "halves found: " .. hits)
            ngx.sleep(1.5)';
$loc =~ s/ngx\.sleep\(1\.5\)/$hurt/;
$loc
--- request
GET /put
--- response_body
put
--- timeout: 12
--- wait: 3
--- error_log eval
[qr/loaded ver=v2 complete=1 mode=replace exact=3 wild=1 /,
 qr/\[error\] .*ver=v4 gen=2 replaced the store with 1 names, the last taken 4: the blob before it failed its check/,
 qr/loaded ver=v4 complete=1 mode=replace exact=1 wild=0 /,
 qr/ver=v6 holds 1 names, the last taken 4: merged, not replaced \(held 0s;/,
 qr/loaded ver=v6 complete=1 mode=merge_shrink /]
--- no_error_log
ver=v4 holds
[alert]



=== TEST 89: the same with no baseline yet (only an incomplete dump so far): the store before it stands in as the baseline
--- http_config
    cfm_certs_shadow $TEST_NGINX_HTML_DIR/dump.json interval=1s max=1m;
--- user_files eval
::files("dump.json" => $::DUMP2 =~ s/"complete":true/"complete":false/r, "s.json" => $::SMALL, "s2.json" => $::SMALL =~ s/"v4"/"v6"/r)
--- config eval
my $loc = ::ren_loc([["s.json", "dump.json", 420]], [["s2.json", "dump.json", 420]]);
# one byte of a certificate changed in the current half, in shared memory,
# before the first rename: the checksum then fails at the next load
my $hurt = 'ngx.sleep(1.5)
            local hits = 0
            local mem = assert(io.open("/proc/self/mem", "r+b"))
            for l in io.lines("/proc/self/maps") do
                local a, b, p = l:match("^(%x+)-(%x+) (%S+)")
                if p == "rw-s" then
                    a, b = tonumber(a, 16), tonumber(b, 16)
                    assert(mem:seek("set", a))
                    local s = mem:read(b - a) or ""
                    local m = s:find("CFMCERT1", 1, true)
                    if m then
                        local at = assert(s:find("\\nA\\n", m, true))
                        assert(mem:seek("set", a + at))
                        assert(mem:write("X"))
                        assert(mem:flush())
                        hits = hits + 1
                    end
                end
            end
            mem:close()
            assert(hits == 1, "halves found: " .. hits)
            ngx.sleep(1.5)';
$loc =~ s/ngx\.sleep\(1\.5\)/$hurt/;
$loc
--- request
GET /put
--- response_body
put
--- timeout: 12
--- wait: 3
--- error_log eval
[qr/loaded ver=v2 complete=0 mode=replace exact=3 wild=1 /,
 qr/\[error\] .*ver=v4 gen=2 replaced the store with 1 names, the last taken 4: the blob before it failed its check/,
 qr/loaded ver=v4 complete=1 mode=replace exact=1 wild=0 /,
 qr/ver=v6 holds 1 names, the last taken 4: merged, not replaced \(held 0s;/]
--- no_error_log
ver=v4 holds
[alert]



=== TEST 90: the worker loading the first file is killed in it: the file is loaded again, not left for good
--- http_config eval
"$::KILLED cfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s max=64m;"
--- config eval: $::PLACE_ONCE
--- user_files eval: ">>> big.json\n" . ::big(60000, "v9") . "\n>>> armed\n1"
--- dies_in_claim
--- request
GET /put
--- response_body
put
--- timeout: 20
--- wait: 8
--- error_log eval
[qr/the worker loading \S+ died in it, and nothing is loaded: tried again \(2 of 3\)/,
 qr/loaded ver=v9 complete=1 mode=replace exact=60000 /]



=== TEST 91: a file that kills every worker loading it: three times, then no more
--- http_config eval
"$::KILLED cfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s max=64m;"
--- config eval: $::PLACE_ONCE =~ s/os\.remove\(d \.\. "armed"\)//r
--- user_files eval: ">>> big.json\n" . ::big(60000, "v9") . "\n>>> armed\n1"
--- dies_in_claim
--- request
GET /put
--- response_body
put
--- timeout: 20
--- wait: 9
--- error_log
tried again (2 of 3)
tried again (3 of 3)
--- grep_error_log eval: qr/\d+ of 3|exited with code 26/
--- grep_error_log_out
exited with code 26
2 of 3
exited with code 26
3 of 3
exited with code 26
--- no_error_log
loaded ver=



=== TEST 92: the same, and the daemon re-stamps the file before it is tried again
--- http_config eval
"$::KILLED cfm_certs_shadow $ENV{TEST_NGINX_HTML_DIR}/dump.json interval=1s max=64m;"
--- config eval: $::PLACE_ONCE
--- user_files eval: ">>> big.json\n" . ::big(60000, "v9") . "\n>>> armed\n1\n>>> touch\n1"
--- dies_in_claim
--- request
GET /put
--- response_body
put
--- timeout: 20
--- wait: 8
--- error_log eval
[qr/the worker loading \S+ died in it, and nothing is loaded: tried again \(2 of 3\)/,
 qr/loaded ver=v9 complete=1 mode=replace exact=60000 /]
