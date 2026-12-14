# $cfm_h2fp (patches/nginx/0002): hand-written HTTP/2 prefaces, each with the
# exact fingerprint it must read. curl (smoke.sh) sends one preface; these
# send the cases a client could: no SETTINGS, PRIORITY frames, a PRIORITY
# frame split across reads, more settings / PRIORITY frames / pseudo-headers
# than the patch keeps, a repeated pseudo-header, and a second request on the
# same connection.
use Test::Nginx::Socket 'no_plan';

no_shuffle();
repeat_each(1);
no_long_string();

# Every case: a worker crash ([alert] ... exited on signal) or a [crit]
# fails it, not only a warning.
add_block_preprocessor(sub {
    my $block = shift;
    my $nel = $block->no_error_log;
    my @p = defined $nel ? (ref $nel ? @$nel : split /\n/, $nel) : ();
    $block->set_value("no_error_log", [(grep { length } @p), "[alert]", "[crit]"]);
});

# --- an HTTP/2 client in a few lines (h2c, prior knowledge) ---
sub frame { my ($type, $flags, $sid, $payload) = @_;
    substr(pack("N", length $payload), 1, 3) . pack("CCN", $type, $flags, $sid) . $payload }
sub settings { my @kv = @_; my $p = "";
    while (@kv) { $p .= pack("nN", shift @kv, shift @kv) } frame(4, 0, 0, $p) }
sub window { frame(8, 0, 0, pack("N", $_[0])) }
sub priority { my ($sid, $excl, $dep, $weight) = @_;
    frame(2, 0, $sid, pack("NC", ($excl << 31) | $dep, $weight - 1)) }
# HPACK: :method GET and :scheme http indexed, :path /t a literal (static
# name 4, not indexed), :authority a literal added to the dynamic table
my %H = (m => "\x82", s => "\x86", p => "\x04\x02/t", a => "\x41\x09localhost");
sub block { join "", map { $H{$_} } split //, $_[0] }
# END_STREAM | END_HEADERS, and the priority block when given
sub headers { my ($sid, $order, @prio) = @_;
    return frame(1, 0x05, $sid, block($order)) unless @prio;
    my ($excl, $dep, $weight) = @prio;
    frame(1, 0x25, $sid, pack("NC", ($excl << 31) | $dep, $weight - 1) . block($order)) }
sub preface { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" }

# Logged at the server level: a request nginx refuses before it picks a
# location (TEST 5's repeated pseudo-headers) is logged there too.
our $Config = <<'_EOC_';
    http2 on;
    log_by_lua_block { ngx.log(ngx.WARN, "h2fp=[", ngx.var.cfm_h2fp, "]") }
    location = /t {
        return 200 "ok\n";
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: a Chrome-shaped preface: settings, window, m,a,s,p, a HEADERS priority
--- config eval: $::Config
--- raw_request eval
::preface() . ::settings(1, 65536, 2, 0, 4, 6291456, 6, 262144) . ::window(15663105)
  . ::headers(1, "masp", 1, 0, 256)
--- ignore_response
--- abort
--- timeout: 1
--- error_log
h2fp=[1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p|1:0:256]
--- no_error_log
[error]



=== TEST 2: a Firefox-shaped preface: PRIORITY frames before the request
--- config eval: $::Config
--- raw_request eval
::preface() . ::settings(1, 65536, 4, 131072, 5, 16384) . ::window(12517377)
  . ::priority(3, 0, 0, 201) . ::priority(5, 0, 0, 101) . ::priority(7, 0, 0, 1)
  . ::headers(13, "mpas", 0, 3, 42)
--- ignore_response
--- abort
--- timeout: 1
--- error_log
h2fp=[1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:0:0:1|m,p,a,s|0:3:42]
--- no_error_log
[error]



=== TEST 3: no SETTINGS, no WINDOW_UPDATE, no priority: the empty fields
--- config eval: $::Config
--- raw_request eval
::preface() . ::headers(1, "msap")
--- ignore_response
--- abort
--- timeout: 1
--- error_log
h2fp=[|0|0|m,s,a,p|0]
--- no_error_log
[error]



=== TEST 4: a PRIORITY frame split across two reads is kept whole (state_save)
--- config eval: $::Config
--- raw_request eval
my $p = ::priority(3, 1, 0, 16);
[ ::preface() . ::settings(3, 100) . substr($p, 0, 11),
  substr($p, 11) . ::headers(5, "masp") ]
--- raw_request_middle_delay: 0.2
--- ignore_response
--- abort
--- timeout: 1
--- error_log
h2fp=[3:100|0|3:1:0:16|m,a,s,p|0]
--- no_error_log
[error]



=== TEST 5: 17 settings, 9 PRIORITY frames: kept 16 / 8, then "~"; a repeated
pseudo-header is recorded, then nginx refuses the request (so the pseudo
field's own cap of 8 is only a guard: no accepted request reaches it)
--- config eval: $::Config
--- raw_request eval
::preface() . ::settings(map { (0x100 + $_, $_) } 1 .. 17)
  . CORE::join("", map { ::priority(2 * $_ + 1, 0, 0, $_) } 1 .. 9)
  . ::headers(21, "maspm")
--- ignore_response
--- abort
--- timeout: 1
--- error_log eval
my $s = CORE::join ";", map { (0x100 + $_) . ":$_" } 1 .. 16;
my $p = CORE::join ",", map { (2 * $_ + 1) . ":0:0:$_" } 1 .. 8;
["h2fp=[$s;~|0|$p,~|m,a,s,p,m|0]", "client sent duplicate :method header"]



=== TEST 6: a second request on the connection reads the first one's value
--- config eval: $::Config
--- raw_request eval
::preface() . ::settings(4, 65535) . ::window(1000)
  . ::headers(1, "masp") . ::window(2000) . ::headers(3, "pmsa")
--- ignore_response
--- abort
--- timeout: 1
--- grep_error_log eval: qr/h2fp=\[[^\]]*\]/
--- grep_error_log_out
h2fp=[4:65535|1000|0|m,a,s,p|0]
h2fp=[4:65535|1000|0|m,a,s,p|0]
--- no_error_log
[error]



=== TEST 7: empty on HTTP/1.1
--- config eval: $::Config
--- request
GET /t
--- response_body
ok
--- error_log
h2fp=[]
--- no_error_log
[error]
