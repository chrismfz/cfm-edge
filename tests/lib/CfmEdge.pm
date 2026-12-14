# CfmEdge: what every Test::Nginx file of cfm-edge loads (`use CfmEdge;`,
# after Test::Nginx::Socket). tests/test-nginx.sh refuses a .t without it.
#
# It exports the frame helpers of a tiny HTTP/2 client (h2c, prior knowledge)
# into the test file: frame, settings, window, priority, preface. HPACK is
# each file's own (what its cases send).
#
# Every case fails on a worker crash ("[alert] ... exited on signal") or a
# [crit], which Test::Nginx on its own only prints as a WARNING. A case's own
# no_error_log patterns are kept.
package CfmEdge;
use strict;
use warnings;
use Test::Nginx::Util ();

Test::Nginx::Util::add_block_preprocessor(sub {
    my $block = shift;
    my $nel = $block->no_error_log;
    my @p = defined $nel ? (ref $nel ? @$nel : split /\n/, $nel) : ();
    $block->set_value("no_error_log", [(grep { length } @p), "[alert]", "[crit]"]);
});

sub frame { my ($type, $flags, $sid, $payload) = @_;
    substr(pack("N", length $payload), 1, 3) . pack("CCN", $type, $flags, $sid) . $payload }
sub settings { my @kv = @_; my $p = "";
    while (@kv) { $p .= pack("nN", shift @kv, shift @kv) } frame(4, 0, 0, $p) }
sub window { frame(8, 0, 0, pack("N", $_[0])) }
sub priority { my ($sid, $excl, $dep, $weight) = @_;
    frame(2, 0, $sid, pack("NC", ($excl << 31) | $dep, $weight - 1)) }
sub preface { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" }

sub import {
    my $caller = caller;
    no strict 'refs';
    *{"${caller}::$_"} = \&{"CfmEdge::$_"} for qw(frame settings window priority preface);
}

1;
