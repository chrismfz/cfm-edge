# CfmEdge: what every Test::Nginx file of cfm-edge loads (`use CfmEdge;`,
# after Test::Nginx::Socket). tests/test-nginx.sh refuses a .t without it.
#
# It exports the frame helpers of a tiny HTTP/2 client (h2c, prior knowledge)
# into the test file: frame, settings, window, priority, preface. HPACK is
# each file's own (what its cases send).
#
# Every case fails on a worker crash ("[alert] ... exited on signal") or a
# [crit], which Test::Nginx on its own only prints as a WARNING. A case's own
# no_error_log patterns are kept. The one case that is about a [crit] line says
# `--- expects_crit` (cfm_waf_request.t: a rule that panics).
#
# tests/test-nginx.sh runs the cases side by side, a process each, through
# three variables (none set: a plain `prove` runs the whole file, as ever):
#   CFM_EDGE_PART=k/n   only every n-th case, from the k-th
#   CFM_EDGE_PORTS=n    $TEST_NGINX_RAND_PORT_* from the n ports after
#                       TEST_NGINX_SERVER_PORT, so no case takes another's
#   CFM_EDGE_RAN=file   each case's name is added as it starts: the script
#                       fails unless every case ran, once
package CfmEdge;
use strict;
use warnings;
use IO::Socket::INET ();
use Test::Nginx::Util ();

if (defined(my $part = $ENV{CFM_EDGE_PART})) {
    my ($k, $n) = $part =~ m{^([1-9]\d*)/([1-9]\d*)$} or die "CFM_EDGE_PART=$part: not k/n";
    no warnings qw(redefine prototype);
    my $all = \&Test::Base::blocks;
    # run_tests asks for the list when it starts, long after this
    *Test::Base::blocks = sub () {
        my $i = 0;
        grep { $i++ % $n == $k - 1 } $all->();
    };
}

if (defined(my $ports = $ENV{CFM_EDGE_PORTS})) {
    my $base = $ENV{TEST_NGINX_SERVER_PORT} or die "CFM_EDGE_PORTS without TEST_NGINX_SERVER_PORT";
    no warnings qw(redefine prototype);
    *Test::Nginx::Util::gen_rand_port = sub (;$$) {
        my (undef, $used) = @_;
        for my $port ($base + 1 .. $base + $ports) {
            next if $used->{$port};
            my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $port,
                Proto => "tcp", Listen => 5, ReuseAddr => 1) or next;
            close $s;
            return $port;
        }
        return undef;
    };
}

if (defined(my $ran = $ENV{CFM_EDGE_RAN})) {
    Test::Nginx::Util::add_block_preprocessor(sub {
        open my $f, '>>', $ran or die "$ran: $!";
        print $f $_[0]->name, "\n";
        close $f or die "$ran: $!";
    });
}

# Test::Nginx reads a list in `--- raw_request` as the pieces of ONE request: only
# the first of several requests was answered, and its answer the only one compared.
# `--- raw_requests` is a list of requests, each on a connection of its own.
{
    no warnings qw(redefine prototype);
    my $one = \&Test::Nginx::Socket::get_req_from_block;
    *Test::Nginx::Socket::get_req_from_block = sub ($) {
        my $rs = $_[0]->raw_requests;
        defined $rs ? [map { [{ value => $_ }] } @$rs] : $one->($_[0]);
    };
}

Test::Nginx::Util::add_block_preprocessor(sub {
    my $block = shift;
    if (ref(my $bits = $block->raw_request)) {
        die $block->name, ": a list in raw_request is one request in pieces: say raw_requests, or raw_request_middle_delay\n"
            if !defined $block->raw_request_middle_delay || grep { /^[A-Z]+ \S+ HTTP\/1/ } @$bits[1 .. $#$bits];
    }
    # what Test::Nginx has no expectation for passes, whatever the answer was: as
    # many as the requests, and each says something
    for my $of (qw(raw_requests request pipelined_requests)) {
        my $rs = $block->$of;
        next if ref $rs ne "ARRAY";
        my $said = 0;
        for my $k (qw(response_body response_body_like response_body_unlike error_code error_code_like
                      response_headers response_headers_like raw_response_headers_like raw_response_headers_unlike)) {
            my $w = $block->$k;
            next if !defined $w;
            my @w = ref $w eq "ARRAY" ? @$w : ($w);
            die $block->name, ": ", scalar @$rs, " $of, and not as many $k\n"
                if @w != @$rs || grep { !defined || !length } @w;
            $said++;
        }
        die $block->name, ": $of, and nothing of the answers is looked at\n"
            if !$said && !defined $block->ignore_response;
    }
    my $nel = $block->no_error_log;
    my @p = defined $nel ? (ref $nel ? @$nel : split /\n/, $nel) : ();
    # `--- dies_in_claim`: a case whose worker _exits while it loads a file; the
    # master frees the claim it held, and says so at [alert]
    my $alert = defined $block->dies_in_claim
        ? qr/\[alert\](?!.*cfm_certs_shadow_claim\\?" was locked by)/ : "[alert]";
    $block->set_value("no_error_log", [(grep { length } @p), $alert,
        defined $block->expects_crit ? () : "[crit]"]);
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
