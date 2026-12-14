# CfmEdge: what every Test::Nginx file of cfm-edge loads (`use CfmEdge;`,
# after Test::Nginx::Socket). tests/test-nginx.sh refuses a .t without it.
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

1;
