#!/bin/sh
# cfm-edge-certs-serve-guard.sh — on a DOWNGRADE of this package, remove a
# `serve=` the older binary cannot read from the native certificate store's
# drop-in (ROADMAP §4, phase 3b).
#
# Installed as /usr/lib/cfm-edge/certs-serve-guard.sh. The rpm's preun runs it
# when another version replaces this one ($1 >= 1), the .deb's postrm on
# `upgrade`. On a downgrade both run AFTER the older package's files are in
# place (its /usr/sbin/cfm-edge is the old binary) and BEFORE this package's
# own files are removed (this script is still here): measured on EL8, EL9,
# EL10 (preun; postun is too late, the script is gone) and Debian 12
# (postrm upgrade), 2026-12-18. The older package's posttrans then tests the
# config with its own binary (upgrade-restart.sh): without this, `serve=`
# fails that test, and every reload, and the edge's next start.
#
# `serve=` (`cfm_certs_shadow <path> ... serve=on;` in
# /etc/cfm-edge/cfm-certs.conf, written by CFM's `cfm edge certs serve on`)
# is known only to a cfm-edge exporting cfm_certs_serve_v1. When the binary
# now installed lacks that symbol, every `serve=` outside a comment, on any
# line, is removed: the store goes back to shadow and serves nothing. A
# binary that has it (an upgrade, or a downgrade to a 3b build) changes
# nothing. It changes nothing when it cannot read the binary or the drop-in,
# and it always exits 0: it never fails the transaction.
#
# CFM's scripts/cfm-edge-certs-guard.sh does the same before every edge
# start and on CFM's deploy (the same awk; keep the two in step). This one
# does not depend on CFM's version: a CFM rolled back first takes its guard
# away, this one comes with the package being replaced.
#
# Usage: certs-serve-guard.sh package|status
# Test seams: CFM_CERTS_DROPIN, CFM_EDGE_BIN.

set -u

DROPIN=${CFM_CERTS_DROPIN:-/etc/cfm-edge/cfm-certs.conf}
EDGE_BIN=${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}
SYMBOL=cfm_certs_serve_v1
TAG="cfm-edge certs serve guard"

say() {
    echo "$TAG: $*"
    logger -t cfm-edge-upgrade -- "$TAG: $*" 2>/dev/null || :
}

mode=${1:-status}
case $mode in
    package|status) ;;
    *)
        echo "Usage: $0 package|status" >&2
        exit 0
        ;;
esac

[ -e "$DROPIN" ] || exit 0
# a symlinked drop-in: edit its target (a rename would replace the link)
if [ -L "$DROPIN" ]; then
    target=$(readlink -f "$DROPIN" 2>/dev/null) || target=""
    if [ -z "$target" ] || [ ! -e "$target" ]; then
        say "WARNING: $DROPIN is a dangling symlink; changing nothing"
        exit 0
    fi
    DROPIN=$target
fi
if [ ! -r "$DROPIN" ]; then
    say "WARNING: cannot read $DROPIN; changing nothing"
    exit 0
fi

# The code part of a line is what comes before nginx's comment: a '#' that
# begins a token (the first byte, or after a space or tab; one inside a token
# is part of it). A serve= there follows a space or tab, or starts the line
# (a statement over two lines). Bytes, not characters: LC_ALL=C.
# shellcheck disable=SC2016
AWK_SPLIT='function cut(c,   i) { if (substr(c, 1, 1) == "#") return 1
                                  i = match(c, /[ \t]#/); return i ? i + 1 : 0 }'
# shellcheck disable=SC2016
AWK_HAS=$AWK_SPLIT'
        { c = $0; i = cut(c); if (i) c = substr(c, 1, i - 1)
          if (c ~ /[ \t]serve=/ || c ~ /^serve=/) f = 1 }
        END { exit f ? 0 : 1 }'
# shellcheck disable=SC2016
AWK_STRIP=$AWK_SPLIT'
          { c = $0; m = ""; i = cut(c); if (i) { m = substr(c, i); c = substr(c, 1, i - 1) }
            gsub(/[ \t]+serve=[^ \t;]*/, "", c); sub(/^serve=[^ \t;]*/, "", c)
            print c m }'

LC_ALL=C awk "$AWK_HAS" "$DROPIN" || exit 0

if [ ! -e "$EDGE_BIN" ]; then
    say "no $EDGE_BIN; changing nothing"
    exit 0
fi
if [ ! -r "$EDGE_BIN" ]; then
    say "WARNING: cannot read $EDGE_BIN; changing nothing"
    exit 0
fi
# The exported symbol's name is in the binary's dynamic string table; no
# cfm-edge without it carries that string at all.
grep -qaF "$SYMBOL" "$EDGE_BIN"
rc=$?
case $rc in
    0)
        [ "$mode" = status ] && echo "$TAG: $EDGE_BIN has $SYMBOL: serve= in $DROPIN is understood"
        exit 0
        ;;
    1) ;;
    *)
        say "WARNING: cannot read $EDGE_BIN (grep exit $rc); changing nothing"
        exit 0
        ;;
esac

if [ "$mode" = status ]; then
    echo "$TAG: $EDGE_BIN lacks $SYMBOL: the package step would remove serve= from $DROPIN"
    exit 0
fi

dir=$(dirname "$DROPIN")
tmp=$(mktemp "$dir/.cfm-certs.conf.pkg.XXXXXX" 2>/dev/null) || {
    say "WARNING: the cfm-edge now installed lacks $SYMBOL, but $dir is not writable: $DROPIN keeps serve= and every config test FAILS; run cfm edge certs serve off"
    exit 0
}
if LC_ALL=C awk "$AWK_STRIP" "$DROPIN" >"$tmp" &&
    chmod --reference="$DROPIN" "$tmp" 2>/dev/null &&
    mv -f "$tmp" "$DROPIN"; then
    say "WARNING: the cfm-edge now installed lacks $SYMBOL (an older build): removed serve= from $DROPIN; the certificate store is back to shadow and serves nothing"
else
    rm -f "$tmp" 2>/dev/null
    say "WARNING: the cfm-edge now installed lacks $SYMBOL and $DROPIN could not be rewritten: it keeps serve= and every config test FAILS; run cfm edge certs serve off"
fi
exit 0
