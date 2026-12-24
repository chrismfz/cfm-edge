#!/bin/sh
# cfm-edge-certs-serve-guard.sh — on a DOWNGRADE of this package, remove a
# `serve=`, `blob=`, `parse=`, `callback=`, `alone=` or `own=` the older binary cannot read from the native
# certificate store's drop-in (ROADMAP §4, phases 3b and 3c).
#
# Installed as /usr/lib/cfm-edge/certs-serve-guard-<version>-<release>.sh:
# a path of its own per build, so the package being replaced always runs ITS
# copy (an older package that also ships a guard cannot have overwritten it;
# with one fixed path, a downgrade would run the older, possibly staler,
# logic). The rpm's preun runs it when another version replaces this one
# ($1 >= 1, `package`) and on a removal ($1 = 0, `remove`); the .deb's
# postrm on `upgrade` and its prerm on `remove`. On a downgrade both run
# AFTER the older package's files are in place (its /usr/sbin/cfm-edge is
# the old binary) and BEFORE this package's own files are removed (this
# script is still here): measured on EL8, EL9, EL10 (preun; postun is too
# late, the script is gone) and Debian 12 (postrm upgrade), 2026-12-18, and
# a real downgrade to 20261218.110632 on EL8/9/10 and Debian/Ubuntu. The
# older package's posttrans then tests the config with its own binary
# (upgrade-restart.sh): without this, `serve=` fails that test, and every
# reload, and the edge's next start.
#
# `remove` strips serve=, blob=, parse=, callback=, alone= and own= whatever the binary: with no cfm-edge left, a later
# install of an older version would otherwise find it (the drop-in is not
# the package's); a reinstall comes up in shadow, the safe direction.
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
# Not covered (written down, not guarded): a transaction run without
# scripts (--nopreun, --noscripts, tsflags=noscripts), a power loss between
# the older files and this script, a hand-quoted "serve=on", and a downgrade
# below cfm_certs_shadow itself (2026-12-16; the whole drop-in is unknown
# there). CFM's guard before every start covers the first two while its
# units are installed. It relies on "exports cfm_certs_serve_v1" meaning
# "reads serve=": a build that retires the symbol must change this script.
#
# Usage: certs-serve-guard-<v>.sh package|remove|status
# Test seams: CFM_CERTS_DROPIN, CFM_EDGE_BIN.

set -u

DROPIN=${CFM_CERTS_DROPIN:-/etc/cfm-edge/cfm-certs.conf}
EDGE_BIN=${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}
TAG="cfm-edge certs serve guard"

say() {
    echo "$TAG: $*"
    logger -t cfm-edge-upgrade -- "$TAG: $*" 2>/dev/null || :
}

mode=${1:-status}
case $mode in
    package|remove|status) ;;
    *)
        echo "Usage: $0 package|remove|status" >&2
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
# is part of it). An option there follows a space or tab, or starts the line
# (a statement over two lines). Bytes, not characters: LC_ALL=C. The option
# (serve, blob) comes in as awk's `o`.
# shellcheck disable=SC2016
AWK_SPLIT='function cut(c,   i) { if (substr(c, 1, 1) == "#") return 1
                                  i = match(c, /[ \t]#/); return i ? i + 1 : 0 }'
# shellcheck disable=SC2016
AWK_HAS=$AWK_SPLIT'
        { c = $0; i = cut(c); if (i) c = substr(c, 1, i - 1)
          if (c ~ ("[ \t]" o "=") || c ~ ("^" o "=")) f = 1 }
        END { exit f ? 0 : 1 }'
# shellcheck disable=SC2016
AWK_STRIP=$AWK_SPLIT'
          { c = $0; m = ""; i = cut(c); if (i) { m = substr(c, i); c = substr(c, 1, i - 1) }
            gsub("[ \t]+" o "=[^ \t;]*", "", c); sub("^" o "=[^ \t;]*", "", c)
            print c m }'

# Each option the drop-in may carry, with the exported symbol that says a
# binary reads it: serve= (3b, cfm_certs_serve_v1), blob= (3c step 3,
# cfm_certs_blob_v1), parse= (a phase 4 prerequisite, cfm_certs_parse_v1),
# callback= (phase 4a, cfm_certs_callback_v1), alone= (phase 4b,
# cfm_certs_alone_v1) and own= (phase 4c, cfm_certs_own_v1).
# Each is judged on its own: a binary with the first and not the second
# keeps serve= and loses blob=.
guard_one() {
    opt=$1
    SYMBOL=$2
    what=$3
    LC_ALL=C awk -v o="$opt" "$AWK_HAS" "$DROPIN" || return 0

    if [ "$mode" = remove ]; then
        why="cfm-edge is being removed"
    elif [ ! -e "$EDGE_BIN" ]; then
        say "no $EDGE_BIN; changing nothing"
        return 0
    elif [ ! -r "$EDGE_BIN" ]; then
        say "WARNING: cannot read $EDGE_BIN; changing nothing"
        return 0
    else
        # The exported symbol's name is in the binary's dynamic string table;
        # no cfm-edge without it carries that string at all.
        grep -qaF "$SYMBOL" "$EDGE_BIN"
        rc=$?
        case $rc in
            0)
                [ "$mode" = status ] && echo "$TAG: $EDGE_BIN has $SYMBOL: $opt= in $DROPIN is understood"
                return 0
                ;;
            1) why="the cfm-edge now installed lacks $SYMBOL (an older build)" ;;
            *)
                say "WARNING: cannot read $EDGE_BIN (grep exit $rc); changing nothing"
                return 0
                ;;
        esac
    fi

    if [ "$mode" = status ]; then
        echo "$TAG: $why: the package step would remove $opt= from $DROPIN"
        return 0
    fi

    dir=$(dirname "$DROPIN")
    tmp=$(mktemp "$dir/.cfm-certs.conf.pkg.XXXXXX" 2>/dev/null) || {
        say "WARNING: $why, but $dir is not writable: $DROPIN keeps $opt= and every config test of an older cfm-edge FAILS; remove $opt= from it (cfm edge certs $opt off, where CFM has it)"
        return 0
    }
    if LC_ALL=C awk -v o="$opt" "$AWK_STRIP" "$DROPIN" >"$tmp" &&
        chmod --reference="$DROPIN" "$tmp" 2>/dev/null &&
        { chown --reference="$DROPIN" "$tmp" 2>/dev/null || :; } &&
        mv -f "$tmp" "$DROPIN"; then
        say "WARNING: $why: removed $opt= from $DROPIN; $what"
    else
        rm -f "$tmp" 2>/dev/null
        say "WARNING: $why, and $DROPIN could not be rewritten: it keeps $opt= and every config test of an older cfm-edge FAILS; remove $opt= from it (cfm edge certs $opt off, where CFM has it)"
    fi
    return 0
}

guard_one serve cfm_certs_serve_v1 "the certificate store is back to shadow and serves nothing"
guard_one blob cfm_certs_blob_v1 "the store loads by parsing the file again"
guard_one parse cfm_certs_parse_v1 "the store no longer parses each pair at load"
guard_one callback cfm_certs_callback_v1 "the Lua answers every handshake again"
guard_one alone cfm_certs_alone_v1 "the Lua's store is loaded again next to the native one"
guard_one own cfm_certs_own_v1 "the Lua's callback answers again, the native store through it"
exit 0
