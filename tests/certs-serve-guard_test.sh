#!/bin/bash
# tests/certs-serve-guard_test.sh — packaging/rpm/cfm-edge-certs-serve-guard.sh
# (run by `make lint`). On a downgrade it must remove every serve= outside a
# comment when the binary now installed lacks cfm_certs_serve_v1, and change
# nothing otherwise; it must always exit 0; and the rpm's preun and the
# .deb's postrm must run it where a downgrade's order needs it (the script
# says why).
set -u

SCRIPT=packaging/rpm/cfm-edge-certs-serve-guard.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# failures go to a file: run() is called in command substitutions, whose
# subshell would lose a counter
fail() { echo "FAIL: $*" >&2; echo x >>"$tmp/fails"; }
old=$tmp/old-cfm-edge
new=$tmp/new-cfm-edge
printf '\177ELF cfm_certs_lookup_v1 ngx_cfm' >"$old"
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1' >"$new"
drop=$tmp/cfm-certs.conf

# run <bin> <mode> <input>: prints the file afterwards; the exit code must be 0
run() {
    printf '%s' "$3" >"$drop"
    chmod 0640 "$drop"
    if ! CFM_CERTS_DROPIN=$drop CFM_EDGE_BIN=$1 sh "$SCRIPT" "$2" >"$tmp/out" 2>&1; then
        fail "exit code not 0 for $2 with $(basename "$1"): $(cat "$tmp/out")"
    fi
    [ "$(stat -c %a "$drop")" = 640 ] || fail "mode changed: $(stat -c %a "$drop")"
    cat "$drop"
}

# input -> expected after a downgrade (awk ends every line it prints)
check() {
    local in=$1 want=$2 got
    got=$(run "$old" package "$in"; echo x)
    [ "${got%x}" = "$want" ] || fail "downgrade: $(printf %q "$in") gave $(printf %q "${got%x}"), want $(printf %q "$want")"
    grep -q 'removed serve=' "$tmp/out" || fail "downgrade: no WARNING line for $(printf %q "$in")"
    got=$(run "$new" package "$in"; echo x)
    [ "${got%x}" = "$in" ] || fail "a binary with the symbol changed $(printf %q "$in")"
    got=$(run "$old" status "$in"; echo x)
    [ "${got%x}" = "$in" ] || fail "status changed $(printf %q "$in")"
    got=$(run "$tmp/absent" package "$in"; echo x)
    [ "${got%x}" = "$in" ] || fail "no binary: changed $(printf %q "$in")"
}

check $'cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json serve=on;\n' \
    $'cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json;\n'
check $'# a\n\t cfm_certs_shadow /d.json serve=on max=64m interval=5s; # canary\n' \
    $'# a\n\t cfm_certs_shadow /d.json max=64m interval=5s; # canary\n'
check $'cfm_certs_shadow /d.json serve=off;\n' $'cfm_certs_shadow /d.json;\n'
check $'cfm_certs_shadow /d.json\n    serve=on;\n' $'cfm_certs_shadow /d.json\n;\n'
check $'cfm_certs_shadow /d.json\nserve=on;\n' $'cfm_certs_shadow /d.json\n;\n'
check $'cfm_certs_shadow /x#y serve=on; # serve=on\n' $'cfm_certs_shadow /x#y; # serve=on\n'
check 'cfm_certs_shadow /d.json serve=on;' $'cfm_certs_shadow /d.json;\n'

# nothing to do: no serve= outside a comment
for in in $'cfm_certs_shadow /d.json;\n' $'cfm_certs_shadow /d.json; # serve=on later\n' \
    $'#serve=on\ncfm_certs_shadow /d.json;\n' $'cfm_certs_shadow /d.jsonxserve=on;\n'; do
    got=$(run "$old" package "$in"; echo x)
    [ "${got%x}" = "$in" ] || fail "no serve=: changed $(printf %q "$in")"
    [ -s "$tmp/out" ] && fail "no serve=: said $(cat "$tmp/out")"
done

# blob= (3c step 3) is judged on its own symbol, cfm_certs_blob_v1
mid=$tmp/mid-cfm-edge
both=$tmp/both-cfm-edge
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1' >"$mid"
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1' >"$both"
in=$'cfm_certs_shadow /d.json serve=on blob=on max=64m; # blob=on\n'
got=$(run "$mid" package "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json serve=on max=64m; # blob=on\n' ] ||
    fail "a binary with serve, without blob: $(printf %q "${got%x}")"
grep -q 'removed blob=' "$tmp/out" || fail "no WARNING line for blob="
grep -q 'removed serve=' "$tmp/out" && fail "serve= removed by a binary that reads it"
got=$(run "$old" package "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json max=64m; # blob=on\n' ] ||
    fail "a binary with neither: $(printf %q "${got%x}")"
got=$(run "$both" package "$in"; echo x)
[ "${got%x}" = "$in" ] || fail "a binary with both changed $(printf %q "${got%x}")"
got=$(run "$mid" package $'cfm_certs_shadow /d.json\nblob=off;\n'; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json\n;\n' ] || fail "blob= at a line start: $(printf %q "${got%x}")"
got=$(run "$mid" package $'cfm_certs_shadow /d.jsonxblob=on;\n'; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.jsonxblob=on;\n' ] || fail "blob= inside a token removed"
got=$(run "$both" remove "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json max=64m; # blob=on\n' ] || fail "remove: blob= kept: $(printf %q "${got%x}")"

# parse= (every pair parsed at load) is judged on its own symbol,
# cfm_certs_parse_v1
all=$tmp/all-cfm-edge
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1' >"$all"
in=$'cfm_certs_shadow /d.json serve=on blob=on parse=on max=64m;\n'
got=$(run "$both" package "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json serve=on blob=on max=64m;\n' ] ||
    fail "a binary without parse: $(printf %q "${got%x}")"
grep -q 'removed parse=' "$tmp/out" || fail "no WARNING line for parse="
grep -q 'removed blob=\|removed serve=' "$tmp/out" && fail "serve= or blob= removed by a binary that reads them"
got=$(run "$all" package "$in"; echo x)
[ "${got%x}" = "$in" ] || fail "a binary with parse changed $(printf %q "${got%x}")"
got=$(run "$all" remove "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json max=64m;\n' ] || fail "remove: parse= kept: $(printf %q "${got%x}")"

# callback= (phase 4a) on cfm_certs_callback_v1
cb=$tmp/cb-cfm-edge
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1 cfm_certs_callback_v1' >"$cb"
in=$'cfm_certs_shadow /d.json serve=on parse=on callback=on max=64m;\n'
got=$(run "$all" package "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json serve=on parse=on max=64m;\n' ] ||
    fail "a binary without callback: $(printf %q "${got%x}")"
grep -q 'removed callback=' "$tmp/out" || fail "no WARNING line for callback="
got=$(run "$cb" package "$in"; echo x)
[ "${got%x}" = "$in" ] || fail "a binary with callback changed $(printf %q "${got%x}")"
got=$(run "$cb" remove "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json max=64m;\n' ] || fail "remove: callback= kept: $(printf %q "${got%x}")"

# alone= (phase 4b) on cfm_certs_alone_v1: a 4a binary keeps callback=
al=$tmp/al-cfm-edge
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1 cfm_certs_callback_v1 cfm_certs_alone_v1' >"$al"
in=$'cfm_certs_shadow /d.json callback=on alone=on max=64m;\n'
got=$(run "$cb" package "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json callback=on max=64m;\n' ] ||
    fail "a binary without alone: $(printf %q "${got%x}")"
grep -q 'removed alone=' "$tmp/out" || fail "no WARNING line for alone="
got=$(run "$al" package "$in"; echo x)
[ "${got%x}" = "$in" ] || fail "a binary with alone changed $(printf %q "${got%x}")"
got=$(run "$al" remove "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json max=64m;\n' ] || fail "remove: alone= kept: $(printf %q "${got%x}")"

# own= (phase 4c) on cfm_certs_own_v1: a 4b binary keeps callback= and alone=
ow=$tmp/ow-cfm-edge
printf '\177ELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1 cfm_certs_callback_v1 cfm_certs_alone_v1 cfm_certs_own_v1' >"$ow"
in=$'cfm_certs_shadow /d.json callback=on alone=on own=on max=64m;\n'
got=$(run "$al" package "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json callback=on alone=on max=64m;\n' ] ||
    fail "a binary without own: $(printf %q "${got%x}")"
grep -q 'removed own=' "$tmp/out" || fail "no WARNING line for own="
got=$(run "$ow" package "$in"; echo x)
[ "${got%x}" = "$in" ] || fail "a binary with own changed $(printf %q "${got%x}")"
got=$(run "$ow" remove "$in"; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json max=64m;\n' ] || fail "remove: own= kept: $(printf %q "${got%x}")"

# remove: serve= goes whatever the binary (none left, or this one)
for b in "$new" "$tmp/absent"; do
    got=$(run "$b" remove $'cfm_certs_shadow /d.json serve=on; # x\n'; echo x)
    [ "${got%x}" = $'cfm_certs_shadow /d.json; # x\n' ] || fail "remove ($(basename "$b")): $(printf %q "${got%x}")"
done
got=$(run "$new" remove $'cfm_certs_shadow /d.json;\n'; echo x)
[ "${got%x}" = $'cfm_certs_shadow /d.json;\n' ] || fail "remove without serve=: changed"

# the owner is kept (as root, where chown can)
if [ "$(id -u)" = 0 ]; then
    printf 'cfm_certs_shadow /d.json serve=on;\n' >"$drop"
    chown 0:5 "$drop"
    CFM_CERTS_DROPIN=$drop CFM_EDGE_BIN=$old sh "$SCRIPT" package >/dev/null 2>&1
    [ "$(stat -c %u:%g "$drop")" = 0:5 ] || fail "owner changed: $(stat -c %u:%g "$drop")"
fi

# no drop-in: nothing, exit 0
rm -f "$drop"
CFM_CERTS_DROPIN=$drop CFM_EDGE_BIN=$old sh "$SCRIPT" package >"$tmp/out" 2>&1 || fail "no drop-in: exit code"
[ -e "$drop" ] && fail "no drop-in: created one"

# a symlinked drop-in: the target is edited, the link stays
printf 'cfm_certs_shadow /d.json serve=on;\n' >"$tmp/real.conf"
ln -s real.conf "$tmp/link.conf"
CFM_CERTS_DROPIN=$tmp/link.conf CFM_EDGE_BIN=$old sh "$SCRIPT" package >/dev/null 2>&1 || fail "symlink: exit code"
[ -L "$tmp/link.conf" ] || fail "symlink: the link was replaced"
[ "$(cat "$tmp/real.conf")" = 'cfm_certs_shadow /d.json;' ] || fail "symlink: the target is $(cat "$tmp/real.conf")"

# an unwritable directory: a warning, the file unchanged, exit 0
if [ "$(id -u)" != 0 ]; then
    mkdir "$tmp/ro"
    printf 'cfm_certs_shadow /d.json serve=on;\n' >"$tmp/ro/c.conf"
    chmod 0555 "$tmp/ro"
    CFM_CERTS_DROPIN=$tmp/ro/c.conf CFM_EDGE_BIN=$old sh "$SCRIPT" package >"$tmp/out" 2>&1 || fail "read-only dir: exit code"
    grep -q 'not writable' "$tmp/out" || fail "read-only dir: no warning: $(cat "$tmp/out")"
    chmod 0755 "$tmp/ro"
fi

# where it runs: the spec installs it under a path of its own per build and
# runs that copy in preun (package for $1 >= 1, remove for 0; not in postun:
# a downgrade has removed it by then); the .deb's postrm on upgrade and
# prerm on remove, with the path build-deb.sh writes in
spec=packaging/rpm/cfm-edge.spec
G='%{edge_libdir}/certs-serve-guard-%{version}-%{release}.sh'
grep -q '^Source[0-9]*: *cfm-edge-certs-serve-guard.sh$' "$spec" || fail "spec: no Source for the guard"
grep -qF "install -D -p -m 0755 %{SOURCE26} %{buildroot}$G" "$spec" || fail "spec: the guard is not installed at its versioned path"
grep -q '^Source26: *cfm-edge-certs-serve-guard.sh$' "$spec" || fail "spec: Source26 is not the guard"
section() { awk -v h="$1" '$0 == h {f=1; next} /^%(pre|post|preun|postun|posttrans|files|changelog|check|install|build|prep)( |$)/ {f=0} f' "$spec"; }
preun=$(section '%preun')
printf '%s\n' "$preun" | grep -qxF "if [ -x $G ]; then" || fail "spec: preun does not test its own copy"
printf '%s\n' "$preun" | grep -qxF '    if [ "$1" -ge 1 ]; then' || fail "spec: preun's \$1 >= 1 branch"
printf '%s\n' "$preun" | grep -qxF "        $G package || :" || fail "spec: preun's package call"
printf '%s\n' "$preun" | grep -qxF "        $G remove || :" || fail "spec: preun's remove call"
# and in that order: package under $1 >= 1, remove under else (swapped, every
# upgrade would take serve= out)
order=$(printf '%s\n' "$preun" | grep -nE 'ge 1 \]; then$|^    else$|certs-serve-guard.* (package|remove) \|\| :$' | sed -E 's/^[0-9]+://; s/.*(ge 1).*/ge1/; s/.* (package|remove) .*/\1/; s/^ *else$/else/' | tr '\n' ' ')
[ "$order" = "ge1 package else remove " ] || fail "spec: preun's branches out of order: $order"
[ -n "$(section '%postun')" ] || fail "spec: postun section not found (the check below would be vacuous)"
section '%postun' | grep -q certs-serve-guard && fail "spec: the guard in postun (gone by then on a downgrade)"
grep -q 'cfm-edge-certs-serve-guard.sh' Makefile || fail "Makefile: the guard is not staged into SOURCES"
awk '/^upgrade\)$/{f=1} f && /;;/{exit} f' packaging/deb/postrm | grep -qxF '        @CERTS_GUARD@ package || :' \
    || fail "deb postrm: upgrade does not run the guard"
awk '/^remove\)$/{f=1} f && /;;/{exit} f' packaging/deb/prerm | grep -qxF '        @CERTS_GUARD@ remove || :' \
    || fail "deb prerm: remove does not run the guard"
grep -q 's|@CERTS_GUARD@|\$guard|g' tools/build-deb.sh || fail "build-deb.sh does not write the guard's path"

if [ -s "$tmp/fails" ]; then
    echo "$(wc -l <"$tmp/fails") failure(s)" >&2
    exit 1
fi
echo "certs-serve-guard_test: ok"
