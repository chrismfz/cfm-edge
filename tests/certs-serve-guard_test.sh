#!/bin/bash
# tests/certs-serve-guard_test.sh — packaging/rpm/cfm-edge-certs-serve-guard.sh
# (run by `make lint`). On a downgrade it must remove every serve= outside a
# comment when the binary now installed lacks cfm_certs_serve_v1, and change
# nothing otherwise; it must always exit 0; and the rpm's preun and the
# .deb's postrm must run it where a downgrade's order needs it (the script
# says why).
set -u

SCRIPT=packaging/rpm/cfm-edge-certs-serve-guard.sh
fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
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

# where it runs: the spec installs it and runs it in preun for $1 >= 1 (not
# in postun: a downgrade has removed it by then), the .deb's postrm on upgrade
spec=packaging/rpm/cfm-edge.spec
grep -q '^Source[0-9]*: *cfm-edge-certs-serve-guard.sh$' "$spec" || fail "spec: no Source for the guard"
grep -q 'install -D -p -m 0755 %{SOURCE[0-9]*} %{buildroot}%{edge_libdir}/certs-serve-guard.sh' "$spec" || fail "spec: the guard is not installed"
preun=$(awk '/^%preun$/{f=1; next} /^%(pre|post|postun|posttrans|files|changelog|check|install)$/{f=0} f' "$spec")
printf '%s\n' "$preun" | grep -q '^if \[ "\$1" -ge 1 \] && \[ -x %{edge_libdir}/certs-serve-guard.sh \]; then$' || fail "spec: preun does not run the guard for \$1 >= 1"
printf '%s\n' "$preun" | grep -q '^    %{edge_libdir}/certs-serve-guard.sh package || :$' || fail "spec: preun's guard call"
awk '/^%postun$/{f=1; next} /^%(pre|post|preun|posttrans|files|changelog|check|install)$/{f=0} f' "$spec" | grep -q certs-serve-guard && fail "spec: the guard in postun (gone by then on a downgrade)"
grep -q 'cfm-edge-certs-serve-guard.sh' Makefile || fail "Makefile: the guard is not staged into SOURCES"
awk '/^upgrade\)$/{f=1} f && /;;/{exit} f' packaging/deb/postrm | grep -q '/usr/lib/cfm-edge/certs-serve-guard.sh package || :' \
    || fail "deb postrm: upgrade does not run the guard"

if [ "$fails" -gt 0 ]; then
    echo "$fails failure(s)" >&2
    exit 1
fi
echo "certs-serve-guard_test: ok"
