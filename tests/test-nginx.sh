#!/bin/bash
# test-nginx.sh: the Test::Nginx suite (tests/t/*.t) against the installed
# cfm-edge, one case at a time: each patch's variable and the ngx_cfm module. Run inside a Debian test container by
#   tools/container-build.sh deb test-nginx
# with the repo at /src and the .deb installed. Test::Nginx itself is the
# pinned, verified tarball in SOURCES/ (versions.env, tools/fetch-sources.sh);
# its Perl dependencies come from the image's own signed apt archive.
#
# A test that cannot run fails (CLAUDE.md): a missing framework, a missing
# binary, or a binary without ngx_cfm (every build has it), is a failure.
#
# Nearly all of a run is waiting (a store's 1 s tick, a sleep in a case), so
# the cases run side by side: JOBS at a time (TEST_NGINX_JOBS; 1 = one after
# the other), each with its own servroot and its own ports. A case that passes
# is one line, one that fails is printed whole at the end, and the run fails
# unless every case of every file ran, once.
set -euo pipefail

SRC="${SRC:-/src}"
# shellcheck source=/dev/null
. "$SRC/versions.env"
TB="$SRC/SOURCES/test-nginx-${TEST_NGINX_VERSION}.tar.gz"
[ -f "$TB" ] || { echo "FAIL  no $TB: run make sources" >&2; exit 1; }
BIN=/usr/sbin/cfm-edge
[ -x "$BIN" ] || { echo "FAIL  no $BIN: is the package installed?" >&2; exit 1; }

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
tar -xzf "$TB" -C "$W"
TN="$W/test-nginx-${TEST_NGINX_VERSION}"

# Test::Nginx runs `nginx` from PATH: the package's binary under that name.
mkdir -p "$W/bin"
ln -s "$BIN" "$W/bin/nginx"
export PATH="$W/bin:$PATH"

# ngx_cfm is in every build: cfm_body.t's cases always run.
if ! grep -q ngx_cfm <<<"$("$BIN" -V 2>&1)"; then
    echo "FAIL  the binary has no ngx_cfm (every build has it)" >&2; exit 1
fi

# The ASan build (CFM_EDGE_ASAN=1): any ASan report fails the run (asan.sh).
# A worker that ASan stops dies on SIGABRT, which fails its case too (CfmEdge).
# shellcheck source=tests/asan.sh
. "$SRC/tests/asan.sh"
asan_setup "$BIN" "$W"

# A self-signed certificate for the TLS cases ($TEST_NGINX_CERT_DIR).
export TEST_NGINX_CERT_DIR="$W/certs"
mkdir -p "$TEST_NGINX_CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=test.local \
    -keyout "$TEST_NGINX_CERT_DIR/test.key" -out "$TEST_NGINX_CERT_DIR/test.crt" 2>/dev/null
# the same key encrypted, for the certificate store's own=on cases
# (refused: no password)
openssl pkey -in "$TEST_NGINX_CERT_DIR/test.key" -aes256 -passout pass:x \
    -out "$TEST_NGINX_CERT_DIR/test.enc.key" 2>/dev/null

# cfm_certs_callback.t tells who answered a handshake by the name in the
# certificate: the store's (real, ec with its chain, and one OpenSSL's
# security level refuses), the Lua's, nginx's default. The Lua's is read by a
# worker, so not root's alone.
(
    cd "$TEST_NGINX_CERT_DIR"
    for n in real lua default; do
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$n.cn" -keyout $n.key -out $n.crt
    done
    openssl req -x509 -newkey rsa:512 -nodes -days 2 -subj /CN=weak.cn -keyout weak.key -out weak.crt
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca.cn -keyout ca.key -out ca.crt
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=ec.cn -keyout ec.key -out ec.csr
    openssl x509 -req -in ec.csr -CA ca.crt -CAkey ca.key -set_serial 2 -days 2 -out ec.crt
    cat ec.crt ca.crt >ec.chain.crt
    # one that has expired
    openssl req -newkey rsa:2048 -nodes -subj /CN=old.cn -keyout old.key -out old.csr
    # (OpenSSL 3.4 and later take the dates and refuse the negative days)
    openssl x509 -req -in old.csr -signkey old.key -not_before 20200101000000Z -not_after 20200102000000Z -out old.crt ||
        openssl x509 -req -in old.csr -signkey old.key -days -1 -out old.crt
    chmod 644 lua.key
) >"$W/certs.log" 2>&1 || { cat "$W/certs.log" >&2; echo "FAIL  the test certificates were not made" >&2; exit 1; }
for f in real.crt lua.key default.crt weak.key ec.chain.crt ec.key old.crt; do
    [ -s "$TEST_NGINX_CERT_DIR/$f" ] || { echo "FAIL  the test certificates were not made ($f)" >&2; exit 1; }
done

# As root, Test::Nginx runs the workers as nobody: give them the work dir.
chmod 755 "$W"
cd "$SRC/tests"
compgen -G 't/*.t' >/dev/null || { echo "FAIL  no tests in $SRC/tests/t" >&2; exit 1; }
# Every file loads tests/lib/CfmEdge.pm (a worker crash fails its cases).
for t in t/*.t; do
    grep -q '^use CfmEdge;' "$t" || { echo "FAIL  $t does not load CfmEdge (tests/lib)" >&2; exit 1; }
done

# 4 per CPU: a case is about 0.3 s of CPU in seconds of waiting
JOBS="${TEST_NGINX_JOBS:-}"
[ -n "$JOBS" ] || { JOBS=$(( $(nproc) * 4 )); [ "$JOBS" -le 32 ] || JOBS=32; }
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL  TEST_NGINX_JOBS=$JOBS is not a number from 1" >&2; exit 1; }

# run_case <dir> <port> <file> <k/n>: the k-th of the file's n cases; its exit
# code goes to <dir>/rc
run_case() {
    local d="$1" rc=0 t0=$SECONDS
    TEST_NGINX_SERVROOT="$d/servroot" TEST_NGINX_SERVER_PORT="$2" CFM_EDGE_PORTS=19 \
    CFM_EDGE_PART="$4" CFM_EDGE_RAN="$d/ran" \
        prove -I"$TN/lib" -Ilib "$3" >"$d/log" 2>&1 </dev/null || rc=$?
    echo "$rc" >"$d/rc"
    if [ "$rc" = 0 ]; then echo "  ok    $3 $4 ($((SECONDS - t0)) s)"
    else echo "  FAIL  $3 $4 ($((SECONDS - t0)) s), printed below"; fi
}

# The callback's cases first: the longest wait 40 s, and started last they
# would be the run's tail.
first=t/cfm_certs_callback.t
i=0
dirs=()
: >"$W/want"
# 20 ports of its own for every case, never reused in a run, all below the
# ephemeral ones (32768 on)
base=11000
all="$(cat t/*.t | grep -c '^=== ')"
room=$(( (32740 - base) / 20 + 1 ))
[ "$all" -le "$room" ] || { echo "FAIL  $all cases, and ports for $room: see base" >&2; exit 1; }
for t in "$first" t/*.t; do
    [ "$t" != "$first" ] || [ "$i" = 0 ] || continue
    n="$(grep -c '^=== ' "$t")" || { echo "FAIL  $t has no case" >&2; exit 1; }
    sed -n 's/^=== *//p' "$t" | sed 's/ *$//' >>"$W/want"
    for ((k = 1; k <= n; k++)); do
        while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
        port=$((base + i * 20))
        i=$((i + 1))
        mkdir -m 755 "$W/c$i"
        dirs+=("$W/c$i")
        run_case "$W/c$i" "$port" "$t" "$k/$n" &
    done
done
wait

rc=0
for d in "${dirs[@]}"; do
    [ "$(cat "$d/rc" 2>/dev/null)" = 0 ] && continue
    rc=1
    echo "---- $(basename "$d")" >&2
    cat "$d/log" >&2 || true
done
# every case, once: one that did not run is a failure even when prove says ok
if ! diff <(sort "$W/want") <(cat "$W"/c*/ran | sort) >"$W/cases.diff"; then
    echo "FAIL  the cases that ran are not the files' cases (<: did not run, >: ran and is not there or ran twice):" >&2
    cat "$W/cases.diff" >&2
    rc=1
fi
asan_check || exit 1
checks="$(cat "$W"/c*/log | sed -n 's/^Files=.* Tests=\([0-9]*\),.*/\1/p' | awk '{ n += $1 } END { print n + 0 }')"
[ "$rc" = 0 ] && echo "TEST NGINX OK: $(wc -l <"$W/want") cases, $checks checks in $SECONDS s ($JOBS at a time)"
exit "$rc"
