#!/usr/bin/env bash
# fuzz-syn.sh: patches/nginx/0004's SYN parser on made SYNs, under ASan + UBSan.
#
# The parser is C inside nginx: this takes the function itself out of the
# patched, verified source in SOURCES/ (make sources) and builds it with
# nginx's own headers and string functions into tests/fuzz-syn.c, which makes
# the SYNs (real layouts, damaged ones, random ones; IPv4, IPv6, cut short) and
# checks every answer. Needs gcc and make. Nothing here reaches a package.
#
#   FUZZ_SECONDS  how long (default 60)
#   FUZZ_JOBS     parallel workers (default: nproc, at most 8)
#
# A finding prints the seed and the SYN in hex; reproduce that worker's run with
#   build/fuzz/syn/fuzz-syn <seconds> <seed>
# and, once fixed, add the SYN to known[] in tests/fuzz-syn.c.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$REPO_DIR/versions.env"
OUT="$REPO_DIR/build/fuzz/syn"
SECONDS_PER="${FUZZ_SECONDS:-60}"
n="$(nproc)"; [ "$n" -gt 8 ] && n=8
JOBS="${FUZZ_JOBS:-$n}"
die() { echo "fuzz-syn: $*" >&2; exit 1; }
case "$SECONDS_PER$JOBS" in *[!0-9]*) false ;; esac && [ "$SECONDS_PER" -gt 0 ] && [ "$JOBS" -gt 0 ] \
    || die "FUZZ_SECONDS and FUZZ_JOBS must be positive integers"
TB="$REPO_DIR/SOURCES/nginx-${NGINX_VERSION}.tar.gz"
[ -f "$TB" ] || die "no $TB: run make sources first (it verifies it)"

rm -rf "$OUT"; mkdir -p "$OUT/src"
tar -xzf "$TB" -C "$OUT/src" --strip-components=1 --no-same-owner
cd "$OUT/src"
for p in 0001 0002 0003 0004; do
    patch -s -p1 < "$(ls "$REPO_DIR"/patches/nginx/$p-*.patch)"
done
./configure --without-http_rewrite_module --without-http_gzip_module >"$OUT/configure.log" 2>&1 \
    || die "nginx's configure failed (log: $OUT/configure.log)"

# the function, from its name to its closing brace
awk '/^ngx_http_cfm_read_syn\(ngx_connection_t \*c, ngx_http_connection_t \*hc\)$/ {f = 1; print "static void"}
     f {print} f && /^}$/ {exit}' src/http/ngx_http_request.c >"$OUT/read_syn.inc"
grep -q TCP_SAVED_SYN "$OUT/read_syn.inc" && [ "$(tail -n 1 "$OUT/read_syn.inc")" = "}" ] \
    || die "ngx_http_cfm_read_syn is not where patch 0004 had it"

inc=()
for d in src/core src/event src/event/modules src/event/quic src/os/unix src/http src/http/modules objs; do inc+=(-I "$d"); done
# alignment: nginx reads unaligned words on x86 on purpose
gcc -g -O1 -Wall -Werror -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=alignment \
    -fno-sanitize-recover=undefined "${inc[@]}" -I "$OUT" \
    "$REPO_DIR/tests/fuzz-syn.c" src/core/ngx_string.c -o "$OUT/fuzz-syn"

echo "==> syn: ${SECONDS_PER}s x $JOBS workers"
base="$(date +%s)"; pids=()
for ((i = 0; i < JOBS; i++)); do
    "$OUT/fuzz-syn" "$SECONDS_PER" "$((base + i))" >"$OUT/$i.log" 2>&1 &
    pids+=($!)
done
fail=0
for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || { fail=1; echo "FAIL  worker $i (log: $OUT/$i.log)" >&2; head -n 12 "$OUT/$i.log" >&2; }
done
[ "$fail" = 0 ] || exit 1
awk '/^ok / {s += $2; e += $4; w++} END {
    if (w != jobs || !(s > 0) || !(e < s)) {print "FAIL  only " w + 0 " workers of " jobs " ended with an answer"; exit 1}
    printf "  ok    syn: %d SYNs, %d without a value\n", s, e}' jobs="$JOBS" "$OUT"/[0-9]*.log
