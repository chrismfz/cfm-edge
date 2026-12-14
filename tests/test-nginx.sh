#!/bin/bash
# test-nginx.sh: the Test::Nginx suite (tests/t/*.t) against the installed
# cfm-edge, one case at a time: each patch's variable and, in a build with
# ngx_cfm, the module. Run inside a Debian test container by
#   tools/container-build.sh deb test-nginx
# with the repo at /src and the .deb installed. Test::Nginx itself is the
# pinned, verified tarball in SOURCES/ (versions.env, tools/fetch-sources.sh);
# its Perl dependencies come from the image's own signed apt archive.
#
# A test that cannot run fails (CLAUDE.md): a missing framework, a missing
# binary, or a build that should have ngx_cfm and has not, is a failure.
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

# ngx_cfm: its cases run in exactly the build that has it (smoke.sh checks
# the same from the other side).
if "$BIN" -V 2>&1 | grep -q ngx_cfm; then
    export TEST_NGINX_CFM=1
elif [ "${CFM_EDGE_RUST:-0}" = 1 ]; then
    echo "FAIL  CFM_EDGE_RUST=1 but the binary has no ngx_cfm" >&2; exit 1
fi

# The ASan build (CFM_EDGE_ASAN=1, nginx without its pool): its reports go to
# files, one per process, and any file fails the run, as a crash fails a case.
# A worker that ASan stops dies on SIGABRT, which fails its case too
# (CfmEdge). Leaks are not checked: nginx frees its cycle at exit only in
# part, on purpose. The workers inherit the options (fork, no exec).
# Commas: Test::Nginx rewrites log_path per case and splits on them.
ASAN_DIR=""
if "$BIN" -V 2>&1 | grep -q '(no pool)'; then
    [ "${CFM_EDGE_ASAN:-0}" = 1 ] || { echo "FAIL  a no-pool binary without CFM_EDGE_ASAN=1" >&2; exit 1; }
    ASAN_DIR="$W/asan"
    mkdir -m 1777 "$ASAN_DIR"
    export ASAN_OPTIONS="abort_on_error=1,detect_leaks=0,log_path=$ASAN_DIR/asan"
elif [ "${CFM_EDGE_ASAN:-0}" = 1 ]; then
    echo "FAIL  CFM_EDGE_ASAN=1 but the binary is not the no-pool ASan build" >&2; exit 1
fi

# A self-signed certificate for the TLS cases ($TEST_NGINX_CERT_DIR).
export TEST_NGINX_CERT_DIR="$W/certs"
mkdir -p "$TEST_NGINX_CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=test.local \
    -keyout "$TEST_NGINX_CERT_DIR/test.key" -out "$TEST_NGINX_CERT_DIR/test.crt" 2>/dev/null

export TEST_NGINX_SERVROOT="$W/servroot"
# As root, Test::Nginx runs the workers as nobody: give them the work dir.
chmod 755 "$W"
cd "$SRC/tests"
compgen -G 't/*.t' >/dev/null || { echo "FAIL  no tests in $SRC/tests/t" >&2; exit 1; }
# Every file loads tests/lib/CfmEdge.pm (a worker crash fails its cases).
for t in t/*.t; do
    grep -q '^use CfmEdge;' "$t" || { echo "FAIL  $t does not load CfmEdge (tests/lib)" >&2; exit 1; }
done
rc=0
prove -I"$TN/lib" -Ilib -r t/ || rc=$?
if [ -n "$ASAN_DIR" ]; then
    if compgen -G "$ASAN_DIR/asan*" >/dev/null; then
        for f in "$ASAN_DIR"/asan*; do echo "FAIL  ASan report $(basename "$f"):" >&2; cat "$f" >&2; done
        exit 1
    fi
    echo "ok    ASan: no report"
fi
exit "$rc"
