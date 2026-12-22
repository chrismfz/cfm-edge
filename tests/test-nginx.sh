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
# the same key encrypted, for the certificate store's parse=on cases (the
# Lua refuses it: no password)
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
asan_check || exit 1
exit "$rc"
