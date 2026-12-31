#!/bin/bash
# fetch-sources.sh — download and VERIFY every pinned input into one directory.
#
#   tools/fetch-sources.sh [DEST]        (default: ./SOURCES)
#
# Everything comes from versions.env and nothing is trusted unverified:
#   nginx    release tarball: sha256 pin AND a PGP signature by a key in
#            keys/nginx/ (the signers nginx.org publishes);
#   OpenSSL  release tarball: sha256 pin (taken from OpenSSL's own .sha256);
#   modules  git clone of the tag, which must resolve to the pinned commit,
#            then `git archive` into <name>-<version>.tar.gz for rpmbuild;
#   Rust     rust.org's toolchain tarball (sha256
#            pin AND a PGP signature by a key in keys/rust/), and the
#            ngx_cfm module's crates vendored by that toolchain's cargo from
#            modules/ngx_cfm/Cargo.lock (cargo checks each crate's sha256
#            against the lock) into ngx_cfm-vendor.tar.gz.
# Pinning modules by commit rather than by GitHub's generated tag tarball keeps
# the pin byte-exact (those tarballs are not guaranteed stable) and works on
# hosts that reach GitHub only over git.
#
# Idempotent: a file already present is re-hashed (tarballs) or skipped only
# if its .pin stamp names the same commit (modules). Exit non-zero on ANY
# mismatch; a partial download never survives under the final name.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-${REPO_DIR}/SOURCES}"
# shellcheck source=../versions.env
. "${REPO_DIR}/versions.env"

log()  { printf '==> %s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

sha_ok() { [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }

fetch_tarball() {   # name url sha256
    local name="$1" url="$2" sum="$3"
    if sha_ok "$DEST/$name" "$sum"; then log "$name: ok (cached)"; return; fi
    log "$name: downloading"
    curl -fsSL --retry 3 --max-time 600 -o "$TMP/$name" "$url" || die "$name: download failed ($url)"
    sha_ok "$TMP/$name" "$sum" || die "$name: sha256 mismatch (got $(sha256sum "$TMP/$name" | cut -d' ' -f1), pinned $sum)"
    mv -f "$TMP/$name" "$DEST/$name"
}

verify_nginx_sig() {
    local tb="$DEST/nginx-${NGINX_VERSION}.tar.gz"
    curl -fsSL --retry 3 -o "$TMP/nginx.asc" "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz.asc" \
        || die "nginx: signature download failed"
    command -v gpgv >/dev/null || die "gpgv not found (install gnupg2): refusing an unverified nginx"
    local kr="$TMP/nginx-keys.gpg"
    # gpgv wants a keyring, not armored keys: dearmor each into one file.
    for k in "$REPO_DIR"/keys/nginx/*.key; do gpg --dearmor <"$k"; done >"$kr"
    gpgv --keyring "$kr" "$TMP/nginx.asc" "$tb" >/dev/null 2>&1 \
        || die "nginx: PGP signature does NOT verify against keys/nginx/"
    log "nginx-${NGINX_VERSION}: PGP signature ok"
}

fetch_git() {   # name version repo tag commit
    local name="$1" ver="$2" repo="$3" tag="$4" commit="$5"
    local out="$DEST/${name}-${ver}.tar.gz" stamp="$DEST/${name}-${ver}.pin"
    if [ -f "$out" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$commit" ]; then
        log "${name}-${ver}: ok (cached, $commit)"; return
    fi
    log "${name}-${ver}: git $repo @ $tag"
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" \
        "https://github.com/${repo}.git" "$TMP/$name" || die "$name: clone of tag $tag failed"
    local got; got="$(git -C "$TMP/$name" rev-parse HEAD)"
    [ "$got" = "$commit" ] || die "$name: tag $tag is $got, pinned $commit (tag moved? review before bumping)"
    git -C "$TMP/$name" archive --format=tar --prefix="${name}-${ver}/" HEAD | gzip -n >"$TMP/$name.tar.gz"
    mv -f "$TMP/$name.tar.gz" "$out"
    printf '%s\n' "$commit" >"$stamp"
}

verify_rust_sig() {
    local tb="$DEST/rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz"
    curl -fsSL --retry 3 -o "$TMP/rust.asc" "https://static.rust-lang.org/dist/$(basename "$tb").asc" \
        || die "rust: signature download failed"
    command -v gpgv >/dev/null || die "gpgv not found (install gnupg2): refusing an unverified Rust"
    local kr="$TMP/rust-keys.gpg"
    for k in "$REPO_DIR"/keys/rust/*.key; do gpg --dearmor <"$k"; done >"$kr"
    gpgv --keyring "$kr" "$TMP/rust.asc" "$tb" >/dev/null 2>&1 \
        || die "rust: PGP signature does NOT verify against keys/rust/"
    log "rust-${RUST_VERSION}: PGP signature ok"
}

# The crates of modules/ngx_cfm, vendored by the verified toolchain's own
# cargo (no cargo on the host needed). --locked: exactly Cargo.lock, whose
# checksums cargo verifies on every download. Cached by the lock's sha256.
vendor_crates() {
    local lock="$REPO_DIR/modules/ngx_cfm/Cargo.lock"
    local out="$DEST/ngx_cfm-vendor.tar.gz" stamp="$DEST/ngx_cfm-vendor.pin"
    local sum; sum="$(sha256sum "$lock" | cut -d' ' -f1)"
    if [ -f "$out" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$sum" ]; then
        log "ngx_cfm crates: ok (cached, Cargo.lock $sum)"; return
    fi
    log "ngx_cfm crates: vendoring Cargo.lock $sum"
    tar -xJf "$DEST/rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz" -C "$TMP" \
        "rust-${RUST_VERSION}-x86_64-unknown-linux-gnu/cargo/bin/cargo" || die "rust: no cargo in the tarball"
    mkdir -p "$TMP/m"
    cp -a "$REPO_DIR/modules/ngx_cfm" "$REPO_DIR/modules/cfm_body" "$REPO_DIR/modules/cfm_cache" "$REPO_DIR/modules/cfm_certs" "$REPO_DIR/modules/cfm_clear" "$REPO_DIR/modules/cfm_flow" "$REPO_DIR/modules/cfm_fp" "$REPO_DIR/modules/cfm_geo" "$REPO_DIR/modules/cfm_log" "$REPO_DIR/modules/cfm_tables" "$REPO_DIR/modules/cfm_waf" "$TMP/m/"
    rm -rf "$TMP/m/ngx_cfm/target" "$TMP/m/cfm_body/target" "$TMP/m/cfm_cache/target" "$TMP/m/cfm_certs/target" "$TMP/m/cfm_clear/target" "$TMP/m/cfm_flow/target" "$TMP/m/cfm_fp/target" "$TMP/m/cfm_geo/target" "$TMP/m/cfm_log/target" "$TMP/m/cfm_tables/target" "$TMP/m/cfm_waf/target"
    CARGO_HOME="$TMP/cargo-home" "$TMP/rust-${RUST_VERSION}-x86_64-unknown-linux-gnu/cargo/bin/cargo" \
        vendor --locked --quiet --manifest-path "$TMP/m/ngx_cfm/Cargo.toml" "$TMP/vendor" >/dev/null \
        || die "ngx_cfm crates: cargo vendor --locked failed (Cargo.lock out of date, or a checksum mismatch)"
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$TMP" -cf - vendor | gzip -n >"$TMP/vendor.tar.gz"
    mv -f "$TMP/vendor.tar.gz" "$out"
    printf '%s\n' "$sum" >"$stamp"
}

fetch_tarball "nginx-${NGINX_VERSION}.tar.gz" \
    "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" "$NGINX_SHA256"
verify_nginx_sig
fetch_tarball "openssl-${OPENSSL_VERSION}.tar.gz" \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    "$OPENSSL_SHA256"

fetch_git luajit2             "$LUAJIT_VERSION"              openresty/luajit2              "v$LUAJIT_VERSION"              "$LUAJIT_COMMIT"
fetch_git ngx_devel_kit       "$NDK_VERSION"                 openresty/ngx_devel_kit        "v$NDK_VERSION"                 "$NDK_COMMIT"
fetch_git lua-nginx-module    "$LUA_NGINX_MODULE_VERSION"    openresty/lua-nginx-module     "v$LUA_NGINX_MODULE_VERSION"    "$LUA_NGINX_MODULE_COMMIT"
fetch_git lua-resty-core      "$LUA_RESTY_CORE_VERSION"      openresty/lua-resty-core       "v$LUA_RESTY_CORE_VERSION"      "$LUA_RESTY_CORE_COMMIT"
fetch_git lua-resty-lrucache  "$LUA_RESTY_LRUCACHE_VERSION"  openresty/lua-resty-lrucache   "v$LUA_RESTY_LRUCACHE_VERSION"  "$LUA_RESTY_LRUCACHE_COMMIT"
fetch_git lua-cjson           "$LUA_CJSON_VERSION"           openresty/lua-cjson            "$LUA_CJSON_VERSION"            "$LUA_CJSON_COMMIT"
fetch_git lua-resty-string    "$LUA_RESTY_STRING_VERSION"    openresty/lua-resty-string     "v$LUA_RESTY_STRING_VERSION"    "$LUA_RESTY_STRING_COMMIT"
fetch_git lua-resty-http      "$LUA_RESTY_HTTP_VERSION"      ledgetech/lua-resty-http       "v$LUA_RESTY_HTTP_VERSION"      "$LUA_RESTY_HTTP_COMMIT"
# The test suite's framework (tests/t); never part of a package.
fetch_git test-nginx          "$TEST_NGINX_VERSION"          openresty/test-nginx           "v$TEST_NGINX_VERSION"          "$TEST_NGINX_COMMIT"

# The Rust module ngx_cfm, in every build: the toolchain and its crates.
fetch_tarball "rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz" \
    "https://static.rust-lang.org/dist/rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz" "$RUST_SHA256"
verify_rust_sig
vendor_crates

log "all sources verified in $DEST"
