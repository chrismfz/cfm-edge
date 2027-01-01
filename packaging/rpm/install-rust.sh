#!/bin/sh
# install-rust.sh <rust.org's tarball> <prefix> (absolute paths): the toolchain that builds
# ngx_cfm, into <prefix> only, never the system. Run by the spec's build, or
# once for many builds when tools/container-build.sh makes the builder image;
# <prefix>/.tarball-sha256 says which tarball it came from, and the spec takes
# no other than its own.
set -eu
tarball="$1"
prefix="$2"
tmp="$prefix.unpack"
rm -rf "$tmp"
mkdir -p "$tmp"
tar -xJf "$tarball" -C "$tmp"
(
    cd "$tmp"/rust-*/
    ./install.sh --prefix="$prefix" \
        --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu --disable-ldconfig >/dev/null
)
rm -rf "$tmp"
sha256sum <"$tarball" | cut -d' ' -f1 >"$prefix/.tarball-sha256"
