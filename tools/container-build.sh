#!/bin/bash
# container-build.sh — build cfm-edge inside a clean AlmaLinux, or test the
# built package inside clean containers.
#
#   tools/container-build.sh <8|9|10> build      -> dist/el<N>/*.rpm
#   tools/container-build.sh <8|9|10> <test>...  the dist/el<N> rpm in IMAGE
#                                                (default that AlmaLinux)
#   tools/container-build.sh deb <test>...       the .deb (dist/deb) in IMAGE, a
#                                                Debian or Ubuntu image (default
#                                                Debian 13)
#
# The tests: smoke (tests/smoke.sh), cfm-conf (CFM's real edge config + Lua,
# tests/cfm-conf.sh; CFM_DIR=) and, deb only, test-nginx (the Test::Nginx suite,
# tests/t; Debian 13 only: its Perl modules). Not tests but measurements, deb only
# too (tools/waf-bench.sh, BENCHMARKS.md; CFM_DIR=, BASE_DIR= another cfm checkout, BASE_BIN= another
# cfm-edge binary to run it): waf-verdict (the WAF says what it said), waf-speed (what the check costs) and
# waf-corpus (what it catches of labelled requests: CORPORA= their directories, OUT_DIR= one for the answers).
#
# A build compiles everything from the sources, in a fresh container, each
# time. What it builds WITH (the BuildRequires and the Rust toolchain: 2-3
# minutes of dnf and xz) is kept in an image of this host, cfm-edge-builder,
# made again when one of them, the base image or the week (for EL's updates)
# is another. EDGE_BUILDER=0 installs it all into the container instead, as CI
# does, whose machines keep no image.
#
# The package is installed once, in a container on the host's network. Each
# test then runs in a fresh container of the result with no network but its
# own loopback: the tests listen on fixed ports, so on the host's network two
# runs at once would take each other's (smoke, cfm-conf and panel-conf run side
# by side, and tools/test-images.sh runs every image so). The installed image
# is removed at the end.
#
# The repo is mounted read-only and copied inside, so the build never leaves
# root-owned files in the checkout. Needs docker (or podman: ENGINE=podman).
#
# Behind an HTTPS-only egress proxy (a cloud dev session): set EDGE_CA to the
# proxy's CA bundle; the container then trusts it and its dnf uses HTTPS
# baseurls instead of the (http) mirrorlist. Unset on a normal host / CI.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
usage="usage: $0 <8|9|10> build | $0 <8|9|10|deb> <smoke|cfm-conf|panel-conf|test-nginx|waf-verdict|waf-speed|waf-corpus|flow-speed>..."
EL="${1:?$usage}"
MODE="${2:?$usage}"
shift
ENGINE="${ENGINE:-docker}"
if [ "$EL" = deb ]; then
    # Docker Hub rate-limits anonymous pulls; mirror.gcr.io is Google's
    # mirror of its library images (debian, ubuntu), not rate-limited.
    IMAGE="${IMAGE:-mirror.gcr.io/library/debian:13}"
    OUT="${REPO_DIR}/dist/deb"
    [ "$MODE" != build ] || { echo "deb: only the tests (make deb builds the .deb)" >&2; exit 2; }
else
    IMAGE="${IMAGE:-quay.io/almalinuxorg/almalinux:${EL}}"
    OUT="${REPO_DIR}/dist/el${EL}"
fi

# SELinux hosts (EL with podman, e.g. the devbox) refuse unlabelled bind
# mounts: add the shared relabel option there.
Z=""
if [ "$ENGINE" = podman ] && command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then Z=",z"; fi
args=(-v "${REPO_DIR}:/src:ro${Z}")
# The package Release: the Makefile computes it once on the host; the
# container's own `make rpm` must use the same value.
[ -n "${BUILD_STAMP:-}" ] && args+=(-e BUILD_STAMP)
# AddressSanitizer + no pool (Makefile CFM_EDGE_ASAN=1): the build, and
# tests/test-nginx.sh, which then fails on any ASan report.
args+=(-e "CFM_EDGE_ASAN=${CFM_EDGE_ASAN:-0}")
# How many cases tests/test-nginx.sh runs at a time (unset: 4 per CPU).
[ -n "${TEST_NGINX_JOBS:-}" ] && args+=(-e TEST_NGINX_JOBS)
# CFM sets worker_rlimit_nofile 65535. Where the host allows it, give the
# container that much (EDGE_NOFILE=1048576); a sandbox that caps it lower
# refuses to even start the container, so it is opt-in.
[ -n "${EDGE_NOFILE:-}" ] && args+=(--ulimit "nofile=${EDGE_NOFILE}:${EDGE_NOFILE}")
ca=()
if [ -n "${EDGE_CA:-}" ]; then
    ca=(-e HTTPS_PROXY -e https_proxy -e EDGE_CA=1
        -v "${EDGE_CA}:/etc/pki/ca-trust/source/anchors/edge-ca.crt:ro")
    args+=("${ca[@]}")
fi

# shellcheck disable=SC2016  # expanded inside the container
prologue='
set -euo pipefail
if [ -n "${EDGE_CA:-}" ]; then
    update-ca-trust
    grep -q "^proxy=" /etc/dnf/dnf.conf || echo "proxy=${HTTPS_PROXY}" >> /etc/dnf/dnf.conf
    for f in /etc/yum.repos.d/almalinux*.repo; do
        sed -i -E "s|^mirrorlist=|#mirrorlist=|; s|^# ?baseurl=https?://|baseurl=https://|" "$f"
    done
fi
'

name="cfm-edge-test-$$-$RANDOM"
installed=""
logs=""
# shellcheck disable=SC2329  # the trap calls it
cleanup() {
    local n f
    trap '' INT TERM   # a second Ctrl-C would leave a container running
    # what the tests that did not end have said: which check hangs
    for f in ${logs:+"$logs"/*}; do [ ! -f "$f" ] || { echo "==> cut off: ${f##*/[0-9]-}"; cat "$f"; }; done
    # shellcheck disable=SC2046  # one word per job
    kill $(jobs -rp) 2>/dev/null || true
    for n in "$name" "$name-smoke" "$name-cfm-conf" "$name-panel-conf"; do
        "$ENGINE" kill "$n" >/dev/null 2>&1 || true   # at once: podman's rm -f waits 10 s first
        "$ENGINE" rm -f "$n" >/dev/null 2>&1 || true
    done
    [ -z "$installed" ] || "$ENGINE" rmi -f "$installed" >/dev/null 2>&1 || true
    [ -z "$logs" ] || rm -rf "$logs"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# In the background and waited for: a signal then ends this script at once,
# and cleanup takes the container with it.
run() { "$ENGINE" run --name "$name" "$@" & wait "$!"; }

if [ "$MODE" = build ]; then
    mkdir -p "$OUT"
    # Never leave an older build next to this one: smoke installs every
    # cfm-edge-<v>-<r>.x86_64.rpm it finds here.
    rm -f "$OUT"/cfm-edge*.rpm
    # What the build needs, into the container.
    # shellcheck disable=SC2016  # expanded inside the container
    needs='
        dnf -q -y install rpm-build make gcc git gnupg2 findutils binutils which xz >/dev/null
        . /src/versions.env
        # BuildRequires straight from the spec, with the same defines make uses.
        # EL8 rpmspec has no --with: define the bcond macro itself.
        bconds=(); [ "$CFM_EDGE_ASAN" = 1 ] && bconds=(--define "_with_asan 1")
        reqs=$(rpmspec -q --buildrequires \
            --define "nginx_version $NGINX_VERSION" --define "build_stamp 0" \
            --define "openssl_version x" --define "luajit_version x" --define "ndk_version x" \
            --define "lua_nginx_module_version x" --define "lua_resty_core_version x" \
            --define "lua_resty_lrucache_version x" --define "lua_cjson_version x" \
            --define "lua_resty_string_version x" --define "lua_resty_http_version x" \
            --define "rust_version x" "${bconds[@]}" \
            --define "edge_changelog_date $(LC_ALL=C date -u "+%a %b %d %Y")" /src/packaging/rpm/cfm-edge.spec)
        # shellcheck disable=SC2086
        dnf -q -y install $reqs >/dev/null
    '
    # shellcheck disable=SC2016
    toolchain='
        t="/src/SOURCES/rust-$RUST_VERSION-x86_64-unknown-linux-gnu.tar.xz"
        echo "$RUST_SHA256  $t" | sha256sum -c --quiet
        sh /src/packaging/rpm/install-rust.sh "$t" /opt/cfm-edge-rust
        dnf -q clean all
    '
    in="$IMAGE"
    first="$needs"
    if [ "${EDGE_BUILDER:-1}" != 0 ]; then
        "$ENGINE" image inspect "$IMAGE" >/dev/null 2>&1 || "$ENGINE" pull "$IMAGE"
        # shellcheck source=/dev/null
        . "$REPO_DIR/versions.env"
        week="$(date -u +%Gw%V)"
        # Everything the image is made from. A BuildRequires it lacked would
        # stop rpmbuild, and another toolchain the spec: neither goes unseen.
        base="$("$ENGINE" image inspect --format '{{.Id}}' "$IMAGE")"
        key="$({
            echo "$base $week ${CFM_EDGE_ASAN:-0} ${EDGE_CA:+ca} $RUST_SHA256"
            echo "$prologue$needs$toolchain"
            grep -E '^(BuildRequires:|%if|%else|%endif|%bcond)' "$REPO_DIR/packaging/rpm/cfm-edge.spec"
            cat "$REPO_DIR/packaging/rpm/install-rust.sh"
        } | sha256sum | cut -c1-16)"
        in="localhost/cfm-edge-builder:el$EL-$week-$key"
        if "$ENGINE" image inspect "$in" >/dev/null 2>&1; then
            echo "==> builder image: $in"
        else
            echo "==> builder image: making $in (the next builds of this week use it)"
            # the earlier weeks' first, for their room (one that a build
            # still uses is refused)
            for old in $("$ENGINE" images --format '{{.Repository}}:{{.Tag}}' | grep '^localhost/cfm-edge-builder:el' || true); do
                case "$old" in *"-$week-"*) ;; *) "$ENGINE" rmi "$old" >/dev/null 2>&1 || true ;; esac
            done
            # Not args: what -e sets stays in the image (a BUILD_STAMP would
            # be the next build's). A proxy's address does stay, where EDGE_CA
            # is set: the image is this host's alone.
            run --network host "${ca[@]}" -e "CFM_EDGE_ASAN=${CFM_EDGE_ASAN:-0}" \
                -v "${REPO_DIR}:/src:ro${Z}" "$IMAGE" bash -c "$prologue$needs$toolchain"
            # another build may have made it meanwhile: a second one under the
            # same name would leave the first without any, for good
            "$ENGINE" image inspect "$in" >/dev/null 2>&1 || "$ENGINE" commit "$name" "$in" >/dev/null
            "$ENGINE" rm "$name" >/dev/null
        fi
        first='export RUST_PREBUILT=/opt/cfm-edge-rust'
    fi

    # shellcheck disable=SC2016
    run --rm --network host "${args[@]}" -v "${OUT}:/out${Z:+:z}" "$in" bash -c "$prologue$first"'
        mkdir /work && tar -C /src --exclude=./build --exclude=./dist --exclude="./modules/*/target" -cf - . | tar -C /work -xpf - && cd /work
        make rpm
        cp -p dist/*.rpm /out/
        chown -R --reference=/src /out
    '
    ls -1 "$OUT"
    exit 0
fi

extra=""   # packages a test needs besides the common ones
for t in "$@"; do
    case "$EL:$t" in
    *:smoke) ;;
    *:cfm-conf|*:panel-conf|deb:flow-speed|deb:waf-speed|deb:waf-verdict|deb:waf-corpus)
        # CFM_DIR: a cfm checkout (default ../cfm next to this repo).
        CFM_DIR="${CFM_DIR:-$(cd "$REPO_DIR/.." && pwd)/cfm}"
        [ -f "$CFM_DIR/configs/cfm-edge.conf" ] || [ -f "$CFM_DIR/configs/openresty.conf" ] || { echo "CFM_DIR=$CFM_DIR is not a cfm checkout" >&2; exit 2; }
        case "$t" in waf-*|flow-*) extra="$extra python3" ;; esac
        [ "$t" != waf-verdict ] || [ -n "${BASE_DIR:-}" ] || { echo "waf-verdict compares with BASE_DIR=, another cfm checkout" >&2; exit 2; }
        [ "$t" != waf-corpus ] || [ -n "${CORPORA:-}" ] || { echo "waf-corpus needs CORPORA= (tools/waf-corpora.sh)" >&2; exit 2; }
        [ -z "${BASE_DIR:-}" ] || [ -f "$BASE_DIR/configs/cfm-waf.rules" ] || { echo "BASE_DIR=$BASE_DIR is not a cfm checkout" >&2; exit 2; } ;;
    deb:test-nginx)
        # Test::Nginx's Perl dependencies from the image's own signed archive
        # (EL has no Test::Base without EPEL); the framework is the pinned
        # tarball in SOURCES/, which tests/test-nginx.sh unpacks. ngtcp2-client:
        # an HTTP/3 client for two requests on one connection (cfm_tls_tuple.t).
        extra="$extra perl libtest-base-perl libtest-longstring-perl libipc-run-perl liblist-moreutils-perl libtext-diff-perl libwww-perl liburi-perl ngtcp2-client" ;;
    *) echo "unknown test for $EL: $t" >&2; exit 2 ;;
    esac
done

# The package plus what the tests use. The .deb with apt, which pulls its
# Depends; behind the proxy, apt reads the CA from the mounted file (no
# ca-certificates in the image yet) and the mirrors over HTTPS.
if [ "$EL" = deb ]; then
    PKG=deb
    ls "$OUT"/cfm-edge_*_amd64.deb >/dev/null 2>&1 || { echo "no .deb in $OUT; run: make package deb" >&2; exit 1; }
    # shellcheck disable=SC2016  # expanded inside the container
    install='
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if [ -n "${EDGE_CA:-}" ]; then
    printf "Acquire::https::Proxy \"%s\";\nAcquire::https::CAInfo \"/etc/pki/ca-trust/source/anchors/edge-ca.crt\";\n" "$HTTPS_PROXY" >/etc/apt/apt.conf.d/99edge-proxy
    for f in /etc/apt/sources.list.d/*.sources /etc/apt/sources.list; do
        [ -f "$f" ] && sed -i "s|http://|https://|g" "$f"
    done
fi
apt-get -qq update >/dev/null
# shellcheck disable=SC2086
apt-get -qq install -y --no-install-recommends curl openssl binutils logrotate $EXTRA_PKGS /pkgs/cfm-edge_*_amd64.deb >/dev/null
'
else
    PKG=rpm
    ls "$OUT"/cfm-edge-[0-9]*.x86_64.rpm >/dev/null 2>&1 || { echo "no rpm in $OUT; run: $0 $EL build" >&2; exit 1; }
    install="$prologue"'
dnf -q -y install --allowerasing curl procps-ng openssl binutils logrotate /pkgs/cfm-edge-[0-9]*.x86_64.rpm >/dev/null
'
fi

run --network host "${args[@]}" -e "EXTRA_PKGS=$extra" -v "${OUT}:/pkgs:ro${Z}" "$IMAGE" bash -c "$install"
installed="$("$ENGINE" commit "$name")"
"$ENGINE" rm "$name" >/dev/null

# one <test>: in a container of its own
one() {
    local rc=0 t="$1" own=(--rm --network none "${args[@]}") base n d dirs
    case "$t" in
    smoke)      run "${own[@]}" -e "CFM_EDGE_PKG=$PKG" "$installed" bash /src/tests/smoke.sh || rc=1 ;;
    cfm-conf)   run "${own[@]}" -v "${CFM_DIR}:/cfm:ro${Z}" "$installed" bash /src/tests/cfm-conf.sh /cfm || rc=1 ;;
    panel-conf) run "${own[@]}" -v "${CFM_DIR}:/cfm:ro${Z}" "$installed" bash /src/tests/panel-conf.sh /cfm || rc=1 ;;
    waf-*)      base=()
                [ -z "${BASE_DIR:-}" ] || base=(-v "${BASE_DIR}:/base:ro${Z}")
                base+=(-e "NOW_JUDGE=${NOW_JUDGE:-}" -e "BASE_JUDGE=${BASE_JUDGE:-}")
                [ -z "${BASE_BIN:-}" ] || base+=(-e BASE_BIN=/base-edge -v "${BASE_BIN}:/base-edge:ro${Z}")
                if [ "$t" = waf-corpus ]; then
                    dirs=""
                    for d in $CORPORA; do
                        [ -d "$d" ] || { echo "waf-corpus: no directory $d" >&2; exit 2; }
                        d="$(cd "$d" && pwd)"
                        n="$(basename "$d")"
                        [ "$n" != testcases ] || n="$(basename "$(dirname "$d")")"
                        base+=(-v "$d:/corpus/$n:ro${Z}"); dirs="$dirs /corpus/$n"
                    done
                    base+=(-e "CORPORA=$dirs")
                    [ -z "${OUT_DIR:-}" ] || base+=(-e OUT=/corpus-out -v "$(cd "$OUT_DIR" && pwd):/corpus-out${Z}")
                fi
                run "${own[@]}" -e ONLY -e SEED -e SECS -v "${CFM_DIR}:/cfm:ro${Z}" ${base[@]+"${base[@]}"} "$installed" \
                    bash /src/tools/waf-bench.sh "${t#waf-}" /cfm ${BASE_DIR:+/base} || rc=1 ;;
    flow-speed) base=(); [ -z "${BASE_DIR:-}" ] || base=(-v "${BASE_DIR}:/base:ro${Z}")
                [ -z "${BASE_BIN:-}" ] || base+=(-e BASE_BIN=/base-edge -v "${BASE_BIN}:/base-edge:ro${Z}")
                run "${own[@]}" -e ONLY -e FRONT -e ASK -e POST -e MIDDLE -e MIDDLE_BEFORE -e ANSWERS -e ANSWERS_BEFORE -v "${CFM_DIR}:/cfm:ro${Z}" ${base[@]+"${base[@]}"} "$installed" \
                    bash /src/tools/flow-bench.sh /cfm ${BASE_DIR:+/base} || rc=1 ;;
    test-nginx) run "${own[@]}" "$installed" bash /src/tests/test-nginx.sh || rc=1 ;;
    esac
    return "$rc"
}

# smoke, cfm-conf and panel-conf side by side: nearly all of their time is
# waiting. The rest after them, one by one: a measurement wants the machine.
side=()
alone=()
for t in "$@"; do
    case "$t" in
    cfm-conf) more=(cfm-conf panel-conf) ;;   # cPanel's ports: a container of its own
    smoke|panel-conf) more=("$t") ;;
    *) alone+=("$t"); continue ;;
    esac
    # once each: a container goes by its test's name
    for m in "${more[@]}"; do [[ " ${side[*]-} " == *" $m "* ]] || side+=("$m"); done
done
rc=0
if [ "${#side[@]}" -gt 1 ]; then
    logs="$(mktemp -d)"
    pids=()
    for i in "${!side[@]}"; do
        ( name="$name-${side[$i]}"; one "${side[$i]}" ) >"$logs/$i-${side[$i]}" 2>&1 &
        pids+=("$!")
    done
    for i in "${!side[@]}"; do
        wait "${pids[$i]}" || rc=1
        cat "$logs/$i-${side[$i]}"
        rm "$logs/$i-${side[$i]}"
    done
else
    alone=(${side[@]+"${side[@]}"} ${alone[@]+"${alone[@]}"})
fi
for t in ${alone[@]+"${alone[@]}"}; do one "$t" || rc=1; done
exit "$rc"
