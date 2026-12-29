#!/bin/bash
# waf-corpora.sh — get the labelled requests that `make waf-corpus` sends (tools/waf-corpus.py),
# and print where they are, one directory a line.
#
#   tools/waf-corpora.sh [blazehttp] [gotestwaf]      (default both; gotestwaf needs go)
#
# BlazeHTTP (github.com/chaitin/blazehttp, GPL-3.0): some 33,000 benign requests and 650 attacks.
# GoTestWAF (github.com/wallarm/gotestwaf, MIT): each attack through its encoders and into its
# places (URL, header, form, JSON, …); tools/waf-gotestwaf.go writes them out with GoTestWAF's own
# code, as its client would send them.
#
# Each at a pinned commit, into a cache outside this repository, and only read from there: never
# put their requests or code into it. Change a pin on purpose: another corpus is another number.
#
# CFM_CORPUS_CACHE=   the cache (default ${XDG_CACHE_HOME:-~/.cache}/cfm)
set -euo pipefail

BLAZEHTTP_REV=afc88a94d03db1cd52156c34c3c9c58053c9f658 # master, 2024-07-01
GOTESTWAF_REV=5daeba073823a57e79ba922beef0c2d92a8dd776 # master, 2026-10-28

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cache="${CFM_CORPUS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cfm}"
mkdir -p "$cache"
tmp="$(mktemp -d "$cache/tmp.XXXXXX")"
trap 'rm -rf "${tmp:?}"' EXIT

# fetch URL REV DIR: git gives that commit or fails, for its name is what it holds.
fetch() {
    [ ! -d "$3/testcases" ] || return 0
    echo "fetching $1 at $2" >&2
    git init -q "$tmp/src"
    git -C "$tmp/src" fetch -q --depth 1 "$1" "$2"
    git -C "$tmp/src" -c advice.detachedHead=false checkout -q FETCH_HEAD
    [ "$(git -C "$tmp/src" rev-parse HEAD)" = "$2" ] && [ -d "$tmp/src/testcases" ] || {
        echo "waf-corpora: $1 did not give $2 with its testcases/" >&2; exit 1; }
    mv -T "$tmp/src" "$3"
}

blazehttp() {
    local d="$cache/blazehttp-$BLAZEHTTP_REV"
    fetch https://github.com/chaitin/blazehttp.git "$BLAZEHTTP_REV" "$d"
    echo "$d/testcases"
}

gotestwaf() {
    command -v go >/dev/null || { echo "waf-corpora: gotestwaf needs go" >&2; exit 1; }
    local src="$cache/gotestwaf-$GOTESTWAF_REV" key out cmd
    fetch https://github.com/wallarm/gotestwaf.git "$GOTESTWAF_REV" "$src"
    # What shapes the bytes of its requests: the pin, the program that writes them, and Go's own
    # net/http.
    key="$( { echo "$GOTESTWAF_REV"; cat "$here/waf-gotestwaf.go"; go env GOVERSION; } | sha256sum | cut -c1-12)"
    out="$cache/gotestwaf-requests-$key"
    if [ ! -f "$out/manifest.tsv" ]; then
        echo "writing GoTestWAF's requests" >&2
        cmd="cmd/cfm-export"
        cp -r "$src" "$tmp/go"
        mkdir -p "$tmp/go/$cmd" "$tmp/out"
        # The ignore tag keeps the file out of every other build.
        sed '1{/^\/\/go:build ignore$/d}' "$here/waf-gotestwaf.go" >"$tmp/go/$cmd/main.go"
        (cd "$tmp/go" && GOWORK=off GOFLAGS=-mod=mod go run "./$cmd" testcases "$tmp/out") >&2
        mv -T "$tmp/out" "$out"
    fi
    echo "$out"
}

[ $# -gt 0 ] || set -- blazehttp gotestwaf
for c in "$@"; do
    case "$c" in
    blazehttp|gotestwaf) "$c" ;;
    *) echo "waf-corpora: no corpus $c (blazehttp, gotestwaf)" >&2; exit 2 ;;
    esac
done
