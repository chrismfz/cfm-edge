#!/bin/bash
# flow-bench.sh /path/to/cfm [/path/to/another-cfm] — what a request costs the whole edge, with CFM's real configuration and
# Lua, now and before a change (NATIVE-FLOW.md "It must not get slower"; BENCHMARKS.md).
#
# `make bench-flow BASE_DIR=…` runs it in a Debian container without a network (tools/container-build.sh); never on a node:
# it wants the CPU to itself, and ports 80 and 443. BASE_BIN=/path/to/cfm-edge: that binary runs the other checkout, for a
# change that needs a new cfm-edge.
#
# Each side is an edge of its own, one worker. In place of CFM's daemon and of the site there is an nginx that answers at
# once, so what is measured is the edge's. The time is the CPU of its worker, from /proc.
#
# ONLY='static;page'  only the requests with one of these in their name
# FRONT=compare|off    who takes the first steps in both checkouts (cfm_flow front; default: on, cfm-edge itself)
# ASK=compare|off      who asks the daemon in both (cfm_ask; default: on, cfm-edge itself)
# POST=compare|off     who keeps a challenged POST in the first (cfm_post; default: on, cfm-edge itself)
# MIDDLE=on|all|whole|off  who has a request from the first step to the last in the first (cfm_middle; default: compare, cfm.lua): on, a GET; all: one with a hit of the WAF too; whole: and
#                      one with a body
# MIDDLE_BEFORE=       the same of the other checkout
# ANSWERS=on|off       who does what follows for an answer of a site with the page cache on, in the first ($cfm_cache_answers; default: compare, cfm_cache.lua)
# ANSWERS_BEFORE=      the same of the other checkout
#
# It FAILS when a request is not answered as it should be, or an edge logs an error.
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
CFM="${1:?usage: $0 /path/to/cfm [/path/to/another-cfm]}"
BASE="${2:-}"
BIN="${BIN:-/usr/sbin/cfm-edge}"
BASE_BIN="${BASE_BIN:-$BIN}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for f in "$CFM/configs/cfm-edge.conf" ${BASE:+"$BASE/configs/cfm-edge.conf"} "$BIN" "$BASE_BIN"; do
    [ -f "$f" ] || { echo "flow-bench: no $f" >&2; exit 2; }
done
T="$(mktemp -d /tmp/cfm-flow-bench.XXXXXX)"
chmod 0755 "$T"
stop_all() {
    for p in "$T"/*/pid; do [ -s "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
    rm -rf "$T"
}
trap 'stop_all || true' EXIT
group="$(id -gn nobody)"
aff() { if [ "$(nproc)" -ge 4 ]; then echo "worker_cpu_affinity $1;"; fi; }
pin=(); [ "$(nproc)" -lt 4 ] || pin=(taskset -c 1)

mkdir -p "$T/site/logs" "$T/pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=www.example.gr" -keyout "$T/pem/privkey.pem" -out "$T/pem/fullchain.pem" 2>/dev/null
# What is excluded from the WAF: nine entries, the most that a node has (2026-12), none of them for what is asked. The
# daemon's file has them for cfm-edge; a CFM from before 2026-12-31 asks the daemon.
excl="" excl_json=""
for i in 1 2 3; do
    excl+="e host all 0 0 0 0 0 off$i.example.gr"$'\n'; excl_json+='{"type":"host","value":"off'$i'.example.gr"},'
done
for i in 1 2 3 4 5 6; do
    excl+="e path rules 0 1 1 0 0 /wp-json/wp/v2/p$i"$'\n'"r 701"$'\n'"s shop$i.example.gr"$'\n'
    excl_json+='{"type":"path","value":"/wp-json/wp/v2/p'$i'","rule_ids":[701],"scope_hosts":["shop'$i'.example.gr"]},'
done
excl+="end 9"; excl_json="${excl_json%,}"
about="1 $(date +%s)"
printf 'CFMEXCL1 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$excl" | sha256sum | cut -d' ' -f1)" "$excl" >"$T/waf-excludes.policy"
# The site, and the daemon: it allows everybody but one host.
cat >"$T/site/n.conf" <<N
user nobody $group; worker_processes 1; pid $T/site/pid; error_log $T/site/logs/e.log warn; $(aff 1000)
events { worker_connections 4096; }
http {
  access_log off; keepalive_requests 1000000; client_max_body_size 0;
  map \$arg_host\$arg_ua \$said { default '{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}'; "~^refused" '{"clrrv":0,"ip_action":"block","vhost_action":"allow"}'; "~unsolved" '{"clrrv":0,"ip_action":"allow","vhost_action":"challenge"}'; }
  server { listen 127.0.0.1:80; listen 127.0.0.1:443 ssl; ssl_certificate $T/pem/fullchain.pem; ssl_certificate_key $T/pem/privkey.pem;
    location / { add_header Cache-Control "max-age=600"; default_type text/css; return 200 "body{color:#123456}\n"; }
    location /ad/ { add_header Set-Cookie "_ga=GA1.2.1234567890.1767312345; expires=Sat, 01 Jan 2028 00:00:00 GMT; path=/"; return 200 "a page\n"; }
    location /own/ { add_header Set-Cookie "PHPSESSID=0123456789abcdef0123456789; path=/; HttpOnly"; return 200 "a page\n"; } }
  server { listen unix:$T/daemon.sock; default_type application/json;
    location = /nginx/decision { return 200 \$said; }
    location = /nginx/ippolicy { return 200 '{"action":"","armed":false,"ttl":30}'; }
    location = /nginx/waf/excludes { return 200 '{"entries":[$excl_json],"seq":1}'; }
    location / { return 200 '{}'; } }
}
N
"$BIN" -p "$T/site" -c "$T/site/n.conf"

# edge NAME PLAIN TLS BIN CFM
edge() {
    local r="$T/$1" plain="$2" tls="$3" bin="$4" cfm="$5"
    mkdir -p "$r"/{conf,logs,lib/lua,lib/nginx,lib/certs/selfsigned,run,cache}
    cp "$T"/pem/*.pem "$r/lib/certs/selfsigned/"
    cp "$cfm"/configs/lua/*.lua "$r/lib/lua/"
    cp /etc/cfm-edge/mime.types "$cfm/configs/challenge_waf_bypass.conf" "$cfm/configs/cfm-waf.rules" "$cfm/configs/trusted_proxies.conf" "$r/conf/"
    # a visitor who is not this machine: what 127.0.0.77 sends is of the address it names, as from Cloudflare
    echo 'set_real_ip_from 127.0.0.77;' >>"$r/conf/trusted_proxies.conf"
    echo "cfm_waf_rules $r/conf/cfm-waf.rules;" >"$r/conf/cfm-waf.conf"
    echo 'cfm_body on;' >"$r/conf/cfm-body.conf"
    : >"$r/conf/cfm-panel-listeners.conf"
    echo "\"~.\" ${FRONT:-on};" >"$r/conf/cfm-flow.conf"
    # (step 2 and 3 decide everywhere since 2026-12-31: on on both sides, where the other knows them)
    echo "\"~.\" ${ASK:-on};" >"$r/conf/cfm-ask.conf"
    # (bodies are cfm-edge's only where the POSTs are kept here)
    [ "$1" != now ] && [ "${MIDDLE_BEFORE:-}" != whole ] || echo "\"~.\" ${POST:-on};" >"$r/conf/cfm-post.conf"
    if [ "$1" = now ]; then echo "\"~.\" ${MIDDLE:-compare};"; else echo "\"~.\" ${MIDDLE_BEFORE:-compare};"; fi >"$r/conf/cfm-middle.conf"
    # (a checkout from before it has no such map, and takes no notice)
    if [ "$1" = now ]; then echo "\"~.\" ${ANSWERS:-compare};"; else echo "\"~.\" ${ANSWERS_BEFORE:-compare};"; fi >"$r/conf/cfm-answers.conf"
    local rows about
    rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 3600' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; if grep -qa cfm_waf_settings_v1 "$bin"; then echo 'w on'; echo 'end 7'; else echo 'end 6'; fi)"
    about="1 $(date +%s)"
    printf 'CFMNODE1 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$rows" >"$r/lib/edge-node.policy"
    echo 'return "0123456789abcdef0123456789abcdef"' >"$r/lib/lua/cfm_bridge_token.lua"
    echo 'return { clearance_refresh = true, cookie_life_sec = 3600,
      post_clearance_cadence = true, fp_policy = true, site_cache = true, micro_cache_enforce = true, waf_judge = "native", waf_test_ips = {} }' >"$r/lib/lua/cfm_bridge_config.lua"
    python3 -I "$HERE/flow-speed.py" files "$cfm/scripts/tests/fixtures/edge_tables.bin" "$r/lib"
    cp "$T/waf-excludes.policy" "$r/lib/"
    local paths=(-e "s#/var/run/cfm/cfm_nginx.sock#$T/daemon.sock#g" -e "s#/var/lib/cfm/#$r/lib/#g" -e "s#/run/cfm/cfm_nginx.sock#$T/daemon.sock#g" -e "s#/run/cfm/#$r/run/#g")
    sed -i "${paths[@]}" "$r"/lib/lua/*.lua
    sed "${paths[@]}" -e "s#/etc/cfm-edge/#$r/conf/#g" -e "s#/var/log/cfm-edge/#$r/logs/#g" -e "s#/var/cache/nginx/#$r/cache/#g" \
        -e "s#^user cfm;#user nobody $group; pid $r/pid; $(aff 0100)#" -e 's#^worker_processes .*#worker_processes 1;#' \
        -e '/^worker_rlimit_nofile /d' -e "s#listen 9080;#listen 127.0.0.1:$plain;#" -e "s#listen 9043 ssl;#listen 127.0.0.1:$tls ssl;#" -e '/listen 9043 quic/d' \
        "$cfm/configs/cfm-edge.conf" >"$r/conf/nginx.conf"
    chown -R nobody "$r/lib/nginx" "$r/cache" "$r/run"
    "$bin" -p "$r" -c "$r/conf/nginx.conf"
}
edge now 19080 19043 "$BIN" "$CFM"
[ -z "$BASE" ] || edge before 29080 29043 "$BASE_BIN" "$BASE"
for r in "$T"/*/; do
    for _ in $(seq 50); do [ -s "$r/pid" ] && break; case "$r" in */pem/) break ;; esac; sleep 0.1; done
done
sleep 2.5   # both have read the daemon's files
"${pin[@]}" python3 -I "$HERE/flow-speed.py" run "$T/now/pid" 19080 19043 ${BASE:+"$T/before/pid" 29080 29043}
# who had them, in the first: a bench of cfm-edge's whole way that cfm.lua answered says nothing
who="$(curl -s -m 5 -H 'X-CFM-Token: 0123456789abcdef0123456789abcdef' http://127.0.0.1:19080/cfm-admin/native-stats | grep -oE '"(get|left|hit|body)_[a-z_]+":[1-9][0-9]*' | tr -d '"' | paste -sd' ' || true)"
echo; echo "Requests of the first by cfm-edge from the first step to the last (get_), and why the others were cfm.lua's (left_): ${who:-none}"
did="$(curl -s -m 5 -H 'X-CFM-Token: 0123456789abcdef0123456789abcdef' http://127.0.0.1:19080/cfm-admin/native-stats | grep -oE '"answers":\{[^}]*\}' || true)"
echo "What followed for the answers of pages that may be stored, in the first: ${did:-not reported}"
if grep -qE '"(differ|failed|none)":[1-9]' <<<"$did"; then echo "flow-bench: an answer was not done as cfm_cache.lua does it" >&2; exit 1; fi
if [[ "${MIDDLE:-}" = @(on|all|whole) ]] && ! grep -q 'get_site:' <<<"$who"; then echo "flow-bench: MIDDLE=on, and cfm-edge had none" >&2; exit 1; fi
# (nobody listens for the log's lines, and there is no site's certificate)
said="$(cat "$T/now/logs/error.log" ${BASE:+"$T/before/logs/error.log"} | awk '/\[(error|crit|alert|emerg)\]/ && !/ingest\.sock|cfm_certs_/' )"
if [ -n "$said" ]; then
    head -5 <<<"$said"; echo "flow-bench: an edge logged this" >&2; exit 1
fi
