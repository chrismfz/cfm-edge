#!/bin/bash
# cfm-conf.sh — run CFM's REAL edge config and Lua on an installed cfm-edge.
#
#   tests/cfm-conf.sh /path/to/cfm-checkout
#
# This is the contract between the two repos: when CFM adds a directive, a
# module or a Lua dependency the edge does not have, THIS fails, not a node.
#
#   1. render cfm's configs/cfm-edge.conf (the config the package runs on
#      every node; configs/openresty.conf on a cfm checkout older than it) into
#      a scratch prefix (paths only: /etc/cfm-edge, /var/log/cfm-edge,
#      /usr/local/openresty/nginx, /var/lib/cfm, /var/cache/nginx are moved;
#      `user cfm` becomes nobody and its group; a pid line in the prefix is
#      added where the config leaves the pid to the package; nothing else is
#      edited) and `-t` it;
#   2. start it and send HTTP (9080) and HTTPS (9043, h2) requests through
#      cfm.lua; the CFM daemon is absent, so this proves the Lua LOADS and runs
#      its fail paths, not what it decides; then a traffic mix (WAF payloads,
#      huge headers, odd methods, uploads, raw HTTP/1.x) that must all be
#      answered;
#   3. `require` every configs/lua module inside real nginx (the same
#      "LuaJIT require smoke-test of all modules" CFM's release checklist asks).
#
# In the ASan build (CFM_EDGE_ASAN=1) any ASan report fails the run (asan.sh).
#
# Run as root where 9080/9043/9097 are free. Never touches /etc/cfm-edge or
# /var/lib/cfm.
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

CFM="${1:?usage: $0 /path/to/cfm-checkout}"
BIN="${BIN:-/usr/sbin/cfm-edge}"
# cfm-edge.conf is what adopted nodes run (CFM's source since 2026-12-13, when
# it dropped OpenResty); openresty.conf only for a cfm checkout without it.
if [ -z "${CONF_SRC:-}" ]; then
    CONF_SRC="$CFM/configs/cfm-edge.conf"
    [ -f "$CONF_SRC" ] || CONF_SRC="$CFM/configs/openresty.conf"
fi
[ -f "$CONF_SRC" ] || { echo "no $CONF_SRC" >&2; exit 2; }

fail=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; fail=1; }
check(){ local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

# `user nobody;` alone means group nobody: EL has it, Debian / Ubuntu do not.
NOBODY_GROUP="$(id -gn nobody 2>/dev/null || echo nobody)"

R="$(mktemp -d /tmp/cfm-edge-cfmconf.XXXXXX)"
stop_all() {   # and wait for both masters to go: their workers' ASan reports are written by then
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop >/dev/null 2>&1 || true
    "$BIN" -p "$R/req" -c "$R/req/nginx.conf" -s stop >/dev/null 2>&1 || true
    for _ in $(seq 1 50); do [ -s "$R/logs/nginx.pid" ] || [ -s "$R/req/logs/nginx.pid" ] || break; sleep 0.1; done
}
# ASan reports live in $R: printed before it goes, on every exit (asan.sh).
trap 'stop_all; asan_check >/dev/null || true; rm -rf "$R"' EXIT
mkdir -p "$R"/{conf,logs,lua-legacy,cache,lib/lua,lib/nginx,lib/certs/selfsigned,req/logs}
chmod 0755 "$R"
# The ASan build (CFM_EDGE_ASAN=1): any ASan report fails the run (asan.sh);
# a worker it stops logs "exited on signal", an [alert] the checks below fail.
# shellcheck source=tests/asan.sh
. "$(dirname "$0")/asan.sh"
asan_setup "$BIN" "$R"
# Which rules of CFM's file this engine may leave out (NATIVE-WAF.md).
# shellcheck source=tests/waf-tolerance.sh
. "$(dirname "$0")/waf-tolerance.sh"

cp -p "$CFM"/configs/lua/*.lua "$R/lib/lua/"
# The Lua names a few daemon-written files by absolute path (the sslcollector
# token): point the copies at the scratch prefix too, and stand in for the
# daemon's token so sslcollector loads and the TLS path can be exercised.
sed -i "s#/var/lib/cfm/#$R/lib/#g" "$R"/lib/lua/*.lua
printf 'return "%s"\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$R/lib/lua/cfm_token.lua"
cp -p "$CFM"/configs/trusted_proxies.conf "$CFM"/configs/challenge_waf_bypass.conf "$R/conf/"
cp -p /etc/cfm-edge/mime.types "$R/conf/"
# Rendered by the daemon (DNAT on). Here one listener on a panel port, without
# the Lua's ClientHello hook, as those are: it says whose fingerprint CFM's
# readers get there (below, "the panel ports").
cat >"$R/conf/cfm-panel-listeners.conf" <<EOF
server {
    listen 127.0.0.1:12083 ssl;
    ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
    ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
    access_log off;
    location / { content_by_lua_block {
        local m = require "cfm_ja4"
        ngx.say(m.lookup() or "none", " ", m.lua_lookup() or "none", " ", ngx.var.cfm_ja4 or "none")
    } }
}
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=cfm-edge-selftest" \
    -keyout "$R/lib/certs/selfsigned/privkey.pem" -out "$R/lib/certs/selfsigned/fullchain.pem" >/dev/null 2>&1
chmod -R a+rX "$R/lib" "$R/conf"

sed -e "s#/etc/cfm-edge/#$R/conf/#g" \
    -e "s#/var/log/cfm-edge/#$R/logs/#g" \
    -e "s#/usr/local/openresty/nginx/conf/#$R/conf/#g" \
    -e "s#/usr/local/openresty/nginx/logs/#$R/logs/#g" \
    -e "s#/usr/local/openresty/nginx/lua/#$R/lua-legacy/#g" \
    -e "s#/var/lib/cfm/#$R/lib/#g" \
    -e "s#/var/cache/nginx/#$R/cache/#g" \
    -e "s#^user cfm;#user nobody $NOBODY_GROUP;#" \
    "$CONF_SRC" >"$R/conf/nginx.conf"
# cfm-edge.conf has no pid line (the package's compiled --pid-path, its unit's
# PIDFile=, owns it): without one here the test master would write the LIVE
# pid file. Put it in the prefix, where the start/stop below look for it.
if ! grep -qE '^[[:space:]]*pid[[:space:]]' "$R/conf/nginx.conf"; then
    sed -i "0,/^user /s#^user .*#&\npid $R/logs/nginx.pid;#" "$R/conf/nginx.conf"
fi
grep -qE "^[[:space:]]*pid[[:space:]]+$R/logs/nginx\.pid;" "$R/conf/nginx.conf" \
    || { bad "the test config's pid is not in the scratch prefix"; grep -nE '^[[:space:]]*pid' "$R/conf/nginx.conf"; exit 1; }

echo "== cfm config ($(basename "$CONF_SRC")) on $("$BIN" -v 2>&1)"
left="$(grep -nE '/usr/local/openresty|/etc/angie|/etc/cfm-edge|/var/log/cfm-edge|/var/lib/cfm/|/var/lib/cfm-edge|/run/' "$R/conf/nginx.conf" | grep -vE '^\s*[0-9]+:\s*#' || true)"
# A live path left in the config would make -t read (or miss) THIS host's file:
# map every new prefix in the sed above instead.
if [ -n "$left" ]; then bad "CFM config names live paths the test does not map:"; echo "$left" | sed 's/^/        /'; exit 1; fi
# ngx_cfm is in every build. First CFM's config as most nodes run it, the
# module in and cfm_body off everywhere: -t, a start, and requests with
# bodies, answered. The drop-in is there WITHOUT its `cfm_body on;` (its log
# lines only), so the empty facts log proves the variable stays empty off. Then with the module ON,
# through the operator's drop-in exactly as modules/ngx_cfm/README.md writes
# it, which CFM's config includes as cfm-body.con[f], for everything below. A
# CFM config without that include could never turn the module on: fail. A
# binary without the module fails too.
NGX_CFM=0
# Phase 4c step B (NATIVE-CERTS.md): CFM's config holds the store's directive
# itself, own=on with no Lua behind it, instead of including a drop-in.
CERTS_SHIPPED=0
if grep -qE "^[[:space:]]*cfm_certs_shadow[[:space:]]+$R/lib/sslcollector/dump\.json[[:space:]][^;#]*own=on([[:space:]][^;#]*)?;" "$R/conf/nginx.conf"; then CERTS_SHIPPED=1
elif grep -qE '^[[:space:]]*cfm_certs_shadow[[:space:]]' "$R/conf/nginx.conf"; then
    bad "CFM's config has a cfm_certs_shadow line this test does not know: its certificate checks would not run"
elif ! grep -qE "^[[:space:]]*include[[:space:]]+$R/conf/cfm-certs\.con\[f\];" "$R/conf/nginx.conf" && ! grep -q ssl_certificate_by_lua "$R/conf/nginx.conf"; then
    bad "CFM's config has no certificate store at all, neither cfm-edge's nor the Lua's"
fi
if ! grep -q 'modules/ngx_cfm' <<<"$("$BIN" -V 2>&1)"; then
    bad "the binary has no ngx_cfm (every build has it)"
else
    NGX_CFM=1
    if grep -qE "^[[:space:]]*include[[:space:]]+$R/conf/cfm-body\.con\[f\];" "$R/conf/nginx.conf"; then
        cat >"$R/conf/cfm-body.conf" <<EOF
log_format cfm_body '\$time_iso8601 \$remote_addr \$host \$request_method \$request_uri \$cfm_body_facts';
map \$cfm_body_facts \$cfm_body_log { "" 0; default 1; }
access_log $R/logs/body_facts.log cfm_body if=\$cfm_body_log;
EOF
        if "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t 2>"$R/t.out"; then ok "ngx_cfm off: -t on the real CFM config"; else
            bad "ngx_cfm off: -t on the real CFM config"; cat "$R/t.out"; exit 1; fi
        "$BIN" -p "$R" -c "$R/conf/nginx.conf"
        for _ in $(seq 1 50); do [ -s "$R/logs/nginx.pid" ] && break; sleep 0.1; done
        check "ngx_cfm off: started" test -s "$R/logs/nginx.pid"
        { head -c 65536 /dev/zero | tr '\0' 'A'; printf '<?php system($_GET[c]); ?>'; } >"$R/off.jpg"
        off_codes=""
        for p in 9080 9043; do
            off_codes="$off_codes $(curl -sk -o /dev/null -w '%{http_code}' --resolve example.com:$p:127.0.0.1 \
                -F "f=@$R/off.jpg;filename=a.jpg;type=image/jpeg" "$( [ $p = 9043 ] && echo https || echo http )://example.com:$p/upload" || true)"
            off_codes="$off_codes $(curl -sk -o /dev/null -w '%{http_code}' --resolve example.com:$p:127.0.0.1 \
                -H 'Transfer-Encoding: chunked' --data-binary "@$R/off.jpg" "$( [ $p = 9043 ] && echo https || echo http )://example.com:$p/upload" || true)"
        done
        echo "  ngx_cfm off: uploads answered:$off_codes"
        check "ngx_cfm off: every upload answered" bash -c "[[ '$off_codes' =~ ^(\ [1-5][0-9][0-9]){4}$ ]]"
        "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop >/dev/null 2>&1 || true
        for _ in $(seq 1 50); do [ -s "$R/logs/nginx.pid" ] || break; sleep 0.1; done
        check "ngx_cfm off: stopped" test ! -s "$R/logs/nginx.pid"
        check "ngx_cfm off: the facts log was opened" test -e "$R/logs/body_facts.log"
        check "ngx_cfm off: and stayed empty (no facts with cfm_body off)" test ! -s "$R/logs/body_facts.log"
        cat >"$R/conf/cfm-body.conf" <<EOF
cfm_body on;
log_format cfm_body '\$time_iso8601 \$remote_addr \$host \$request_method \$request_uri \$cfm_body_facts';
map \$cfm_body_facts \$cfm_body_log { "" 0; default 1; }
access_log $R/logs/body_facts.log cfm_body if=\$cfm_body_log;
EOF
        ok "ngx_cfm: the README's drop-in is in place (cfm-body.con[f])"
    else
        bad "ngx_cfm build, but CFM's config has no include of /etc/cfm-edge/cfm-body.con[f]: the module could never be turned on"
    fi
    # The certificate store's shadow drop-in, as the canaries carry it (its
    # two zones next to every zone of CFM's config), on a file that is not
    # there: it says so at warn and keeps nothing loaded. A CFM config
    # without the include runs as before (an older CFM).
    if grep -qE "^[[:space:]]*include[[:space:]]+$R/conf/cfm-certs\.con\[f\];" "$R/conf/nginx.conf"; then
        echo "cfm_certs_shadow $R/no-sslcollector/dump.json;" >"$R/conf/cfm-certs.conf"
        ok "ngx_cfm: the certificate store's shadow drop-in is in place (cfm-certs.con[f])"
    elif [ "$CERTS_SHIPPED" = 1 ]; then
        # no file for it yet: a new node before the daemon's first snapshot
        ok "ngx_cfm: CFM's config has the certificate store itself (own=on)"
    else
        echo "  note: CFM's config has no include of /etc/cfm-edge/cfm-certs.con[f] (an older CFM): the store's drop-in not tried"
    fi
    # The native WAF engine (NATIVE-WAF.md): CFM's drop-in as `cfm edge waf
    # on` writes it, on CFM's own rules file, so this binary's engine loads
    # every rule CFM ships (checked on the -t below). A CFM without the
    # include or the file runs as before (an older CFM).
    WAF_RULES=""
    if grep -qE "^[[:space:]]*include[[:space:]]+$R/conf/cfm-waf\.con\[f\];" "$R/conf/nginx.conf" \
        && [ -f "$CFM/configs/cfm-waf.rules" ]; then
        cp -p "$CFM/configs/cfm-waf.rules" "$R/conf/cfm-waf.rules"
        # the drop-in as CFM writes it, plus a log of $cfm_waf_hits for the
        # checks below (positive evidence: the engine's own line)
        cat >"$R/conf/cfm-waf.conf" <<EOF
cfm_waf_rules $R/conf/cfm-waf.rules;
log_format cfm_waf_t '\$request_method \$request_uri \$cfm_waf_hits';
map \$cfm_waf_hits \$cfm_waf_t_log { "" 0; default 1; }
access_log $R/logs/waf_hits.log cfm_waf_t if=\$cfm_waf_t_log;
EOF
        WAF_RULES=1
        ok "ngx_cfm: the native WAF engine's drop-in is in place (cfm-waf.con[f], CFM's rules)"
    else
        echo "  note: CFM's config has no include of /etc/cfm-edge/cfm-waf.con[f] or no configs/cfm-waf.rules (an older CFM): the native WAF engine not tried"
    fi
    # The country and ASN table (NATIVE-GEO.md): CFM's drop-in as `cfm edge
    # geo on` writes it, on a table CFM's own code made (the fixture its tests
    # pin). Read back below through CFM's Lua. A CFM without the include or
    # the Lua's half runs as before (an older CFM).
    GEO=""
    if grep -qE "^[[:space:]]*include[[:space:]]+$R/conf/cfm-geo\.con\[f\];" "$R/conf/nginx.conf" \
        && [ -f "$CFM/configs/lua/cfm_native.lua" ]; then
        geo_table="$CFM/internal/edgegeo/testdata/both.bin"
        if [ -f "$geo_table" ]; then
            install -m 0644 "$geo_table" "$R/lib/edge-geo.bin"
            # shellcheck disable=SC2016  # nginx's variable
            printf 'cfm_geo_table %s;\nmap 1 $cfm_geo_native { default on; }\n' "$R/lib/edge-geo.bin" >"$R/conf/cfm-geo.conf"
            GEO=1
            ok "ngx_cfm: the country and ASN table's drop-in is in place (cfm-geo.con[f], a table of CFM's)"
        else
            bad "ngx_cfm: CFM reads the country and ASN table, but has no internal/edgegeo/testdata/both.bin"
        fi
    else
        echo "  note: CFM's config has no include of /etc/cfm-edge/cfm-geo.con[f] (an older CFM): the table not tried"
    fi
fi
if "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t 2>"$R/t.out"; then ok "-t on the real CFM config"; else
    bad "-t on the real CFM config"; cat "$R/t.out"; exit 1; fi
if [ -n "${WAF_RULES:-}" ]; then
    # The line `cfm edge waf on` reads: every rule CFM ships loads here, but
    # one whose engine_min is above this binary's engine (a CFM newer than
    # this cfm-edge: expected, its Lua decides). waf-tolerance.sh.
    wl="$(grep -o 'ngx_cfm: cfm_waf_rules .*' "$R/t.out" | head -1 || true)"
    echo "  ${wl:-no load line}"
    if wl_bad="$(waf_tolerance "$R/conf/cfm-waf.rules" "$wl")"; then
        ok "native WAF: -t prints the load line, every rule of CFM's file this engine is for loaded"
    else
        bad "native WAF: the load line is not right for CFM's file: $wl_bad"
    fi
    # And that check on this binary's own lines: a rule for a later engine is
    # let pass, whatever reason the engine gives (engine 1: "unknown field
    # legs"); the same rule claiming this engine is not; both hold in a line
    # nginx cut.
    wl_e="$(grep -oE ' engine=[0-9]+ ' <<<"$wl" | grep -oE '[0-9]+' || echo 0)"
    mkdir -p "$R/tol"
    tol_rule() {   # <id> <engine_min>: a rule no engine up to this one can run
        printf '{"id": %d, "rev": 1, "engine_min": %d, "phase": "body", "legs": [{"tag": "T%d", "where": [{"t": "raw"}], "head": 2048, "match": [{"op": "pm", "v": ["<?php"]}]}], "field_no_engine_has": 1}' "$1" "$2" "$1"
    }
    tol_line() {   # stdin: the rules after one this engine runs; its load line
        { printf '{"version": 1, "engine_min": 1, "window": 32768, "rules": [\n{"id": 416, "rev": 1, "tag": "BODY_IS_", "engine_min": 1, "phase": "body", "where": [{"t": "raw_head"}], "match": [{"op": "check", "v": "php_file_start"}]}'
          cat; printf '\n]}\n'; } >"$R/tol/t.rules"
        printf 'pid %s/tol/nginx.pid;\nerror_log %s/tol/error.log warn;\nevents {}\nhttp { cfm_waf_rules %s/tol/t.rules; }\n' "$R" "$R" "$R" >"$R/tol/nginx.conf"
        "$BIN" -p "$R/tol" -c "$R/tol/nginx.conf" -t 2>&1 | grep -o 'ngx_cfm: cfm_waf_rules .*' | head -1
    }
    tol() {   # <what> <pass|the refusal's text> <regex the line must match>, the rules on stdin
        local line out
        line="$(tol_line || true)"
        if ! [[ "$line" =~ $3 ]]; then bad "native WAF, tolerance: $1: the line is not the case: ${line:-none}"; return; fi
        if out="$(waf_tolerance "$R/tol/t.rules" "$line")"; then
            if [ "$2" = pass ]; then ok "native WAF, tolerance: $1: accepted"; else bad "native WAF, tolerance: $1: accepted: $line"; fi
        elif [ "$2" != pass ] && [[ "$out" == *"$2"* ]]; then ok "native WAF, tolerance: $1: refused ($out)"
        else bad "native WAF, tolerance: $1: $out"; fi
    }
    tol "a rule with legs for engine $((wl_e + 1))" pass ' loaded=1 not_loaded=402:' \
        <<<", $(tol_rule 402 $((wl_e + 1)))"
    tol "the same rule for engine $wl_e, left out" "rule 402 left out" ' loaded=1 not_loaded=402:' \
        <<<", $(tol_rule 402 "$wl_e")"
    # 80 rules left out: the line ends before the last of them
    newer="$(for i in $(seq 9001 9080); do printf ', '; tol_rule "$i" $((wl_e + 1)); done)"
    tol "80 rules for a later engine, the line cut" pass ' loaded=1 not_loaded=9001:' <<<"$newer"
    if grep -q '9080:' <<<"$(tol_line <<<"$newer")"; then bad "native WAF, tolerance: nginx no longer cuts a line of 80 rules left out: use more"; fi
    tol "one of this engine's past the cut" "loaded=1, the file has 2 rules" ' loaded=1 not_loaded=9001:' \
        <<<"$newer, $(tol_rule 402 "$wl_e")"
fi

"$BIN" -p "$R" -c "$R/conf/nginx.conf"
for _ in $(seq 1 50); do [ -s "$R/logs/nginx.pid" ] && break; sleep 0.1; done
check "started" test -s "$R/logs/nginx.pid"

code80="$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: example.com' http://127.0.0.1:9080/ || true)"
code443="$(curl -sk -o /dev/null -w '%{http_code} %{http_version}' --http2 --resolve example.com:9043:127.0.0.1 https://example.com:9043/ || true)"
echo "  http  :9080 -> $code80"
echo "  https :9043 -> $code443"
check "HTTP answered through cfm.lua" bash -c "[[ '$code80' =~ ^[1-5][0-9][0-9]$ ]]"
check "HTTPS/h2 answered through cfm.lua" bash -c "[[ '$code443' =~ ^[1-5][0-9][0-9]\ 2$ ]]"
# A traffic mix through CFM's whole request path (cfm.lua, the WAF, the
# challenge and cache locations), on HTTP/1.1 and h2: what a node sees in an
# hour, in a few dozen requests. Each must get an answer (000 = the worker
# closed the connection: a crash, which the [alert] check below also fails);
# the codes themselves are the daemon-less fail paths and are not checked.
# In the ASan build (CFM_EDGE_ASAN=1) this is what ASan watches.
mix_fail=""
mix() {   # mix <label> <curl args...>
    local label="$1" code; shift
    code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$@" || true)"
    [[ "$code" =~ ^[1-5][0-9][0-9]$ ]] || mix_fail="$mix_fail $label($code)"
}
long="$(head -c 6000 /dev/zero | tr '\0' 'a')"
cookie="c=$(head -c 6000 /dev/zero | tr '\0' 'b')"
hdrs=(); for i in $(seq 1 60); do hdrs+=(-H "X-Mix-$i: $i"); done
{ head -c 200000 /dev/zero | tr '\0' 'C'; } >"$R/big.bin"
printf '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName></methodCall>' >"$R/x.xml"
for p in 9080 9043; do
    if [ $p = 9043 ]; then u="https://example.com:$p"; v=(--http2); else u="http://example.com:$p"; v=(); fi
    r=(--resolve "example.com:$p:127.0.0.1" "${v[@]}")
    mix "sqli:$p"      "${r[@]}" "$u/?id=1%27%20OR%201%3D1--%20"
    mix "xss:$p"       "${r[@]}" "$u/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
    mix "traverse:$p"  "${r[@]}" --path-as-is "$u/static/../../etc/passwd"
    mix "login:$p"     "${r[@]}" -d 'log=admin&pwd=x%27--' "$u/wp-login.php"
    mix "xmlrpc:$p"    "${r[@]}" -H 'Content-Type: text/xml' --data-binary "@$R/x.xml" "$u/xmlrpc.php"
    mix "longuri:$p"   "${r[@]}" "$u/$long"
    mix "headers:$p"   "${r[@]}" "${hdrs[@]}" -H "Cookie: $cookie" "$u/"
    mix "challenge:$p" "${r[@]}" "$u/__cfm_challenge?next=%2F"
    mix "verify:$p"    "${r[@]}" -d 'junk=1' "$u/__cfm_verify"
    mix "static:$p"    "${r[@]}" "$u/a/b/style.css?v=1"
    mix "image:$p"     "${r[@]}" -H 'Range: bytes=0-99' "$u/img/x.jpg"
    mix "head:$p"      "${r[@]}" -I "$u/"
    mix "options:$p"   "${r[@]}" -X OPTIONS "$u/"
    mix "propfind:$p"  "${r[@]}" -X PROPFIND "$u/dav/"
    mix "chunked:$p"   "${r[@]}" -H 'Transfer-Encoding: chunked' --data-binary "@$R/big.bin" "$u/upload"
    mix "php-ext:$p"   "${r[@]}" -F "f=@$R/x.xml;filename=a.php.jpg;type=image/jpeg" "$u/wp-admin/admin-ajax.php"
    mix "admin:$p"     "${r[@]}" -H 'Authorization: Basic YTpi' "$u/wp-admin/"
done
# Raw HTTP/1.x: no Host on 1.0, a bad Host, and an upload cut halfway (the
# client goes away mid-body).
raw() {   # raw <label> <bytes> [<status regex>]: the answer's first line must match
    local first=""
    if ! exec 3<>/dev/tcp/127.0.0.1/9080; then mix_fail="$mix_fail $1(no-connect)"; return 0; fi
    printf '%b' "$2" >&3 2>/dev/null || true
    first="$(timeout 2 head -n 1 <&3 2>/dev/null | tr -d '\r' || true)"
    exec 3>&- 3<&-
    [ -z "${3:-}" ] || [[ "$first" =~ $3 ]] || mix_fail="$mix_fail $1(${first:-none})"
}
raw nohost  'GET / HTTP/1.0\r\n\r\n' '^HTTP/1\.[01] [1-5][0-9][0-9] '
raw badhost 'GET / HTTP/1.1\r\nHost: \xff\xfe..\r\n\r\n' '^HTTP/1\.[01] [1-5][0-9][0-9] '
# Not /upload: its body would decode to php_tag and count in ngx_cfm's checks.
raw cut     'POST /cut HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100000\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n\r\na=1&b=%3C%3Fphp'
check "a traffic mix through CFM's config: every request answered${mix_fail:+ (not:$mix_fail)}" test -z "$mix_fail"

if [ -n "${WAF_RULES:-}" ]; then
    # Rule 416 through CFM's Lua with the engine in shadow: a PHP file posted
    # raw to a *.php (cfm.lua reads that body), and a plain one. Both engines
    # agree, so no kind=waf_parity line; a disagreement is a real one.
    printf '<?php system($_GET["c"]); ?>' >"$R/raw.php"
    for p in 9080 9043; do
        u="$([ $p = 9043 ] && echo https || echo http)://example.com:$p"
        curl -sk -o /dev/null --max-time 10 --resolve example.com:$p:127.0.0.1 \
            -H 'Content-Type: application/octet-stream' --data-binary "@$R/raw.php" "$u/up.php" || true
        curl -sk -o /dev/null --max-time 10 --resolve example.com:$p:127.0.0.1 \
            -H 'Content-Type: application/octet-stream' --data-binary 'hello' "$u/up.php" || true
    done
    sleep 0.5
    sed 's/^/  hits  /' "$R/logs/waf_hits.log" 2>/dev/null | cut -c1-200
    # Positive evidence first: the engine read both bodies and answered,
    # so the parity check below compared something. On the HTTP/1.1
    # listener: on :9043 (h2) this test's request to a *.php reaches no
    # origin before its body is read (the facts say partial=1 bytes=0), so
    # there is rightly no line there ("not reported").
    check "native WAF: the PHP file posted raw hit rule 416 (\$cfm_waf_hits)" \
        grep -qE '^POST /up\.php v=1 set=[0-9a-f]{12} done=1 .*416:PHP_FILE;t=raw_head;' "$R/logs/waf_hits.log"
    check "native WAF: the plain body hit nothing (done=1, no hit)" \
        grep -qE '^POST /up\.php v=1 set=[0-9a-f]{12} done=1$' "$R/logs/waf_hits.log"
    check "native WAF: rule 416 in shadow agrees with the Lua (no kind=waf_parity)" \
        bash -c "! grep -h 'kind=waf_parity ' '$R'/logs/*.log"
fi

if [ -n "${GEO:-}" ]; then
    # What the daemon asks (edge_health's native-geo): cfm_native_status_v1
    # through CFM's Lua, behind the bridge token
    geo_tok="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf 'return "%s"\n' "$geo_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    for _ in $(seq 1 60); do
        geo_st="$(curl -s -m 5 -H "X-CFM-Token: $geo_tok" http://127.0.0.1:9080/cfm-admin/native-stats || true)"
        grep -q '"gen":[1-9]' <<<"$geo_st" && break
        sleep 0.2
    done
    cut -c1-300 <<<"  geo   $geo_st"
    check "native geo: CFM's Lua reports the table loaded (native-stats)" \
        bash -c 'grep -q "\"state\":\"shadow\"" <<<"$1" && grep -q "\"gen\":[1-9]" <<<"$1" && grep -q "\"trouble\":null" <<<"$1"' _ "$geo_st"
    check "native geo: the table decides (geo_decides)" \
        bash -c 'grep -o "\"geo_decides\":{[^}]*}" <<<"$1" | grep -q "\"by\":\"native\""' _ "$geo_st"
    check "native geo: and not without the token" \
        test "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:9080/cfm-admin/native-stats || true)" = 403
    rm -f "$R/lib/lua/cfm_bridge_token.lua"   # the rest runs without a bridge, as before
fi

if [ "$NGX_CFM" = 1 ]; then
    # A 64 KB upload with a webshell past the WAF's 32 KB window, through
    # CFM's whole request path (cfm.lua and the WAF read the body too): the
    # module must log its facts, whatever the request's answer is. To
    # /upload, CFM's `location /`, which buffers the body: there nginx reads
    # it all before it proxies. The PHP / admin and media locations stream it
    # (proxy_request_buffering off), so there the origin reads it, and with
    # no origin here the module rightly logs `partial=1 bytes=0`.
    { head -c 65536 /dev/zero | tr '\0' 'A'; printf '<?php system($_GET[c]); ?>'; } >"$R/shell.jpg"
    for p in 9080 9043; do
        curl -sk -o /dev/null --resolve example.com:$p:127.0.0.1 \
            -F "f=@$R/shell.jpg;filename=a.jpg;type=image/jpeg" \
            "$([ $p = 9043 ] && echo https || echo http)://example.com:$p/upload" || true
    done
    for _ in $(seq 1 50); do n="$(grep -c ' POST /upload .*php_tag' "$R/logs/body_facts.log" 2>/dev/null || true)"; [ "${n:-0}" -ge 2 ] && break; sleep 0.1; done
    sed 's/^/  facts /' "$R/logs/body_facts.log" 2>/dev/null | cut -c1-220
    check "ngx_cfm: facts on HTTP/1.1 through CFM's config (php_tag past 32 KB)" \
        grep -qE ' POST /upload .*F:f:\.jpg:.*php_tag.* us=[0-9]+$' "$R/logs/body_facts.log"
    check "ngx_cfm: facts on both listeners" \
        bash -c "[ \$(grep -c ' POST /upload .*php_tag' '$R/logs/body_facts.log') -ge 2 ]"
fi

# One real pair, the daemon's snapshot with it, and TLS handshakes: for the
# certificate store's checks below.
certs_pair() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=example.com" \
        -addext "subjectAltName=DNS:example.com,DNS:*.example.com" \
        -keyout "$R/3b.key" -out "$R/3b.crt" >/dev/null 2>&1
}
# the PEMs as JSON strings (the test images have no python): base64
# armour has no quote or backslash, so newlines are all to escape
pem_json() { awk 'BEGIN{ORS=""} {print $0 "\\n"}' "$1"; }
# an exact name and a wildcard, one pair; $1 pads the file (another
# file, the same content for the Lua: a new native generation under the
# same version, which drops and frees the workers' caches)
write_dump() {
    local c k
    c="$(pem_json "$R/3b.crt")"; k="$(pem_json "$R/3b.key")"
    printf '{"version":"cfm-conf-3b","complete":true,"exact":[{"host":"example.com","cert_pem":"%s","key_pem":"%s","fingerprint":"x"}],"wild":[{"suffix":"example.com","cert_pem":"%s","key_pem":"%s","fingerprint":"x"}]}%s\n' \
        "$c" "$k" "$c" "$k" "${1:-}" >"$R/lib/sslcollector/dump.json.tmp"
    chown 0:0 "$R/lib/sslcollector/dump.json.tmp"; chmod 0644 "$R/lib/sslcollector/dump.json.tmp"
    mv -f "$R/lib/sslcollector/dump.json.tmp" "$R/lib/sslcollector/dump.json"
}
shake() {  # $1 SNI, $2 count: the fingerprints served
    for _ in $(seq 1 "$2"); do
        echo | timeout 3 openssl s_client -connect 127.0.0.1:9043 -servername "$1" 2>/dev/null \
            | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true
    done
}
# has a QUIC client (openssl 3.2 or later)
has_quic() { [[ "$(openssl version)" =~ ^OpenSSL\ 3\.([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -ge 2 ]; }
# The ClientHello's fingerprints (cfm_fp, NATIVE-FP.md): CFM's Lua compares its
# own with the edge's on each connection's first request and counts (by 16 per
# worker), read as edge_health's native-fp does. A CFM checkout without the
# comparison fails here: it is older than this edge.
if [ "$NGX_CFM" = 1 ]; then
    fp_tok="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf 'return "%s"\n' "$fp_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    fp_ask() { fp_st="$(curl -s -m 5 -H "X-CFM-Token: $fp_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"fp_compared":{[^}]*}' || true)"; }
    fp_pan="$(curl -sk --max-time 5 --http1.1 https://127.0.0.1:12083/ || true)"
    check "native fingerprints: the panel ports have the edge's, which CFM's readers get (${fp_pan:-no answer})" \
        grep -qE '^(t1[23]i[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}) none \1$' <<<"$fp_pan"
    fp_h3=""; [[ "$(curl -V)" =~ HTTP3 ]] && fp_h3=1
    fp_get3() { curl -sk --http3-only -o /dev/null --max-time 5 --resolve example.com:9043:127.0.0.1 "https://example.com:9043/${1:-}" || true; }
    for _ in $(seq 1 12); do
        for i in $(seq 1 24); do
            case $((i % 4)) in 0) v=(--http1.1) ;; 1) v=(--tls-max 1.2) ;; *) v=(--http2) ;; esac
            curl -sk -o /dev/null --max-time 5 "${v[@]}" --resolve example.com:9043:127.0.0.1 https://example.com:9043/ || true
        done
        [ -z "$fp_h3" ] || fp_get3
        fp_ask
        grep -q '"agree":[1-9]' <<<"$fp_st" && break
    done
    # a path past the 64k of the config: refused before the request has a protocol
    [ -z "$fp_h3" ] || { fp_get3 "$(head -c 100000 /dev/zero | tr '\0' x)"; fp_ask; }
    echo "  fp    ${fp_st:-no fp_compared}"
    check "native fingerprints: the same as CFM's Lua" grep -q '"agree":[1-9]' <<<"$fp_st"
    check "native fingerprints: the panel ports counted" bash -c 'grep -q "\"panel\":1[,}]" <<<"$1" && grep -q "\"panel_none\":0[,}]" <<<"$1"' _ "$fp_st"
    check "native fingerprints: none differs, none only the Lua's" \
        bash -c 'for k in differ lua_only q_differ q_lua_only q_native_only q_neither; do grep -q "\"$k\":0[,}]" <<<"$1" || exit 1; done' _ "$fp_st"
    if [ -n "$fp_h3" ]; then
        check "native fingerprints: HTTP/3's qtp too, and a request cut off is not compared" \
            bash -c 'grep -q "\"q_agree\":[1-9]" <<<"$1" && grep -q "\"unfinished\":[1-9]" <<<"$1"' _ "$fp_st"
    else
        echo "  skip  the qtp comparison (this curl has no HTTP/3)"
    fi
    rm -f "$R/lib/lua/cfm_bridge_token.lua"
fi
quic10() {  # $1 the fingerprint wanted: how many of 10 QUIC handshakes got it
    local f q=0
    for _ in $(seq 1 10); do
        f="$(timeout 5 openssl s_client -quic -alpn h3 -connect 127.0.0.1:9043 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
        [ "$f" = "$1" ] && q=$((q + 1))
    done
    echo "$q"
}
# /__ssl_debug's status on http and https, the body of the last in $R/dbg4c
dbg_code() { curl -sk -o "$R/dbg4c" -w '%{http_code}' -m 5 "$1/__ssl_debug" || true; }
dbg_both() { echo "$(dbg_code http://127.0.0.1:9080) $(dbg_code https://127.0.0.1:9043)"; }

# Phase 4c step B: CFM's configuration as it ships, the store answering alone.
# This edge started with nothing for it to load, as a new node does.
if [ "$NGX_CFM" = 1 ] && [ "$CERTS_SHIPPED" = 1 ]; then
    self="$(openssl x509 -in "$(sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$R/conf/nginx.conf" | head -1)" -noout -fingerprint -sha256)"
    check "4c: no Lua certificate store in CFM's configuration" \
        bash -c "! grep -rhE '^[^#]*(ssl_certificate_by_lua|sslcollector\"|sslcache)' '$R/conf'"
    a="$(dbg_both)"
    check "4c: a new node, nothing to load yet: /__ssl_debug says 503 on http and https ($a)" test "$a" = "503 503"
    check "4c: and why" bash -c "grep -qx 'native_own=empty' '$R/dbg4c' && grep -qx 'probe_503=1' '$R/dbg4c' && grep -qx 'ready=0' '$R/dbg4c'"
    n="$(shake example.com 5 | grep -cxF "$self" || true)"
    check "4c: the handshake completes meanwhile, with the server's own certificate ($n/5)" test "$n" = 5
    mkdir -p "$R/lib/sslcollector"
    chown 0:0 "$R/lib/sslcollector"; chmod 0755 "$R/lib/sslcollector"
    certs_pair
    want="$(openssl x509 -in "$R/3b.crt" -noout -fingerprint -sha256)"
    write_dump
    for _ in $(seq 1 60); do a="$(dbg_both)"; [ "$a" = "200 200" ] && break; sleep 0.5; done
    check "4c: the first snapshot is there: 200 with no reload ($a)" test "$a" = "200 200"
    check "4c: ready, the snapshot's version, native_own=on" bash -c \
        "grep -qx 'ready=1' '$R/dbg4c' && grep -qx 'version=cfm-conf-3b' '$R/dbg4c' && grep -qx 'native_own=on' '$R/dbg4c'"
    served() {  # $1 when
        local n
        n="$( (shake example.com 60; shake www.example.com 60) | grep -cxF "$want" || true)"
        check "4c: $1: every handshake got the snapshot's certificate, exact and wildcard ($n/120)" test "$n" = 120
        n="$(shake nope.invalid 20 | grep -cxF "$self" || true)"
        check "4c: $1: a name the store lacks gets the server's own certificate ($n/20)" test "$n" = 20
        if has_quic; then
            n="$(quic10 "$want")"
            check "4c: $1: QUIC handshakes got the snapshot's certificate ($n/10)" test "$n" = 10
        else
            echo "  note: this openssl has no QUIC client: 4c over QUIC not tried"
        fi
    }
    served "loaded while running"
    # a renewal: another pair is served, with no reload
    old="$want"
    certs_pair
    want="$(openssl x509 -in "$R/3b.crt" -noout -fingerprint -sha256)"
    write_dump
    for _ in $(seq 1 40); do [ "$(shake example.com 1)" = "$want" ] && break; sleep 0.5; done
    sleep 1
    check "4c: the renewal is another certificate" test "$old" != "$want"
    served "after a renewal"
    # a file it cannot take: the store is behind it and still serves
    cp -p "$R/lib/sslcollector/dump.json" "$R/dump.keep"
    echo '{"version":' >"$R/lib/sslcollector/dump.json"
    sleep 7
    a="$(dbg_both)"
    n="$(shake example.com 20 | grep -cxF "$want" || true)"
    check "4c: a damaged snapshot: still 200, still serving ($a, $n/20)" test "$a $n" = "200 200 20"
    cp -p "$R/dump.keep" "$R/lib/sslcollector/dump.json"
    # the breaker, the empty store and the refusals of this start are said in
    # the log; from here on nothing of the kind may be
    sed -i '/own=on: the store cannot serve this node: the store is empty/d' "$R/logs/error.log"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop
    for _ in $(seq 1 100); do pgrep -f "master process.*$R/conf/nginx.conf" >/dev/null || break; sleep 0.1; done
    "$BIN" -p "$R" -c "$R/conf/nginx.conf"
    served "from the first handshake after a restart"
    check "4c: nothing refused, no worker lost, the breaker shut" \
        bash -c "! grep -aqE 'cfm_certs_callback: (OFF|a worker died|OpenSSL refuses|a pair does not|own=on: the store cannot)' '$R'/logs/error.log"
fi

# Phase 3b (ROADMAP §4): the native store SERVES, through CFM's own Lua, on
# this real binary: a dump with one real pair, the drop-in with serve=on, a
# reload, then TLS handshakes with that SNI must get exactly that pair, and the
# Lua's summary (its interval cut to seconds in this copy) must say the native
# store served them with no set failure. Only where CFM's Lua has 3b (it
# reads cfm_certs_serve_v1) and the config includes the store's drop-in.
if [ "$NGX_CFM" = 1 ] && grep -q 'cfm_certs_serve_v1' "$R/lib/lua/sslcollector.lua" \
   && grep -qE "^[[:space:]]*include[[:space:]]+$R/conf/cfm-certs\.con\[f\];" "$R/conf/nginx.conf"; then
    mkdir -p "$R/lib/sslcollector"
    chown 0:0 "$R/lib/sslcollector"; chmod 0755 "$R/lib/sslcollector"
    certs_pair
    write_dump
    chown 0:0 "$R/lib/sslcollector/dump.json"; chmod 0644 "$R/lib/sslcollector/dump.json"
    want="$(openssl x509 -in "$R/3b.crt" -noout -fingerprint -sha256)"
    # blob=on too (3c step 3): there is no daemon here to write a manifest,
    # so the file is parsed; the directive passes -t on CFM's own config
    echo "cfm_certs_shadow $R/lib/sslcollector/dump.json interval=1s serve=on blob=on parse=on;" >"$R/conf/cfm-certs.conf"
    # every handshake sampled and a summary every 2 s, in this copy only: the
    # 3a comparison and its summary line are what say who served
    sed -i -e 's/^local NATIVE_SUMMARY_SECS *= *[0-9]*/local NATIVE_SUMMARY_SECS  = 2/' \
        -e 's/^local NATIVE_SAMPLE *= *[0-9]*/local NATIVE_SAMPLE        = 1/' "$R/lib/lua/sslcollector.lua"
    if "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t 2>"$R/t3b.out" && "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; then
        ok "3b: the drop-in with serve=on passes -t and reloads"
    else
        bad "3b: the drop-in with serve=on"; cat "$R/t3b.out"
    fi
    sleep 4
    got="$(shake example.com 60; shake www.example.com 60)"
    # a new native generation, the same version and pair: every worker's
    # cache dropped and its objects freed in a timer (under ASan too)
    write_dump " "
    sleep 3
    got="$got"$'\n'"$(shake example.com 60; shake x.example.com 60)"
    sleep 3
    shake example.com 40 >/dev/null
    sleep 1
    n_ok="$(grep -cxF "$want" <<<"$got" || true)"
    echo "  3b    $n_ok/240 handshakes (exact and wildcard, over two generations) got the dump's certificate"
    check "3b: every handshake got the dump's certificate (exact, wildcard, two generations)" test "$n_ok" = 240
    check "3b: the second generation was loaded" grep -qa 'cfm_certs_shadow: loaded ver=cfm-conf-3b .* gen=2' "$R"/logs/error.log
    # (the "watching ... parse=on" line is at info, below CFM's error_log
    # level: parse_ms= on the loaded line is what says the parse ran)
    check "parse=on: the test's real pairs all parse (nothing refused, parse_ms= said)" bash -c \
        "grep -qa 'cfm_certs_shadow: loaded ver=cfm-conf-3b .* parse_ms=[0-9]' '$R'/logs/error.log && ! grep -qa 'entries refused, their pair does not parse' '$R'/logs/error.log"
    # CFM's /__ssl_debug reports the native store (edge_health's
    # certs-native-fresh); a CFM checkout older than that reports nothing,
    # which is said, not failed
    if grep -q 'native_state' "$R/lib/lua/sslcollector.lua"; then
        dbg="$(curl -s --max-time 5 http://127.0.0.1:9080/__ssl_debug || true)"
        check "/__ssl_debug reports the native store (native=ok, this dump's version)" \
            bash -c "grep -qx 'native=ok' <<<'$dbg' && grep -qx 'native_version=cfm-conf-3b' <<<'$dbg' && grep -qE '^native_gen=[1-9]' <<<'$dbg'"
    else
        echo "  NOTE  this CFM checkout's sslcollector.lua predates native_state: /__ssl_debug not checked"
    fi
    summ="$( (grep -ah '3b serve=on native=' "$R"/logs/*.log || true) | tail -1 | sed 's/.*native compare: //; s/, context.*//')"
    echo "  3b    ${summ:-no summary}"
    check "3b: native serving on in the workers" grep -qa 'native serving on in this worker' "$R"/logs/error.log
    check "3b: the native store served (native=N>0, set_fail=0)" \
        bash -c "grep -aE '3b serve=on native=[1-9][0-9]* .*set_fail=0' $R/logs/*.log >/dev/null"
    check "3b: no failed native set, no native serving turned off" \
        bash -c "! grep -aqE 'native set failed|native serving off' $R/logs/*.log"
    # phase 4a (NATIVE-CERTS.md): callback=on, the native store answers
    # before CFM's Lua, which here says each time it runs. 1 in 64 is the
    # Lua's on purpose, so most and not all are native; over QUIC too, where
    # this openssl has a client for it (3.2 or later)
    cp -p "$R/lib/lua/sslcollector.lua" "$R/sslcollector.keep"
    sed -i 's/^function M\.set_cert()$/&\n  ngx.log(ngx.WARN, "4a: THE LUA RAN")/' "$R/lib/lua/sslcollector.lua"
    check "4a: the test's mark is in CFM's set_cert" grep -q '4a: THE LUA RAN' "$R/lib/lua/sslcollector.lua"
    # the mark is seen while callback= is off, or its absence would say nothing
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload
    sleep 3
    ran0="$(grep -ac '4a: THE LUA RAN' "$R"/logs/error.log || true)"
    shake example.com 10 >/dev/null
    ran="$(( $(grep -ac '4a: THE LUA RAN' "$R"/logs/error.log || true) - ran0 ))"
    check "4a: callback= off, the Lua runs for every handshake ($ran of 10)" test "$ran" = 10
    echo "cfm_certs_shadow $R/lib/sslcollector/dump.json interval=1s serve=on blob=on parse=on callback=on;" >"$R/conf/cfm-certs.conf"
    check "4a: the drop-in with callback=on passes -t" "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload
    sleep 4
    ran0="$(grep -ac '4a: THE LUA RAN' "$R"/logs/error.log || true)"
    got4="$(shake example.com 80; shake www.example.com 80)"
    write_dump "  "
    sleep 3
    got4="$got4"$'\n'"$(shake example.com 80)"
    ran="$(( $(grep -ac '4a: THE LUA RAN' "$R"/logs/error.log || true) - ran0 ))"
    n4="$(grep -cxF "$want" <<<"$got4" || true)"
    echo "  4a    $n4/240 handshakes got the dump's certificate, the Lua ran for $ran"
    check "4a: every handshake got the dump's certificate" test "$n4" = 240
    check "4a: the native store answered (the Lua ran for at most 1 in 40)" test "$ran" -le 6
    if [[ "$(openssl version)" =~ ^OpenSSL\ 3\.([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -ge 2 ]; then
        q=0
        for _ in $(seq 1 10); do
            f="$(timeout 5 openssl s_client -quic -alpn h3 -connect 127.0.0.1:9043 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
            [ "$f" = "$want" ] && q=$((q + 1))
        done
        check "4a: QUIC handshakes got the dump's certificate ($q/10)" test "$q" = 10
    else
        echo "  note: this openssl has no QUIC client: 4a over QUIC not tried"
    fi
    check "4a: nothing refused, no worker lost, the breaker shut" \
        bash -c "! grep -aqE 'cfm_certs_callback: (OFF|a worker died|OpenSSL refuses|a pair does not|the store has not)' '$R'/logs/error.log"
    # phase 4b: alone=on, and a full restart. The Lua's set_cert serves
    # nothing here, as with its store asleep, so every handshake from the
    # first the edge accepts has to get the dump's certificate natively
    sed -i 's/^function M\.set_cert()$/&\n  do return end/' "$R/lib/lua/sslcollector.lua"
    sed -i 's/ callback=on;/ callback=on alone=on;/' "$R/conf/cfm-certs.conf"
    check "4b: the drop-in with alone=on passes -t" "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop
    for _ in $(seq 1 100); do pgrep -f "master process.*$R/conf/nginx.conf" >/dev/null || break; sleep 0.1; done
    "$BIN" -p "$R" -c "$R/conf/nginx.conf"
    got5="$(shake example.com 80; shake www.example.com 80)"
    n5="$(grep -cxF "$want" <<<"$got5" || true)"
    check "4b: after a restart every handshake got the dump's certificate from the native store alone ($n5/160)" test "$n5" = 160
    check "4b: the Lua's store was not needed" bash -c "! grep -aq 'store is needed' '$R'/logs/error.log"
    mv "$R/sslcollector.keep" "$R/lib/lua/sslcollector.lua"
    # CFM's side of 4b, with its real Lua: the store sleeps (said on
    # /__ssl_debug with the native store's version), and wakes by itself when
    # the native store takes nothing: here a dump.json others may write, which
    # the native store refuses at the start and the Lua reads
    if grep -q cfm_certs_alone_v1 "$R/lib/lua/sslcollector.lua"; then
        restart4b() {
            "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop
            for _ in $(seq 1 100); do pgrep -f "master process.*$R/conf/nginx.conf" >/dev/null || break; sleep 0.1; done
            "$BIN" -p "$R" -c "$R/conf/nginx.conf"
        }
        restart4b; sleep 3
        dbg="$(curl -s -m 5 http://127.0.0.1:9080/__ssl_debug || true)"
        v_nat="$(sed -n 's/^native_version=//p' <<<"$dbg")"
        check "4b: the Lua's store sleeps, and the reported version is the native store's ($v_nat)" \
            bash -c '[ -n "$2" ] && grep -qx "lua_store=asleep" <<<"$1" && grep -qx "ready=1" <<<"$1" && grep -qx "version=$2" <<<"$1"' _ "$dbg" "$v_nat"
        n6="$(shake example.com 40 | grep -cxF "$want" || true)"
        check "4b: every handshake got the dump's certificate meanwhile ($n6/40)" test "$n6" = 40
        check "4b: no worker's Lua loaded the certificates" bash -c "! grep -aq 'store wakes' '$R'/logs/error.log"
        chmod 0666 "$R/lib/sslcollector/dump.json"
        restart4b; sleep 4
        n7="$(shake example.com 40 | grep -cxF "$want" || true)"
        dbg="$(curl -s -m 5 http://127.0.0.1:9080/__ssl_debug || true)"
        check "4b: the native store refuses the file: the Lua's wakes and serves ($n7/40, $(grep -a '^lua_store=' <<<"$dbg" || echo 'no lua_store'))" \
            bash -c '[ "$1" = 40 ] && grep -qx "lua_store=woken:empty" <<<"$2"' _ "$n7" "$dbg"
        chmod 0644 "$R/lib/sslcollector/dump.json"
    else
        echo "  note: CFM's Lua has no 4b (cfm_certs_alone_v1): its sleep and wake not tried"
    fi
    # phase 4c: own=on. First over CFM's configuration as it is, whose Lua
    # block must then never run; then without any ssl_certificate_by_lua in
    # it (what step B ships). A name the store lacks gets the server's own
    # certificate, the self-signed one, and the handshake completes
    self="$(openssl x509 -in "$(sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$R/conf/nginx.conf" | head -1)" -noout -fingerprint -sha256)"
    cp -p "$R/lib/lua/sslcollector.lua" "$R/sslcollector.4c"
    sed -i 's/^function M\.set_cert()$/&\n  ngx.log(ngx.WARN, "4c: THE LUA RAN")/' "$R/lib/lua/sslcollector.lua"
    check "4c: the test's mark is in CFM's set_cert" grep -q '4c: THE LUA RAN' "$R/lib/lua/sslcollector.lua"
    sed -i 's/ callback=on alone=on;/ callback=on alone=on own=on;/' "$R/conf/cfm-certs.conf"
    try4c() {
        check "4c: $1: passes -t" "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t
        "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop
        for _ in $(seq 1 100); do pgrep -f "master process.*$R/conf/nginx.conf" >/dev/null || break; sleep 0.1; done
        "$BIN" -p "$R" -c "$R/conf/nginx.conf"
        n8="$(shake example.com 80 | grep -cxF "$want" || true)"
        check "4c: $1: every handshake got the dump's certificate ($n8/80)" test "$n8" = 80
        n9="$(shake nope.invalid 20 | grep -cxF "$self" || true)"
        check "4c: $1: a name the store lacks gets the server's own certificate ($n9/20)" test "$n9" = 20
        if [[ "$(openssl version)" =~ ^OpenSSL\ 3\.([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -ge 2 ]; then
            q=0
            for _ in $(seq 1 10); do
                f="$(timeout 5 openssl s_client -quic -alpn h3 -connect 127.0.0.1:9043 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
                [ "$f" = "$want" ] && q=$((q + 1))
            done
            check "4c: $1: QUIC handshakes got the dump's certificate ($q/10)" test "$q" = 10
        fi
    }
    cp -rp "$R/conf" "$R/conf.keep"
    try4c "CFM's configuration as it is"
    # the failsafe's side: with nothing to load /__ssl_debug says 503 on both
    # ports, the handshake completing; the file brings back 200, and a file
    # it cannot take (the store behind) keeps it. Only a CFM with step A
    if grep -q 'probe_503=1' "$R/conf/nginx.conf"; then
        code() { curl -sk -o "$R/dbg4c" -w '%{http_code}' -m 5 "$1/__ssl_debug" || true; }
        both() { echo "$(code http://127.0.0.1:9080) $(code https://127.0.0.1:9043)"; }
        mv "$R/lib/sslcollector" "$R/sslcollector.away"
        "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s stop
        for _ in $(seq 1 100); do pgrep -f "master process.*$R/conf/nginx.conf" >/dev/null || break; sleep 0.1; done
        "$BIN" -p "$R" -c "$R/conf/nginx.conf"
        sleep 1
        a="$(both)"
        check "4c: nothing to load: /__ssl_debug says 503 on http and https ($a)" test "$a" = "503 503"
        check "4c: and why" grep -qx 'native_own=empty' "$R/dbg4c"
        mv "$R/sslcollector.away" "$R/lib/sslcollector"
        for _ in $(seq 1 60); do a="$(both)"; [ "$a" = "200 200" ] && break; sleep 0.5; done
        check "4c: the file is there: 200 again ($a)" test "$a" = "200 200"
        check "4c: and native_own=on" grep -qx 'native_own=on' "$R/dbg4c"
        cp -p "$R/lib/sslcollector/dump.json" "$R/dump.keep"
        echo '{"version":' >"$R/lib/sslcollector/dump.json"
        sleep 7
        a="$(both)"
        check "4c: a store behind its file: still 200 ($a)" test "$a" = "200 200"
        cp -p "$R/dump.keep" "$R/lib/sslcollector/dump.json"
        sleep 2
        # this start's own line, looked for below in the other cases
        sed -i '/own=on: the store cannot serve this node: the store is empty/d' "$R/logs/error.log"
        "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reopen
    else
        echo "  note: this CFM checkout has no 4c (probe_503): the 503 not tried"
    fi
    find "$R/conf" -type f -name '*.conf' -exec sed -i -e '/^[[:space:]]*ssl_certificate_by_lua_block[[:space:]]*{.*}[[:space:]]*$/d' \
        -e '/^[[:space:]]*ssl_certificate_by_lua_block[[:space:]]*{[[:space:]]*$/,/^[[:space:]]*}[[:space:]]*$/d' {} +
    check "4c: no ssl_certificate_by_lua left in the configuration" bash -c "! grep -rqE '^[[:space:]]*ssl_certificate_by_lua' '$R/conf'"
    try4c "without the Lua blocks"
    check "4c: the Lua never ran, and nothing was refused" \
        bash -c "! grep -aqE '4c: THE LUA RAN|cfm_certs_callback: (OFF|a worker died|OpenSSL refuses|a pair does not|own=on: the store cannot)' '$R'/logs/error.log"
    rm -rf "$R/conf"; mv "$R/conf.keep" "$R/conf"
    cp -p "$R/sslcollector.4c" "$R/lib/lua/sslcollector.lua"
    # the switch off with the store loaded: the Lua serves, and the same
    # path runs in shadow on the (here: every) sampled handshake
    echo "cfm_certs_shadow $R/lib/sslcollector/dump.json interval=1s;" >"$R/conf/cfm-certs.conf"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload
    sleep 4
    off="$(shake example.com 40; shake x.example.com 40)"
    sleep 3
    shake example.com 20 >/dev/null
    sleep 1
    n_off="$(grep -cxF "$want" <<<"$off" || true)"
    check "3b off: every handshake got the dump's certificate" test "$n_off" = 80
    soff="$( (grep -ah '3b serve=off ' "$R"/logs/*.log || true) | tail -1 | sed 's/.*| 3b //; s/, context.*//')"
    echo "  3b    off: ${soff:-no summary}"
    check "3b off: the shadow built the objects (shadow=ok:N) and nothing served natively" \
        bash -c "grep -aE '3b serve=off native=0 .*shadow=ok:[1-9]' $R/logs/*.log >/dev/null"
elif [ "$CERTS_SHIPPED" = 0 ]; then
    echo "  note: CFM's Lua has no 3b (cfm_certs_serve_v1) or no store drop-in: the serving path not tried"
fi

# Every CFM module, required inside a real nginx (same lua_package_path shape).
# Only ENTRY scripts may fail at require time (they run request logic at load:
# cfm.lua & co, named by a *_by_lua_file in the config, plus the panel ones the
# daemon wires up). Any other module must load cleanly: a module that raises at
# load (an OpenResty-only API, say) is BROKEN even though it compiles.
scripts=" cfm cfm_panel cfm_panel_tunnel $(grep -oE '_by_lua_file[[:space:]]+[^;[:space:]]+' "$R/conf/nginx.conf" | sed -E 's#.*/##; s#\.lua$##' | sort -u | tr '\n' ' ')"
lua_scripts="$(for x in $scripts; do printf '["%s"]=true,' "$x"; done)"
mods=""
for f in "$R"/lib/lua/*.lua; do m="$(basename "$f" .lua)"; mods="$mods\"$m\","; done
cat >"$R/req/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
worker_processes 1;
error_log $R/req/logs/error.log warn;
pid $R/req/logs/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    lua_package_path '$R/lib/lua/?.lua;;';
    $(grep -E '^\s*lua_shared_dict\s' "$R/conf/nginx.conf" | sort -u | tr '\n' ' ')
    server {
        listen 127.0.0.1:9097;
        location = /req {
            default_type text/plain;
            content_by_lua_block {
                -- Entry SCRIPTS (cfm.lua, log-cfm.lua, ...) run request logic at
                -- load; for them only "it compiled and its requires resolved"
                -- matters, so a runtime error after loadfile is reported apart.
                local out = {}
                local scripts = { $lua_scripts }
                for _, m in ipairs({${mods%,}}) do
                    local ok, err = pcall(require, m)
                    if ok then
                        out[#out+1] = "ok " .. m
                    elseif tostring(err):find("module '[^']+' not found") then
                        out[#out+1] = "MISSING " .. m .. ": " .. tostring(err):match("module '[^']+' not found")
                    elseif scripts[m] then
                        local chunk, cerr = loadfile("$R/lib/lua/" .. m .. ".lua")
                        out[#out+1] = (chunk and "script " or "BROKEN ") .. m .. (chunk and "" or (": " .. tostring(cerr)))
                    else
                        out[#out+1] = "BROKEN " .. m .. ": " .. tostring(err):gsub("\n.*", "")
                    end
                end
                ngx.say(table.concat(out, "\n"))
            }
        }
    }
}
EOF
"$BIN" -p "$R/req" -c "$R/req/nginx.conf"
for _ in $(seq 1 50); do [ -s "$R/req/logs/nginx.pid" ] && break; sleep 0.1; done
res="$(curl -fsS http://127.0.0.1:9097/req || true)"
echo "$res" | sed 's/^/  lua   /'
check "every CFM Lua module resolves its requires" bash -c "! grep -qE '^(MISSING|BROKEN)' <<<'$res'"
check "the module list is not empty" bash -c "grep -q '^ok cfm_waf' <<<'$res'"

# Load errors are what this test exists for; runtime errors from the missing
# daemon (connect() to /run/cfm/*.sock) are expected and listed separately.
# worker_rlimit_nofile needs a hard limit this environment may not have (a
# container / sandbox); that alert is the host's, not the edge's, so it is
# skipped ONLY when the hard limit really is below what CFM asks for.
want_nofile="$(grep -oE '^\s*worker_rlimit_nofile\s+[0-9]+' "$R/conf/nginx.conf" | grep -oE '[0-9]+' | head -1 || true)"
nofile_skip='^$'
if [ -n "$want_nofile" ] && [ "$(ulimit -Hn)" != unlimited ] && [ "$(ulimit -Hn)" -lt "$want_nofile" ]; then
    nofile_skip='setrlimit\(RLIMIT_NOFILE'
    echo "  note  hard nofile here is $(ulimit -Hn) < worker_rlimit_nofile $want_nofile: its setrlimit alert is skipped"
fi
# Known and expected: lua-resty-http's optional mTLS support warns that
# lua-resty-openssl is absent (same on OpenResty nodes, whose install script
# does not add it either; CFM uses no upstream client certs).
grep -hE "module '[^']+' not found|failed to load|error loading module|attempt to call|\[emerg\]|\[alert\]" \
    "$R"/logs/*.log "$R"/req/logs/error.log 2>/dev/null \
    | grep -vE 'resty\.openssl' \
    | grep -vE "$nofile_skip" | sort -u | head -20 >"$R/loaderr" || true
check "no Lua load errors in the edge's error logs" test ! -s "$R/loaderr"
[ -s "$R/loaderr" ] && sed 's/^/        /' "$R/loaderr"
echo "  (expected without a daemon:) $(cat "$R"/logs/*.log 2>/dev/null | grep -c 'connect() to unix:' || true) unix-socket connect failures"

stop_all
asan_check || fail=1; ASAN_DIR=""   # the EXIT trap checks only what was not
if [ "$fail" = 0 ]; then echo "CFM CONF OK"; else echo "CFM CONF FAILED"; tail -40 "$R"/logs/error.log 2>/dev/null; exit 1; fi
