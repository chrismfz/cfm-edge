#!/bin/bash
# panel_cfm.sh — run CFM's real cfm_panel.lua inside cfm-edge for made-up requests, and write what it does (panel_cfm.lua).
#
#   modules/cfm_flow/tests/panel_cfm.sh <cfm-checkout> <order|text> [how many, for order] > panel_cfm.tsv | panel_text.tsv
#
# BIN= another cfm-edge; EDGE_LUA=, EDGE_LIB= its Lua (/usr/share/cfm-edge/lualib, /usr/lib/cfm-edge/lualib). tests/panel-conf.sh holds the files in this folder against it.
set -euo pipefail
CFM="$(realpath "${1:?usage: $0 <cfm-checkout> <order|text> [how many]}")"; WHAT="${2:?order or text}"; N="${3:-4000}"
HERE="$(dirname "$(realpath "$0")")"; BIN="${BIN:-/usr/sbin/cfm-edge}"
D="$(mktemp -d /tmp/panel-cfm.XXXXXX)"; trap 'rm -rf "$D"' EXIT; mkdir "$D/logs"
cat >"$D/nginx.conf" <<EOF
daemon off; master_process off; error_log $D/log warn; pid $D/pid; $([ "$(id -u)" != 0 ] || echo "user root;")
events {}
http {
    lua_package_path "$CFM/configs/lua/?.lua;${EDGE_LUA:-/usr/share/cfm-edge/lualib}/?.lua;;";
    lua_package_cpath "${EDGE_LIB:-/usr/lib/cfm-edge/lualib}/?.so;;";
    client_body_temp_path $D/a; proxy_temp_path $D/b; access_log off;
    server { listen unix:$D/sock; location / { content_by_lua_block {
        local out = assert(io.open("$D/out", "w"))
        assert(loadfile("$HERE/panel_cfm.lua"))("$CFM", "$WHAT", $N, out)
        out:close(); ngx.say("done")
    } } }
}
EOF
"$BIN" -p "$D/" -c "$D/nginx.conf" >/dev/null 2>"$D/err" & pid=$!
for _ in $(seq 1 100); do [ -S "$D/sock" ] && break; kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
said="$(curl -s --max-time 100 --unix-socket "$D/sock" http://x/ || true)"
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
[ "$said" = "done" ] || { cat "$D/err" "$D/log" >&2; exit 1; }
cat "$D/out"
