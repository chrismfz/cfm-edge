#!/bin/bash
# panel-conf.sh — cPanel's ports through CFM's REAL configuration (NATIVE-PANEL.md, P0).
#
#   tests/panel-conf.sh /path/to/cfm-checkout
#
# CFM's configs/cfm-edge.conf with its configs/cfm-panel-listeners.conf.in rendered as its package does, and behind it a
# stand-in for cpsrvd on the real ports (2082 to 2096 on 127.0.0.1) that says what it was sent, one for the daemon's
# decisions and one for its challenge page. Every end a request has there, what cPanel gets of it, a terminal, a large upload, an
# account transfer, and the daemon away: whatever breaks on our side, cPanel's own login has to answer.
#
# All of it twice: with CFM's cfm_panel.lua deciding and cfm-edge comparing, as the nodes have it (not one difference may be found), and then with
# cfm-edge deciding itself (`cfm_flow panel`, PANEL_MODE=on), where the Lua would answer 500 to whoever still met it. And the lines that both write are held side by side.
#
# Not here: a fingerprint's `deny` (its list is made of a handshake nobody knows before; CFM's cfm_panel_fppolicy_test.lua has it).
#
# Run as root where 2082 to 2096, 9098 and 12082 to 12222 are free. Never touches /etc/cfm-edge or /var/lib/cfm.
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

CFM="${1:?usage: $0 /path/to/cfm-checkout}"
BIN="${BIN:-/usr/sbin/cfm-edge}"
LISTENERS="$CFM/configs/cfm-panel-listeners.conf.in"
for f in "$CFM/configs/cfm-edge.conf" "$LISTENERS"; do [ -f "$f" ] || { echo "no $f" >&2; exit 2; }; done

MODE="${PANEL_MODE:-compare}"
fail=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; fail=1; }
check(){ local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# is WHAT GOT WANTED
is()   { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: [$2], not [$3]"; fi; }

NOBODY_GROUP="$(id -gn nobody 2>/dev/null || echo nobody)"
DAEMON=/var/run/cfm/cfm_nginx.sock
[ ! -e "$DAEMON" ] || { echo "  FAIL  $DAEMON is there: a live node?"; exit 1; }

R="$(mktemp -d /tmp/cfm-edge-panel.XXXXXX)"
quit() { if [ -s "$1/nginx.pid" ]; then "$BIN" -p "$1/" -c "$1/nginx.conf" -s stop >/dev/null 2>&1 || true; fi; for _ in $(seq 1 50); do [ -s "$1/nginx.pid" ] || break; sleep 0.1; done; }
trap 'quit "$R/edge"; quit "$R/daemon"; quit "$R/cpanel"; asan_check >/dev/null || true; rm -rf "$R"; rm -f "$DAEMON"' EXIT
# shellcheck source=tests/asan.sh
. "$(dirname "$0")/asan.sh"
mkdir -p "$R"/{edge/logs,cpanel/logs,daemon/logs,lib/lua,lib/nginx,lib/certs/selfsigned,cache,spare} "$(dirname "$DAEMON")"
chmod 0755 "$R"; chmod 0777 "$R/spare"
asan_setup "$BIN" "$R"

# ── what cfm-edge holds its own order against (modules/cfm_flow, panel.rs) is still what CFM's cfm_panel.lua does ──
T="$(dirname "$0")/../modules/cfm_flow/tests"
[ "$MODE" = compare ] && once="order:panel_cfm text:panel_text" || once=""
same() { [ "$(sha256sum <"$1")" = "$(sha256sum <"$2")" ]; } # (EL9's and EL10's images have no cmp and no diff)
for w in $once; do
    if BIN="$BIN" "$T/panel_cfm.sh" "$CFM" "${w%%:*}" >"$R/${w#*:}.tsv" 2>"$R/panel_cfm.err" && same "$R/${w#*:}.tsv" "$T/${w#*:}.tsv"; then
        ok "${w#*:}.tsv is what cfm_panel.lua does"
    else
        bad "${w#*:}.tsv is not what this cfm_panel.lua does: make it again (panel_cfm.sh says how), and have panel.rs do the same"
        { head -5 "$R/panel_cfm.err"; echo "what it does now, and the file has not:"; grep -vxFf "$T/${w#*:}.tsv" "$R/${w#*:}.tsv" | head -4; } | cut -c1-300 | sed 's/^/        /' || true
    fi
done

# ── CFM's own files ──
cp -p "$CFM"/configs/lua/*.lua "$R/lib/lua/"
TOK="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
for t in cfm_token cfm_bridge_token; do printf 'return "%s"\n' "$TOK" >"$R/lib/lua/$t.lua"; done
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=cfm-edge-selftest" \
    -keyout "$R/lib/certs/selfsigned/privkey.pem" -out "$R/lib/certs/selfsigned/fullchain.pem" >/dev/null 2>&1
cp -p "$CFM"/configs/trusted_proxies.conf "$CFM"/configs/challenge_waf_bypass.conf /etc/cfm-edge/mime.types "$R/edge/"
# A visitor who is not this machine, which the WAF leaves alone: what 127.0.0.77 sends is of the address it names.
echo 'set_real_ip_from 127.0.0.77;' >>"$R/edge/trusted_proxies.conf"
cp "$CFM/configs/cfm-waf.rules" "$R/edge/"
echo "cfm_waf_rules $R/edge/cfm-waf.rules;" >"$R/edge/cfm-waf.conf"
paths=(-e "s#/etc/cfm-edge/#$R/edge/#g" -e "s#/var/log/cfm-edge/#$R/edge/logs/#g" -e "s#/var/lib/cfm/#$R/lib/#g" -e "s#/run/cfm/#$R/spare/#g" -e "s#/var/cache/nginx/#$R/cache/#g")
sed -i -e "s#/var/lib/cfm/#$R/lib/#g" "$R"/lib/lua/*.lua
sed "${paths[@]}" -e "s#^user cfm;#user nobody $NOBODY_GROUP;\npid $R/edge/nginx.pid;#" "$CFM/configs/cfm-edge.conf" >"$R/edge/nginx.conf"
sed "${paths[@]}" -e 's#@ENGINE@#cfm-edge#g' -e "s#@LISTENER_DEST@#here#g" "$LISTENERS" >"$R/edge/cfm-panel-listeners.conf"
# what every node has of its daemon: its switches, and its lists (panel.bin: front-tables.py)
if grep -qE '^[[:space:]]*cfm_node[[:space:]]' "$R/edge/nginx.conf"; then
    rows="$(printf 's %s\n' 'cookie_refresh 1' 'cookie_life 2700' 'cadence 1' 'policies 1' 'site_cache 1' 'micro_cache 1'; echo 'w on'; echo 'end 7')"
    about="1 $(date +%s)"
    printf 'CFMNODE1 %s %s\n%s\n' "$about" "$(printf '%s\n%s\n' "$about" "$rows" | openssl dgst -sha256 -r | cut -d' ' -f1)" "$rows" >"$R/lib/edge-node.policy"
fi
# shellcheck source=tests/tables-at.sh
. "$(dirname "$0")/tables-at.sh"
tab_file="$(dirname "$0")/panel.bin" tab_at "$(date +%s)" "$R/lib/edge-tables.bin"
if [ "$MODE" = on ]; then
    for p in 12082 12083 12086 12087 12095 12096 12222; do echo "$p on;"; done >"$R/edge/cfm-panel.conf"
    echo 'ngx.log(ngx.ERR, "the Lua of the panel ports ran") return ngx.exit(500)' >"$R/lib/lua/cfm_panel.lua"
fi
chmod -R a+rX "$R/lib" "$R/edge"; chown nobody "$R/lib/nginx"
left="$(grep -hnE '/etc/cfm-edge|/var/log/cfm-edge|/var/lib/cfm/|/run/' "$R/edge/nginx.conf" "$R/edge/cfm-panel-listeners.conf" | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
[ -z "$left" ] || { bad "the configuration names live paths that this test does not map:"; echo "$left" | sed 's/^/        /'; exit 1; }

# ── cpsrvd's stand-in ── It answers with the port, the request exactly as it came, and how much body.
cat >"$R/cpanel/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
worker_processes 1;
pid $R/cpanel/nginx.pid;
error_log $R/cpanel/logs/error.log;
events {}
http {
    log_format n '\$connection \$connection_requests \$request_uri';
    access_log $R/cpanel/logs/n.log n;
    client_max_body_size 64m; client_body_buffer_size 64m; large_client_header_buffers 4 32k;
    ssl_certificate $R/lib/certs/selfsigned/fullchain.pem; ssl_certificate_key $R/lib/certs/selfsigned/privkey.pem;
    server {
        listen 127.0.0.1:2082; listen 127.0.0.1:2086; listen 127.0.0.1:2095;
        listen 127.0.0.1:2083 ssl; listen 127.0.0.1:2087 ssl; listen 127.0.0.1:2096 ssl;
        location / { content_by_lua_block {
            ngx.req.read_body()
            local b = ngx.req.get_body_data() or ""
            ngx.header["Set-Cookie"] = "cpsession=1; HttpOnly; path=/; port=" .. ngx.var.server_port
            ngx.print("cpsrvd ", ngx.var.server_port, "\n", ngx.req.raw_header(), "body ", #b, " ", ngx.md5(b), "\n")
        } }
        location = /moved { return 302 https://127.0.0.1:2083/elsewhere; }
        location = /slow { content_by_lua_block { ngx.sleep(2) ngx.say("slow") } }
        # a terminal: after the 101 each line comes back in capitals
        location ~ ^/cpsess[0-9]+/websocket/ { content_by_lua_block {
            local s = assert(ngx.req.socket(true))
            s:send("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            while true do local l = s:receive("*l") if not l then return end s:send(l:upper() .. "\n") end
        } }
        # an account transfer (WHM's whm_xfer_download-ssl): once the request is there each side speaks when it likes, and
        # the end of this side's is the end. It says what it was sent, takes "N bytes" of it and gives as many back.
        location ~ ^/acctxfer(rsync|dsync)/ { lingering_close off; content_by_lua_block {
            local s, raw = assert(ngx.req.socket(true)), ngx.req.raw_header()
            s:settimeouts(5000, 5000, 5000)
            if ngx.var.arg_first == "client" then
                local l = s:receive("*l") -- it waits for the client before it says anything
                s:send("heard " .. tostring(l) .. "\n")
            end
            s:send("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
            s:send("BEGIN\n" .. raw .. "END\n")
            local n = tonumber(ngx.var.arg_n or 0)
            local got, sum = 0, 0
            while got < n do
                local d, err = s:receiveany(65536)
                if not d then return end
                got = got + #d
            end
            s:send("got " .. got .. "\n")
            local chunk = ("x"):rep(65536)
            local left = tonumber(ngx.var.arg_back or 0)
            while left > 0 do local k = math.min(left, 65536) if not s:send(chunk:sub(1, k)) then return end left = left - k end
        } }
    }
}
EOF
# ── the daemon's ── its answer is by the client's address, its page by the port it is asked for
daemon_up() {   # (with "no page": its other listener does not run)
    rm -f "$R/daemon/page.conf"
    [ -n "${1:-}" ] || cat >"$R/daemon/page.conf" <<'EOF'
map $arg_solved $clearance { default "cfm_clearance_p$http_x_cfm_panel_port=a.b; Path=/"; "" ""; }
server {
    listen 127.0.0.1:9098;
    location = /__cfm_challenge { return 200 "challenge $http_x_cfm_panel_port $http_x_forwarded_for $host\n"; }
    location = /__cfm_verify { add_header Set-Cookie $clearance; return 200 "verify $http_x_cfm_panel_port $http_x_cfm_tls\n"; }
}
EOF
    cat >"$R/daemon/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
worker_processes 1;
pid $R/daemon/nginx.pid;
error_log $R/daemon/logs/error.log;
events {}
http {
    log_format q '\$request_uri \$http_x_cfm_token';
    access_log $R/daemon/logs/q.log q;
    map \$arg_ip \$said {
        default '{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}';
        203.0.113.66 '{"clrrv":0,"ip_action":"block","vhost_action":"allow"}';
        203.0.113.67 '{"clrrv":0,"ip_action":"block","vhost_action":"allow","policy_deny":true}';
        203.0.113.68 '{"clrrv":0,"ip_action":"challenge","vhost_action":"challenge"}';
        203.0.113.69 '{"ip_action":';
    }
    server { listen unix:$DAEMON; listen unix:$R/spare/cfm_nginx.sock; default_type application/json; location = /nginx/decision { return 200 \$said; } location / { return 200 '{}'; } }
    include $R/daemon/page.con[f];
}
EOF
    "$BIN" -p "$R/daemon/" -c "$R/daemon/nginx.conf"
}
"$BIN" -p "$R/cpanel/" -c "$R/cpanel/nginx.conf"
daemon_up

echo "== CFM's panel listeners on $("$BIN" -v 2>&1)"
if "$BIN" -p "$R/edge/" -c "$R/edge/nginx.conf" -t 2>"$R/t.out"; then ok "-t with the panel's listeners"; else bad "-t with the panel's listeners"; cat "$R/t.out"; exit 1; fi
"$BIN" -p "$R/edge/" -c "$R/edge/nginx.conf"
for _ in $(seq 1 50); do [ -s "$R/edge/nginx.pid" ] && break; sleep 0.1; done

MOZ='Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0'
# what cfm-edge counts there: n NAME, or n same.NAME / did.NAME
counts() { curl -s -m 5 -H "X-CFM-Token: $TOK" http://127.0.0.1:9080/cfm-admin/native-stats | grep -o '"panel":{.*' | sed -E 's/"(same|did)":\{([^}]*)\}/\n\1 \2\n/g' | sed -n '1,/}/p' || true; }
n() { case $1 in *.*) counts | grep -E "^${1%%.*} " ;; *) counts | grep -vE '^(same|did) ' ;; esac | grep -oE "\"${1##*.}\":[0-9]+" | head -1 | cut -d: -f2 || true; }
# A worker hears from its first request to cfm.lua (or cfm_panel.lua) what the node sets for its WAF. Until then it does not compare, and has no WAF of its own there
warm() {
    local i
    for i in $(seq 1 120); do
        curl -s -o /dev/null -m 5 --interface 127.0.0.77 -H "CF-Connecting-IP: 198.51.100.$((i % 200 + 1))" -H "Host: site.example" -H 'Connection: close' -A "$MOZ" "http://127.0.0.1:9080/warm?$i" &
        [ $((i % 30)) != 0 ] || wait
    done
    wait
}
warm
scheme() { case $1 in 2082 | 2086 | 2095) echo http ;; *) echo https ;; esac; }
# ask PORT WHO PATH [curl's]: a visitor of address WHO; the head in $R/h, the body in $R/b, and "<status> <what $cfm_upstream was>"
ask() {
    local port="$1" who="$2" path="$3"; shift 3
    : >"$R/h"; : >"$R/b"
    local st n; n="$(wc -l <"$R/edge/logs/access-panel.log")"
    st="$(curl -gsk -o "$R/b" -D "$R/h" -w '%{http_code}' --max-time 10 --path-as-is --interface 127.0.0.77 --resolve "srv.example.com:1$port:127.0.0.1" \
        -H "CF-Connecting-IP: $who" -H "Host: srv.example.com:$port" "$@" "$(scheme "$port")://srv.example.com:1$port$path" || true)"
    for _ in $(seq 1 30); do [ "$(wc -l <"$R/edge/logs/access-panel.log")" -gt "$n" ] && break; sleep 0.05; done
    echo "$st $(tail -n 1 "$R/edge/logs/access-panel.log" | grep -oE ' up=[^ ]*' | cut -d= -f2)"
}
head_of() { tr -d '\r' <"$R/h" | grep -iE "^$1:" | sed 's/^[^:]*: *//' | paste -sd'|' || true; }
got() { tr -d '\r' <"$R/b" | grep -iE "^$1:" | sed 's/^[^:]*: *//' | paste -sd'|' || true; }   # a header as cpsrvd had it
V=203.0.113.5

# ── What goes to cPanel unasked ──
n_ok=0; n_all=0
while read -r p; do
    for port in 2083 2087 2096; do
        n_all=$((n_all + 1)); a="$(ask $port $V "$p" -A "$MOZ")"
        if [ "$a" = "200 cfm_panel_passthrough" ] && [ "$(head -1 "$R/b")" = "cpsrvd $port" ]; then n_ok=$((n_ok + 1)); else echo "        $port $p: $a"; fi
    done
done <<'EOF'
/json-api/listaccts?api.version=1
/execute/Email/list_pops
/xml-api/version
/cpanelwebcall/abc
/openid_connect/cpanelid
/cpsess1234567890/json-api/cpanel
/cpsess1234567890/execute/Fileman/save_file_content?content=%3C%3Fphp+system(%24_GET%5Bc%5D)%3B
/cpsess1234567890/login/?session=x
/session
/session/x
/xfercpanel
/xfercpsess
/api
/api/v1
/acctxferfile/x
/cgi/transferinfo.cgi
/cgi/live_tail_log.cgi
EOF
is "cPanel's API, sign-on and transfer paths go to cPanel, a browser's too ($n_all)" "$n_ok" "$n_all"
is "so does /healthz" "$(ask 2083 $V /healthz -A "$MOZ")" "200 cfm_panel_origin"
is "and a CA's check" "$(ask 2083 $V /.well-known/acme-challenge/x -A "$MOZ")" "200 cfm_panel_origin"
is "and what is neither the front door nor anything else" "$(ask 2083 $V /styles/a.css -A "$MOZ")" "200 cfm_panel_origin"

# ── Refused ──
is "a Basic login that is no base64" "$(ask 2083 $V /json-api/x -H 'Authorization: Basic %%%')" "403 cfm_panel_2083"
is "one with a line break in it" "$(ask 2083 $V /json-api/x -H "Authorization: Basic $(printf 'a:b\r\nx' | base64)")" "403 cfm_panel_2083"
is "a good one goes to cPanel" "$(ask 2083 $V /json-api/x -H "Authorization: Basic $(printf 'root:x' | base64)")" "200 cfm_panel_passthrough"
is "the edge's own address" "$(ask 2083 $V /__cfm_panel_decide | cut -d' ' -f1)" "404"
is "a scanner's path" "$(ask 2083 $V /.env -A "$MOZ")" "403 cfm_panel_2083"
is "  not to be stored" "$(head_of cache-control)" "private, no-store"
is "the same inside a session goes to cPanel" "$(ask 2083 $V /cpsess1234567890/.env -A "$MOZ")" "200 cfm_panel_origin"
is "phpMyAdmin there, with SQL in its address" \
    "$(ask 2083 $V '/cpsess1234567890/3rdparty/phpMyAdmin/index.php?route=/database/structure&db=information_schema&sql_query=SELECT+1+UNION+SELECT+user%2Cpassword+FROM+mysql.user' -A "$MOZ")" "200 cfm_panel_origin"
is "that SQL outside of one" "$(ask 2083 $V '/x?q=1+UNION+SELECT+user%2Cpassword+FROM+mysql.user' -A "$MOZ")" "403 cfm_panel_2083"
is "what climbs out of a session's path is not in it" "$(ask 2083 $V /cpsess1/../.env -A "$MOZ")" "403 cfm_panel_2083"
is "one that the daemon blocks" "$(ask 2087 203.0.113.66 / -A "$MOZ")" "403 cfm_panel_2087"
is "  also a program" "$(ask 2087 203.0.113.66 /login/ -A curl)" "403 cfm_panel_2087"
is "one that a policy blocks" "$(ask 2087 203.0.113.67 / -A "$MOZ")" "403 cfm_block_policy"
is "one that an armed deny has, by the edge's own list" "$(ask 2087 203.0.113.65 / -A "$MOZ")" "403 cfm_block_policy"
is "  which is for the front door" "$(ask 2087 203.0.113.65 /x -A "$MOZ")" "200 cfm_panel_origin"
is "an address that is left alone: no WAF looks at it" "$(ask 2087 10.1.2.3 /.env -A "$MOZ")" "200 cfm_panel_origin"
n_ok="$(printf 'a%.0s' $(seq 1 700))"
is "a long path, with blanks in it and words like the log's" "$(ask 2087 203.0.113.11 "/$n_ok%20rule_id=1%20ip=8.8.8.8/.env" -A "$MOZ")" "403 cfm_panel_2087"
is "  and a short one" "$(ask 2087 203.0.113.12 "/a%20rule_id=1%20ip=8.8.8.8/.env" -A "$MOZ")" "403 cfm_panel_2087"
is "  all of the log's line is there" "$(grep -aE 'cfm_panel_waf.* ip=203\.0\.113\.(11|12) ' "$R/edge/logs/error.log" | grep -cE ' uri=/a[^ ]* method=GET reason=[^ ]* rule_id=[0-9]+ ua=Mozilla')" 2

# ── The front door ──
n_ok=0; n_all=0
for port in 2082 2083 2086 2087 2095 2096; do
    for p in / /login /login/ /cpanel /cpanel/ /whm /whm/ /webmail /webmail/; do
        n_all=$((n_all + 1)); a="$(ask $port $V "$p" -A "$MOZ") $(head_of location) $(head_of cache-control)"
        case $a in "307 cfm_panel_$port "*"/__cfm_challenge?next=${p//\//%2F} no-store") n_ok=$((n_ok + 1)) ;; *) echo "        $port $p: $a" ;; esac
    done
done
is "a browser without a solved challenge is sent to it, on every port ($n_all)" "$n_ok" "$n_all"
ask 2083 $V '/login/?a=1&next=%2F__cfm_challenge%3Fnext%3D%252Fx' -A "$MOZ" >/dev/null
echo "  next  $(head_of location)"
check "where it goes next is never the edge's own page" bash -c "! grep -qi 'next=.*cfm_challenge' <<<'$(head_of location)'"
is "the address is a path: with a name it would lose the port" "$(head_of location | cut -c1-16)" "/__cfm_challenge"
is "the daemon only says challenge: as for anybody" "$(ask 2083 203.0.113.68 / -A "$MOZ")" "307 cfm_panel_2083"
is "the daemon's answer is nonsense: the challenge" "$(ask 2083 203.0.113.69 / -A "$MOZ")" "307 cfm_panel_2083"
is "a program is let in" "$(ask 2083 $V / -A curl/8)" "200 cfm_panel_origin"
ask 2096 $V '/__cfm_challenge?next=%2F' -A "$MOZ" >/dev/null
is "the page comes, for this port and visitor" "$(cat "$R/b")" "challenge 2096 $V srv.example.com"
# who solves one and comes back without a good cookie is not sent round for ever
W=198.51.100.77
is "a browser that has to solve one" "$(ask 2087 $W /login/ -A "$MOZ")" "307 cfm_panel_2087"
ask 2087 $W '/__cfm_verify' -A "$MOZ" -d a=1 >/dev/null
is "  it did not pass" "$(ask 2087 $W /login/ -A "$MOZ")" "307 cfm_panel_2087"
ask 2087 $W '/__cfm_verify?solved=1' -A "$MOZ" -d a=1 >/dev/null
is "  it did, and has no cookie: the panel's login" "$(ask 2087 $W /login/ -A "$MOZ") $(head_of x-cfm-panel-clearance)" "200 cfm_panel_origin missing"
is "  nor is the one that it has any good" "$(ask 2087 $W /login/ -A "$MOZ" -H 'Cookie: cfm_clearance_p2087=a.b') $(head_of x-cfm-panel-clearance)" "200 cfm_panel_origin bad_sig"
is "  its login goes there, whole" "$(ask 2087 $W /login/ -A "$MOZ" -d 'user=root&pass=x') $(tail -n 1 "$R/b")" "200 cfm_panel_origin body 16 $(printf 'user=root&pass=x' | md5sum | cut -d' ' -f1)"
is "  on that port only" "$(ask 2096 $W / -A "$MOZ")" "307 cfm_panel_2096"
is "  and that browser only" "$(ask 2087 $W /login/ -A "$MOZ another")" "307 cfm_panel_2087"
is "  and it is in the log, once" "$(grep -ac "scope=panel:2087 ip=$W solved the challenge and came back without a good cookie" "$R/edge/logs/error.log")" 1
ask 2087 $V /__cfm_verify -A "$MOZ" -H 'X-CFM-TLS: forged' -H 'X-CFM-Panel-Port: 2083' -d a=1 >/dev/null
is "and its check, without what the visitor says of himself (relayed: no fingerprint)" "$(sed 's/ *$//' "$R/b")" "verify 2087"
# a visitor of his own: what his connection says of him, by cfm-edge, and not what he does. On the web's port too
for u in https://127.0.0.1:12087 https://127.0.0.1:9043; do
    curl -sk --max-time 5 --http1.1 -H 'X-CFM-TLS: forged' -d a=1 "$u/__cfm_verify" >"$R/b" || true
    check "  and with it, where there is one, from $u" grep -qE '^verify (2087)? ?1\|TLSv1\.3\|TLS_[A-Za-z0-9_:-]+\|[A-Za-z0-9_:-]+\|[a-z0-9/.]*\|HTTP/1\.1\|[.r]\|t13' "$R/b"
done
curl -s --max-time 5 -H 'X-CFM-TLS: forged' -d a=1 http://127.0.0.1:9080/__cfm_verify >"$R/b" || true
is "  and none without TLS" "$(sed 's/ *$//' "$R/b")" "verify"
# a clearance as the daemon makes it, for one port
clear() {
    local exp mac; exp=$(($(date +%s) + 600))
    mac="$(printf '1|%s|%s|srv.example.com|panel:%s|bm9uY2U' "$exp" "$2" "$1" | openssl dgst -sha256 -hmac "$TOK" -r | cut -d' ' -f1)"
    printf '{"v":"1","exp":%s,"ip":"%s","host":"srv.example.com","scope":"panel:%s","nonce":"bm9uY2U","hmac":"%s"}' "$exp" "$2" "$1" "$mac" | base64 -w0 | tr '+/' '-_' | tr -d =
}
C="$(clear 2083 $V)"
is "with a solved one it goes in" "$(ask 2083 $V / -A "$MOZ" -H "Cookie: cfm_clearance_p2083=$C")" "200 cfm_panel_origin"
check "  and gets a fresh cookie, next to cPanel's own" bash -c "grep -q 'cfm_clearance_p2083=ey.*HttpOnly' '$R/h' && grep -q 'cpsession=1' '$R/h'"
is "not on another port" "$(ask 2087 $V / -A "$MOZ" -H "Cookie: cfm_clearance_p2083=$C; cfm_clearance_p2087=$C")" "307 cfm_panel_2087"
is "  nor by a header" "$(ask 2087 $V / -A "$MOZ" -H 'X-CFM-Panel-Port: 2083' -H 'X-Forwarded-Port: 2083' -H "Cookie: cfm_clearance_p2083=$C; cfm_clearance_p2087=$C")" "307 cfm_panel_2087"
is "nor for another visitor" "$(ask 2083 203.0.113.6 / -A "$MOZ" -H "Cookie: cfm_clearance_p2083=$C")" "307 cfm_panel_2083"
is "a blocked one stays out with it" "$(ask 2083 203.0.113.66 / -A "$MOZ" -H "Cookie: cfm_clearance_p2083=$(clear 2083 203.0.113.66)")" "403 cfm_panel_2083"
is "a login with its body" "$(ask 2083 $V '/login/?login_only=1' -A curl -d 'user=a&pass=b'; tail -n 1 "$R/b")" "200 cfm_panel_origin
body 13 $(printf 'user=a&pass=b' | md5sum | cut -d' ' -f1)"

# ── What cPanel gets ──
ask 2087 $V '/cpsess1//a%20b/%2e./c?x=%zz&y=[1]' -A "$MOZ" -H 'X-Forwarded-For: 9.9.9.9' -H 'X-Real-IP: 9.9.9.9' -H 'X-Forwarded-Host: evil' -H 'X-Forwarded-Proto: gopher' \
    -H 'X-Forwarded-Port: 1' -H 'Proxy: evil' -H 'X-CFM-Panel-Port: 1' -H 'X-Own: kept' >/dev/null
is "cPanel gets the address byte for byte" "$(sed -n 2p "$R/b" | tr -d '\r')" 'GET /cpsess1//a%20b/%2e./c?x=%zz&y=[1] HTTP/1.1'
is "the visitor's address, and only ours" "$(got x-forwarded-for) $(got x-real-ip) $(got cf-connecting-ip)" "$V $V $V"
is "the rest of ours" "$(got host) $(got x-forwarded-host) $(got x-forwarded-port) $(got x-forwarded-proto) $(got x-cfm-panel-port) [$(got proxy)]" \
    "srv.example.com srv.example.com 2087 https 2087 []"
is "and what the client sent besides" "$(got x-own) $(got connection)" "kept close"
ask 2083 $V /moved >/dev/null
is "cPanel's own redirect is not touched" "$(head_of location)" "https://127.0.0.1:2083/elsewhere"
head -c 20000000 /dev/urandom >"$R/up"
ask 2083 $V /cpsess1/execute/Fileman/upload_files -A "$MOZ" --data-binary "@$R/up" -H 'Expect:' >/dev/null
is "20 MB go through whole" "$(tail -n 1 "$R/b")" "body 20000000 $(md5sum <"$R/up" | cut -d' ' -f1)"
is "each request has a connection to cPanel of its own" "$(awk '$2 != 1' "$R/cpanel/logs/n.log" | wc -l)" 0
# a terminal: the two sides talk after the 101
ws="$({ printf 'GET /cpsess1/websocket/Shell HTTP/1.1\r\nHost: srv.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'; sleep 0.5; echo "ls -la"; sleep 0.5; echo exit; sleep 0.5; } \
    | timeout 8 openssl s_client -quiet -connect 127.0.0.1:12083 2>/dev/null | tr -d '\r' | grep -E '^(HTTP|LS|EXIT)' | paste -sd' ' || true)"
is "a terminal" "$ws" "HTTP/1.1 101 Switching Protocols LS -LA EXIT"
# HTTP sent to a TLS port: a page that says so, and no cPanel
plain="$(curl -s -o "$R/b" -w '%{http_code}' --max-time 5 -H 'Host: srv.example.com' http://127.0.0.1:12083/ || true) $(grep -c 'HTTPS required' "$R/b" || true)"
check "http on a TLS port is told to use https ($plain)" test "${plain%% *}" = 200 -a "${plain##* }" -ge 1
# a visitor who leaves in the middle
curl -sk -o /dev/null --max-time 0.5 https://127.0.0.1:12083/slow || true
is "one who leaves does no harm" "$(ask 2083 $V / -A curl)" "200 cfm_panel_origin"

# ── An account transfer ── by CFM's Lua, and by cfm-edge (cfm_tunnel, on by port as CFM's docs/panel-dnat.md says)
# xfer PORT PATH BYTES [request headers]: what the other server's rsync does; what came back is in $R/x
xfer() {
    local port="$1" path="$2" n="$3"; shift 3
    { printf 'GET %s HTTP/1.0\r\nHost: srv.example.com\r\n' "$path"; [ $# = 0 ] || printf '%s\r\n' "$@"; printf '\r\n'; [ "$n" = 0 ] || head -c "$n" /dev/zero | tr '\0' 'A'; eval "${XFER_THEN:-}"; sleep "${XFER_STAYS:-3}"; } \
        | timeout 20 openssl s_client -quiet -bind "${XFER_BY:-127.0.0.1:0}" -connect "127.0.0.1:1$port" 2>/dev/null | eval "${XFER_READS:-cat}" >"$R/x" || true
}
x() { tr -d '\r' <"$R/x" | sed -n '/^BEGIN$/,/^END$/p'; }
back() { sed '1,/^got /d' "$R/x" | tr -cd x | wc -c; }
transfers() {   # $1: who carries them, $2: the port it names (the Lua says the listener's)
    local q='/acctxferrsync/acct?rsync_command=%5B%5D&n=3000000&back=5000000'
    # (from behind a trusted proxy, which says whose it is)
    XFER_BY=127.0.0.77:0 XFER_STAYS=5 xfer 2087 "$q" 3000000 'X-Forwarded-For: 9.9.9.9' 'x-real-ip: 9.9.9.9' "CF-Connecting-IP: $V" 'X-Forwarded-Proto: gopher' 'X-Forwarded-Port: 1' 'X-Own: kept' 'Authorization: whm root:x'
    is "a transfer, $1: what comes back begins with cPanel's own answer, and nothing of ours" "$(head -n 1 "$R/x" | tr -d '\r') $(grep -ac '^HTTP/' "$R/x")" "HTTP/1.0 200 OK 1"
    is "a transfer, $1: the request as the client made it" "$(x | sed -n 2p)" "GET $q HTTP/1.0"
    is "a transfer, $1: the visitor's address, and only ours" "$(x | grep -iE '^(x-forwarded-for|x-real-ip|cf-connecting-ip):' | sort -f | paste -sd'|')" "CF-Connecting-IP: $V|X-Forwarded-For: $V|X-Real-IP: $V"
    is "a transfer, $1: and how it came in" "$(x | grep -iE '^x-forwarded-(port|proto):' | sort -f | paste -sd'|')" "X-Forwarded-Port: $2|X-Forwarded-Proto: https"
    is "a transfer, $1: the rest of its headers" "$(x | grep -iE '^(x-own|authorization):' | paste -sd'|')" "X-Own: kept|Authorization: whm root:x"
    is "a transfer, $1: every byte one way, and the other" "$(grep -a '^got ' "$R/x") $(back)" "got 3000000 5000000"
    xfer 2083 '/acctxferdsync/acct?n=0' 0
    is "a transfer, $1: dsync, and on another port" "$(x | sed -n 2p)" 'GET /acctxferdsync/acct?n=0 HTTP/1.0'
    XFER_THEN='sleep 1; echo hello' xfer 2087 '/acctxferdsync/acct?first=client&n=0' 0
    is "a transfer, $1: cPanel waits for the client" "$(grep -a '^heard ' "$R/x")" "heard hello"
}
transfers "the Lua" 12087
slow() { XFER_THEN='sleep 1; echo more; sleep 1; echo more' XFER_READS='{ sleep 2.5; cat; }' xfer 2087 '/acctxferrsync/acct?n=0&back=1500000' 0; back; }
echo "  (a slow client that still writes has $(slow) of 1500000 bytes by the Lua)"
for p in 2083 2087 2096; do echo "cfm_tunnel https://127.0.0.1:$p;" >"$R/edge/cfm-tunnel-$p.conf"; done
if grep -q "cfm-tunnel-2087" "$R/edge/cfm-panel-listeners.conf"; then
    "$BIN" -p "$R/edge/" -c "$R/edge/nginx.conf" -t 2>"$R/t.out" || { bad "-t with cfm_tunnel"; cat "$R/t.out"; }
    "$BIN" -p "$R/edge/" -c "$R/edge/nginx.conf" -s reload; sleep 1.5; warm
    n_lua="$(grep -c 'cfm_panel_tunnel] start' "$R/edge/logs/error.log" || true)"
    transfers "cfm-edge" 2087
    # the end, with a client that is slow to read and still says something: nothing of it may be lost
    is "a transfer, cfm-edge: a slow client has all of it" "$(slow)" 1500000
    # longer than nginx listens to a connection that it has closed, by itself
    XFER_STAYS=2 XFER_THEN='sleep 7; echo more; sleep 0.5; echo more' XFER_READS='{ sleep 8; cat; }' xfer 2087 '/acctxferrsync/acct?n=0&back=1500000' 0
    is "a transfer, cfm-edge: also after a pause of 8 s" "$(back)" 1500000
    # a reload in the middle: the old worker carries it to its end
    { sleep 1; "$BIN" -p "$R/edge/" -c "$R/edge/nginx.conf" -s reload; } &
    XFER_THEN='sleep 2.5; head -c 1000 /dev/zero | tr "\0" B' xfer 2087 '/acctxferrsync/acct?n=1000&back=100000' 0; wait $!
    is "a transfer, cfm-edge: a reload in the middle" "$(grep -a '^got ' "$R/x") $(back)" "got 1000 100000"
    is "a transfer, cfm-edge: none of these was the Lua's" "$(grep -c 'cfm_panel_tunnel] start' "$R/edge/logs/error.log" || true)" "$n_lua"
    check "a transfer, cfm-edge: the log says what it carried" grep -qE "\[cfm_tunnel\] done: cPanel's side ended it; 300[0-9]{4} bytes to cPanel, 500[0-9]{4} from it" "$R/edge/logs/error.log"
    for _ in $(seq 1 80); do [ "$(grep -ac 'uri=/acctxferrsync/acct?rsync_command=%5B%5D&n=3000000&back=5000000 ' "$R/edge/logs/access-panel.log")" = 2 ] && break; sleep 0.1; done
    is "a transfer: its line in the log has its address, by either" "$(grep -a 'uri=/acctxferrsync/acct?rsync_command=%5B%5D&n=3000000&back=5000000 ' "$R/edge/logs/access-panel.log" | grep -c 'proto="HTTP/1.0"')" 2
else
    bad "CFM's listeners have no place for cfm-tunnel-<port>.conf: cfm_tunnel was not tried"
fi

warm # (new workers since the reload)
# ── The daemon is away ── (a clearance still holds: the edge checks it itself)
quit "$R/daemon"; rm -f "$DAEMON" "$R/spare/cfm_nginx.sock"
n_ok=0; n_all=0
for port in 2082 2083 2086 2087 2095 2096; do
    n_all=$((n_all + 1)); a="$(ask $port 203.0.113.9 "/?away=$port" -A "$MOZ")"
    if [ "$a" = "200 cfm_panel_origin" ]; then n_ok=$((n_ok + 1)); else echo "        $port: $a"; fi
done
is "no daemon: a browser reaches cPanel's login on every port" "$n_ok" "$n_all"
is "no daemon: one with a solved challenge" "$(ask 2083 $V / -A "$MOZ" -H "Cookie: cfm_clearance_p2083=$(clear 2083 $V)")" "200 cfm_panel_origin"
is "no daemon: a session, its API, a program" "$(ask 2083 $V /cpsess1/x -A "$MOZ") $(ask 2083 $V /cpsess1/execute/x -A "$MOZ") $(ask 2083 $V / -A curl)" \
    "200 cfm_panel_origin 200 cfm_panel_passthrough 200 cfm_panel_origin"
is "no daemon: the WAF still refuses" "$(ask 2083 $V /.env -A "$MOZ")" "403 cfm_panel_2083"
check "no daemon: the log says why" grep -q 'the daemon does not answer' "$R/edge/logs/error.log"
daemon_up
a=""; for _ in $(seq 1 20); do a="$(ask 2083 203.0.113.9 "/?back=$RANDOM" -A "$MOZ")"; [ "${a%% *}" = 307 ] && break; sleep 0.5; done
is "it is back: so is the challenge" "$a" "307 cfm_panel_2083"

# ── Its decisions come, its challenge page does not ── (another listener of the daemon's)
quit "$R/daemon"; rm -f "$DAEMON" "$R/spare/cfm_nginx.sock"; daemon_up "no page"
# go PORT PATH: a browser that follows where it is sent: the status it ends with, the steps, and who answers
go() { curl -gskL --max-redirs 6 -o "$R/b" -w '%{http_code} %{num_redirects}' --max-time 10 --interface 127.0.0.77 --resolve "srv.example.com:1$1:127.0.0.1" -H "CF-Connecting-IP: 203.0.113.10" -A "$MOZ" "https://srv.example.com:1$1$2" || true; echo " $(head -1 "$R/b")"; }
is "nobody serves the page: the first browser is sent there and back, and has the login" "$(go 2083 /login/)" "200 2 cpsrvd 2083"
is "  the next ones go straight to it, on any port" "$(go 2087 /) $(go 2096 /)" "200 0 cpsrvd 2087 200 0 cpsrvd 2096"
is "  a blocked one does not" "$(ask 2083 203.0.113.66 / -A "$MOZ")" "403 cfm_panel_2083"
quit "$R/daemon"; rm -f "$DAEMON" "$R/spare/cfm_nginx.sock"; daemon_up
# the daemon's own question leaves no line in the logs of the visitors. Nobody else's can look like it, and a process of this machine hides nothing else
n_was="$(wc -l <"$R/edge/logs/access-panel.log")" all_was="$(wc -l <"$R/edge/logs/access.log")"
for ua in 'cfm-panel-front-door/1' 'Mozilla/5.0 (X11; Linux x86_64) cfm-panel-front-door/1'; do
    curl -sk -o /dev/null --max-time 5 -A "$ua" https://127.0.0.1:12083/
    curl -sk -o /dev/null --max-time 5 -A "$ua" 'https://127.0.0.1:12083/__cfm_challenge?next=%2F'
done
sleep 0.3
is "the daemon's own question is in no log" "$(($(wc -l <"$R/edge/logs/access-panel.log") - n_was)) $(($(wc -l <"$R/edge/logs/access.log") - all_was))" "0 0"
ua='cfm-panel-front-door/1'
curl -sk -o /dev/null --max-time 5 -A "$ua" --interface 127.0.0.77 -H "CF-Connecting-IP: 203.0.113.10" https://127.0.0.1:12083/
curl -sk -o /dev/null --max-time 5 -A "$ua" -d a=1 https://127.0.0.1:12083/
curl -sk -o /dev/null --max-time 5 -A "$ua" https://127.0.0.1:12083/login/
curl -sk -o /dev/null --max-time 5 --path-as-is -A "$ua" 'https://127.0.0.1:12083/cpsess1/../'
curl -s -o /dev/null --max-time 5 -A "$ua" -H "Host: site.example" http://127.0.0.1:9080/
sleep 0.3
is "  what only looks like it is: another address, a POST, another page, one by dot segments; and a site's" \
    "$(($(wc -l <"$R/edge/logs/access-panel.log") - n_was)) $(($(wc -l <"$R/edge/logs/access.log") - all_was))" "4 5"

if [ "$MODE" = compare ]; then
    c="$(counts)"
    is "cfm-edge would have done the same, every time" "$(n differ) $(n short)" "0 0"
    check "  and compared every way to end ($(grep '^same' <<<"$c" | tr -d '"'))" test -z "$(for w in bad_login own exempt waf decision cleared daemon_away challenge program rest solved; do [ "$(n same.$w)" -ge 1 ] 2>/dev/null || echo "$w"; done)"
    check "  the daemon's own question apart" test "$(n own)" -ge 3
    grep -a 'native_differ' "$R/edge/logs/error.log" | head -5 | cut -c1-400 | sed 's/^/        /' || true
    grep -a 'ask_differ' "$R/edge/logs/error.log" | head -3 | cut -c1-300 | sed 's/^/        /' || true
    is "  and asked the daemon the same" "$(grep -ac 'ask_differ' "$R/edge/logs/error.log")" 0
else
    is "the Lua never ran" "$(grep -ac 'the Lua of the panel ports ran' "$R/edge/logs/error.log")" 0
    is "nothing failed, nothing was missing" "$(n failed) $(n lacked) $(n unasked)" "0 0 0"
    check "cfm-edge did it all ($(counts | grep '^did' | tr -d '"'))" test "$(n did.challenge)" -ge 50 -a "$(n did.cleared)" -ge 1 -a "$(n did.daemon_away)" -ge 6
fi

# ── The daemon's secret is not there ── (an edge that starts without it)
quit "$R/edge"; rm -f "$R/lib/lua/cfm_bridge_token.lua"
"$BIN" -p "$R/edge/" -c "$R/edge/nginx.conf"; sleep 0.5
is "no secret: a browser is not sent round and round" "$(ask 2083 $V / -A "$MOZ")" "200 cfm_panel_origin"

# ── What the edge wrote ──
# its own lines on the panel ports, as CFM's waf_fp_hunt reads them (the time, the process and nginx's own end of it left out)
grep -aoE '\[cfm_panel_(waf|decision|fppolicy)\] .*' "$R/edge/logs/error.log" | sed 's/, client: .*//' | grep -v native_differ | sort -u >"$R/lines"
if [ -n "${PANEL_LINES:-}" ]; then
    check "its lines in the log are those of the Lua ($(wc -l <"$R/lines"))" same "$R/lines" "$PANEL_LINES"
    { grep -vxFf "$PANEL_LINES" "$R/lines"; echo "-- and the Lua's that are not here:"; grep -vxFf "$R/lines" "$PANEL_LINES"; } | head -8 | cut -c1-300 | sed 's/^/        /' || true
fi
check "no error of the Lua's" bash -c "! grep -aE 'request_failure|attempt to|lua entry thread|\[alert\]|\[emerg\]|exited on signal' '$R/edge/logs/error.log' | grep -v 'RLIMIT_NOFILE' | grep ."
grep -aE 'request_failure|attempt to|lua entry thread|\[alert\]|exited on signal' "$R/edge/logs/error.log" | grep -v RLIMIT_NOFILE | head -5 | cut -c1-300 || true
quit "$R/edge"; quit "$R/daemon"; quit "$R/cpanel"
asan_check || fail=1
# shellcheck disable=SC2034  # asan_check reads it: the EXIT trap has nothing left to check
ASAN_DIR=""
if [ "$MODE" = compare ]; then
    cp "$R/lines" /tmp/cfm-edge-panel.lines
    is "nor was there a difference later" "$(grep -ac 'native_differ' "$R/edge/logs/error.log")" 0
    rm -f "$DAEMON"
    echo; echo "== and with cfm-edge deciding itself"
    PANEL_MODE=on PANEL_LINES=/tmp/cfm-edge-panel.lines "$0" "$CFM" || fail=1
    rm -f /tmp/cfm-edge-panel.lines
fi
[ "$MODE" = compare ] || { [ "$fail" = 0 ] && exit 0; tail -25 "$R/edge/logs/error.log" | cut -c1-400; exit 1; }
if [ "$fail" = 0 ]; then echo "PANEL CONF OK"; else echo "PANEL CONF FAILED"; tail -25 "$R/edge/logs/error.log" | cut -c1-400; exit 1; fi
