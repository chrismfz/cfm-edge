#!/bin/bash
# smoke.sh — prove an INSTALLED cfm-edge can do what CFM's edge asks of it.
#
# Run as root on a host (or container) where the rpm or the .deb is installed
# and nothing listens on 127.0.0.1:9099/9443/9081/9098. It starts its own instance from a scratch prefix (never
# /etc/cfm-edge), so it is safe next to a live edge.
#
# Covers the edge features CFM depends on (checked against cfm's configs/):
#   - every non-CFM Lua module CFM requires: cjson(.safe), bit, ngx.ssl,
#     ngx.balancer, resty.http (+ resty.core/lrucache);
#   - TLS + HTTP/2, and the QUIC/HTTP/3 listener parses and binds; a QUIC
#     handshake with ALPN h3 and the cert by SNI (where the system OpenSSL is
#     3.2+, the first with a QUIC client: EL9, EL10, Debian 13);
#   - ssl_certificate_by_lua (sslcollector's path: clear + set cert from PEM);
#   - balancer_by_lua (cfm.lua's origin-keepalive upstreams);
#   - the binary's linkage: private LuaJIT, no system libssl/libcrypto.
set -euo pipefail

# Everything here is loopback: never route it through an egress proxy.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

BIN="${BIN:-/usr/sbin/cfm-edge}"
fail=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; fail=1; }
check(){ local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

# The workers' group: `user nobody;` alone means group nobody, which EL has
# and Debian / Ubuntu do not (theirs is nogroup).
NOBODY_GROUP="$(id -gn nobody 2>/dev/null || echo nobody)"

P="$(mktemp -d /tmp/cfm-edge-smoke.XXXXXX)"
trap '"$BIN" -p "$P" -c "$P/conf/nginx.conf" -s stop >/dev/null 2>&1 || true; rm -rf "$P"' EXIT
mkdir -p "$P"/{conf,logs,certs}

echo "== binary"
"$BIN" -V 2>"$P/V" || true
cat "$P/V"
check "nginx -V names lua-nginx-module" grep -q 'lua-nginx-module' "$P/V"
check "built with OpenSSL 3.5" grep -qE 'built with OpenSSL 3\.5\.' "$P/V"
check "http_v3 compiled in" grep -q -- '--with-http_v3_module' "$P/V"
# ngx_cfm (modules/ngx_cfm, Rust) is in every build, off until `cfm_body on`.
NGX_CFM=0; grep -q 'modules/ngx_cfm' "$P/V" && NGX_CFM=1
check "ngx_cfm compiled in" test "$NGX_CFM" = 1
# The certificate store's lookup for LuaJIT's FFI (phase 3a, ROADMAP §4):
# CFM's sslcollector.lua resolves it by name, so the binary must export it.
check "exports cfm_certs_lookup_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_lookup_v1"
check "exports cfm_certs_serve_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_serve_v1"
check "exports cfm_native_status_v1 (cfm_geo_table)" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_native_status_v1"
# CFM's downgrade guard looks for this name in the binary (patches/nginx/0008)
check "has ngx_ssl_cfm_client_hello_hook (cfm_fp)" bash -c "nm -D --defined-only '$BIN' | grep -qw ngx_ssl_cfm_client_hello_hook"
check "exports cfm_waf_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_waf_v1"
check "exports cfm_waf_request_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_waf_request_v1"
check "exports cfm_waf_loaded_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_waf_loaded_v1"
check "exports cfm_certs_blob_v1 (reads blob=)" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_blob_v1"
check "exports cfm_certs_parse_v1 (reads parse=)" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_parse_v1"
check "exports cfm_certs_callback_v1 (reads callback=)" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_callback_v1"
check "exports cfm_certs_alone_v1 (reads alone=)" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_alone_v1"
check "exports cfm_certs_own_v1 (reads own=)" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_own_v1"
check "exports cfm_certs_aside_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_aside_v1"
check "exports cfm_certs_counts_v1 for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw cfm_certs_counts_v1"
# -v keeps the stock "nginx/X" (CFM's edgeengine.ParseVersionToken reads it);
# only what clients see says cfm-edge (patches/nginx/0001).
check "-v still reports nginx/<version>" grep -qE '^nginx version: nginx/[0-9]' "$P/V"
ldd "$BIN" >"$P/ldd"
check "links the private LuaJIT" grep -qE 'libluajit-5\.1\.so\.2 => /usr/lib/cfm-edge/luajit/lib/' "$P/ldd"
check "no unresolved libraries" bash -c "! grep -q 'not found' '$P/ldd'"
check "no system libssl/libcrypto" bash -c "! grep -qE 'lib(ssl|crypto)\.so' '$P/ldd'"
# The static OpenSSL must not look for its config (openssl.cnf, which can load
# providers/engines) under a build directory. Its MODULESDIR/ENGINESDIR still
# name the build tree (nginx fixes OpenSSL's --prefix), but they are only used
# when a config or OPENSSL_MODULES asks for a module.
check "OPENSSLDIR is the private /usr/lib/cfm-edge/ssl" bash -c \
    "strings '$BIN' | grep -q '^/usr/lib/cfm-edge/ssl\$' && ! strings '$BIN' | grep -qE '\.openssl/ssl\$'"
# OpenSSL is static, so LuaJIT FFI users (resty.sha256 = cfm_clearance's
# HMAC backend on this edge: there is no ngx.hmac_sha256 in stock ngx_lua)
# reach it only if the binary exports its symbols (nginx links with -Wl,-E).
# cfm_SSL_client_hello_get0_extensions_raw is our OpenSSL patch (patches/openssl):
# ngx_cfm's cfm_fp reads the hello through it. The Lua of a CFM before 2026-12-27
# does too, over the FFI, with SSL_client_hello_get0_ciphers,
# _get0_legacy_version and _isv2.
for sym in SHA256_Init SHA256_Update SHA256_Final ngx_http_lua_ffi_get_ctx_ref \
           cfm_SSL_client_hello_get0_extensions_raw SSL_client_hello_get0_ciphers \
           SSL_client_hello_get0_legacy_version SSL_client_hello_isv2; do
    check "exports $sym for FFI" bash -c "nm -D --defined-only '$BIN' | grep -qw $sym"
done

echo "== systemd unit"
U=/usr/lib/systemd/system/cfm-edge.service
check "unit installed" test -f "$U"
# A graceful stop (SIGQUIT) needs time to finish open uploads and websockets.
check "TimeoutStopSec=90 (graceful stop)" grep -qx 'TimeoutStopSec=90' "$U"
check "LimitNOFILE=262144 (as openresty.service)" grep -qx 'LimitNOFILE=262144' "$U"
check "KillSignal=SIGQUIT" grep -qx 'KillSignal=SIGQUIT' "$U"
# Every listener is above 1024: the bounding set has no CAP_NET_BIND_SERVICE.
check "no CAP_NET_BIND_SERVICE" bash -c "grep -q '^CapabilityBoundingSet=' '$U' && ! grep -q '^CapabilityBoundingSet=.*CAP_NET_BIND_SERVICE' '$U'"
check "ProtectProc=invisible" grep -qx 'ProtectProc=invisible' "$U"
# The pid is in the unit's RuntimeDirectory and equals the compiled default
# (CFM's config sets none): a mismatch gets the edge killed at start.
check "PIDFile=/run/cfm-edge/cfm-edge.pid" grep -qx 'PIDFile=/run/cfm-edge/cfm-edge.pid' "$U"
check "RuntimeDirectory=cfm-edge" grep -qx 'RuntimeDirectory=cfm-edge' "$U"
check "compiled --pid-path = PIDFile" bash -c "'$BIN' -V 2>&1 | grep -q -- '--pid-path=/run/cfm-edge/cfm-edge.pid '"
# The pid dir exists while the edge is stopped: `cfm-edge -t` opens the pid
# file, and CFM runs -t before the edge starts (cfm-edge-listen-v6.service,
# the install script). tmpfiles.d makes it at boot, %post at install.
check "RuntimeDirectoryPreserve=yes" grep -qx 'RuntimeDirectoryPreserve=yes' "$U"
check "tmpfiles.d makes /run/cfm-edge" grep -qxE 'd /run/cfm-edge 0755 root root -' /usr/lib/tmpfiles.d/cfm-edge.conf
check "/run/cfm-edge exists after install (edge never started)" test -d /run/cfm-edge
check "cfm-edge -t passes with the edge stopped" "$BIN" -t -q
check "no Conflicts= with the live edge" bash -c "! grep -q '^Conflicts=' '$U'"
# Hardening (ROADMAP.md §2): the write paths the edge needs, or a large
# upload/response fails with EROFS at run time while the edge looks healthy.
check "ProtectSystem=strict" grep -qx 'ProtectSystem=strict' "$U"
for p in /var/log/cfm-edge /var/cache/nginx /var/lib/cfm-edge /var/lib/cfm/nginx /var/lib/cfm/scanner; do
    check "ReadWritePaths has $p" bash -c "grep '^ReadWritePaths=' '$U' | tr ' =' '\n\n' | grep -qx '$p'"
done
# /run stays read-only: /run/systemd/system is a unit load path.
check "ReadWritePaths has no /run" bash -c "! grep '^ReadWritePaths=' '$U' | tr ' =' '\n\n' | grep -qxE '/run|/var/run'"
# ...and it is read-only, explicitly: on EL9/EL10 systemd leaves the /run
# tmpfs rw when ProtectSystem=strict comes with ProtectKernelTunables= or
# ProtectControlGroups= (both in the unit); strict alone, or EL8, makes it ro.
check "ReadOnlyPaths=/run" grep -qx 'ReadOnlyPaths=/run' "$U"
check "UMask=0027 (logs not world-readable)" grep -qx 'UMask=0027' "$U"
check "ProtectHome=yes" grep -qx 'ProtectHome=yes' "$U"
check "NoNewPrivileges=yes" grep -qx 'NoNewPrivileges=yes' "$U"
check "no MemoryDenyWriteExecute (LuaJIT JIT)" bash -c "! grep -q '^MemoryDenyWriteExecute' '$U'"

echo "== post-upgrade restart"
R=/usr/lib/cfm-edge/upgrade-restart.sh
check "upgrade-restart.sh installed, executable" test -x "$R"
check "upgrade-restart.sh parses as sh" sh -n "$R"
# The certificate store's downgrade guard: one per build, at a path of its own.
G=$(ls /usr/lib/cfm-edge/certs-serve-guard-*.sh 2>/dev/null)
check "one certs-serve-guard-<version>.sh installed, executable" bash -c "[ \$(ls /usr/lib/cfm-edge/certs-serve-guard-*.sh | wc -l) = 1 ] && test -x '$G'"
# With this package's own binary (it exports cfm_certs_serve_v1) the guard
# keeps serve=; with a binary that lacks it, it removes it.
check "certs-serve-guard.sh keeps serve= for this binary" bash -c "d=\$(mktemp); printf 'cfm_certs_shadow /x serve=on;\n' >\$d; CFM_CERTS_DROPIN=\$d sh '$G' package && grep -q 'serve=on' \$d; r=\$?; rm -f \$d; exit \$r"
check "certs-serve-guard.sh removes serve= for a binary without the symbol" bash -c "d=\$(mktemp); b=\$(mktemp); printf 'nginx' >\$b; printf 'cfm_certs_shadow /x serve=on;\n' >\$d; CFM_CERTS_DROPIN=\$d CFM_EDGE_BIN=\$b sh '$G' package >/dev/null && ! grep -q 'serve=' \$d; r=\$?; rm -f \$d \$b; exit \$r"
check "certs-serve-guard.sh keeps blob= for this binary" bash -c "d=\$(mktemp); printf 'cfm_certs_shadow /x blob=on;\n' >\$d; CFM_CERTS_DROPIN=\$d sh '$G' package && grep -q 'blob=on' \$d; r=\$?; rm -f \$d; exit \$r"
# CFM_EDGE_PKG (rpm|deb, set by tools/container-build.sh) says which package
# this run installed: its checks below must then run, or the smoke fails (a
# test that cannot run must fail). Unset (a host run by hand), each branch
# runs where its package manager has cfm-edge installed.
PKG="${CFM_EDGE_PKG:-}"
case "$PKG" in ''|rpm|deb) ;; *) bad "CFM_EDGE_PKG='$PKG' (rpm or deb)";; esac
ran_pkg=""
# The rpm runs it after the transaction, and never restarts in postun itself.
if command -v rpm >/dev/null 2>&1 && rpm -q cfm-edge >/dev/null 2>&1; then
    ran_pkg="$ran_pkg rpm"
    check "posttrans runs upgrade-restart.sh" bash -c "rpm -q --scripts cfm-edge | sed -n '/^posttrans/,/^[a-z]* scriptlet/p' | grep -q '$R'"
    check "no restart-on-upgrade in postun" bash -c "! rpm -q --scripts cfm-edge | sed -n '/^postun/,/^[a-z]* scriptlet/p' | grep -qE 'try-restart|restart |mark-restart'"
    check "preun runs this build's certs-serve-guard (a downgrade's serve=)" bash -c "rpm -q --scripts cfm-edge | sed -n '/^preuninstall scriptlet/,/^[a-z]* scriptlet/p' | grep -q '$G package'"
    check "preun runs it for a removal too, package before remove" bash -c "rpm -q --scripts cfm-edge | sed -n '/^preuninstall scriptlet/,/^[a-z]* scriptlet/p' | grep -oE '$G (package|remove)' | tr '\n' ' ' | grep -qx '$G package $G remove '"
    check "preun's guard path is this rpm's version" bash -c "case '$G' in *-\$(rpm -q --qf '%{VERSION}-%{RELEASE}' cfm-edge).sh) ;; *) exit 1;; esac"
fi
# The .deb: the same restart from a dpkg trigger (after the whole dpkg run),
# never from prerm / postrm, and NO dpkg conffile (CFM rewrites
# /etc/cfm-edge/nginx.conf; a conffile would stop `apt upgrade -y`).
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' cfm-edge 2>/dev/null | grep -q 'ok installed'; then
    ran_pkg="$ran_pkg deb"
    I=/var/lib/dpkg/info
    check "deb: interest-noawait cfm-edge-upgrade-restart" grep -qx 'interest-noawait cfm-edge-upgrade-restart' "$I/cfm-edge.triggers"
    check "deb: postinst triggered runs upgrade-restart.sh" bash -c "sed -n '/^triggered)/,/;;/p' '$I/cfm-edge.postinst' | grep -q 'upgrade-restart.sh'"
    check "deb: postrm upgrade runs this build's certs-serve-guard (a downgrade's serve=)" bash -c "sed -n '/^upgrade)/,/;;/p' '$I/cfm-edge.postrm' | grep -q '$G package'"
    check "deb: prerm remove runs it (serve= goes with the package)" bash -c "sed -n '/^remove)/,/;;/p' '$I/cfm-edge.prerm' | grep -q '$G remove'"
    check "deb: no restart in prerm / postrm" bash -c "! grep -hE 'try-restart|restart |deb-systemd-invoke' '$I/cfm-edge.prerm' '$I/cfm-edge.postrm'"
    check "deb: no dpkg conffile" bash -c "[ -z \"\$(dpkg-query -W -f='\${Conffiles}' cfm-edge)\" ]"
    check "deb: /etc seeded from the defaults (sums recorded)" bash -c "for f in /etc/cfm-edge/nginx.conf /etc/cfm-edge/mime.types /etc/logrotate.d/cfm-edge; do test -f \$f || exit 1; done; test -s /var/lib/cfm-edge/config-files.sha256"
fi
if [ -n "$PKG" ]; then
    case " $ran_pkg " in
        *" $PKG "*) ok "the $PKG package checks ran" ;;
        *) bad "CFM_EDGE_PKG=$PKG, but its package manager does not report cfm-edge installed: the $PKG checks did not run" ;;
    esac
fi
# Not running here (the smoke test runs its own instance, not the unit):
# the script must do nothing and exit 0.
check "upgrade-restart.sh is a no-op for a stopped edge (no output, exit 0)" bash -c "systemctl is-active --quiet cfm-edge 2>/dev/null || [ -z \"\$('$R' 2>&1)\" ]"

echo "== logrotate"
L=/etc/logrotate.d/cfm-edge
check "logrotate config installed" test -f "$L"
# CFM's hourly pass runs this file so the cap fires between daily runs.
check "maxsize 2G (size cap, as CFM's OpenResty logs)" grep -qE '^\s*maxsize\s+2G\s*$' "$L"
check "rotate 7" grep -qE '^\s*rotate\s+7\s*$' "$L"
check "create 0640 (as the unit's UMask)" grep -qE '^\s*create\s+0640\s*$' "$L"
# USR1 through systemd, never a pid file (a stale one can name another process).
check "postrotate signals the unit's main process" grep -qF 'systemctl kill --kill-who=main -s USR1 cfm-edge.service' "$L"
check "postrotate reads no pid file" bash -c "! grep -qE '\.pid' '$L'"
check "dateext with a to-the-second dateformat" grep -qE '^\s*dateformat\s+-%Y%m%d-%H%M%S\s*$' "$L"
if command -v logrotate >/dev/null 2>&1; then
    check "logrotate -d parses it" logrotate -d "$L"
    # Two forced rotations a second apart, with ONLY this file (as CFM's
    # hourly pass runs it): both succeed, and name their generations by
    # date, never .1 (which the distro's daily run would not count).
    # They run on a COPY of the packaged rule whose log glob and pid file
    # point into $P: `logrotate -f` on the real file would rotate every live
    # /var/log/cfm-edge/*.log and USR1 the production master next to a live
    # edge (this script promises it is safe there).
    lr_dir="$P/lr"; lr_conf="$P/logrotate-cfm-edge.conf"; lr_state="$P/logrotate.state"
    mkdir -p "$lr_dir"
    # (comments dropped: they name the live paths too)
    sed -e '/^[[:space:]]*#/d' -e "s|/var/log/cfm-edge/\*\.log|$lr_dir/*.log|" -e "s|cfm-edge\.service|cfm-edge-smoke-none.service|g" "$L" >"$lr_conf"
    check "the rotation copy points at the scratch dir, not the live logs" bash -c \
        "grep -qF '$lr_dir/*.log' '$lr_conf' && grep -qF 'cfm-edge-smoke-none.service' '$lr_conf' && ! grep -qE '/var/log/cfm-edge|/run/cfm-edge|cfm-edge\.service' '$lr_conf'"
    if grep -qE '/var/log/cfm-edge|/run/cfm-edge|cfm-edge\.service' "$lr_conf"; then
        bad "rotation copy still names a live path: not forcing a rotation"
    else
        echo one > "$lr_dir/smoke.log"
        check "forced rotation 1" logrotate -f -s "$lr_state" "$lr_conf"
        sleep 1
        echo two > "$lr_dir/smoke.log"
        check "forced rotation 2 in the same day (no name clash)" logrotate -f -s "$lr_state" "$lr_conf"
        check "generations are date-named, not .1" bash -c \
            "ls '$lr_dir/' | grep -qE '^smoke\.log-[0-9]{8}-[0-9]{6}' && ! ls '$lr_dir/' | grep -qE '^smoke\.log\.[0-9]'"
    fi
fi

echo "== package placeholder config"
check "cfm-edge -t on /etc/cfm-edge/nginx.conf" "$BIN" -t -q

# Two certificates: the static default, and the one Lua swaps in by SNI.
mkcert() { openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$1" \
           -keyout "$P/certs/$1.key" -out "$P/certs/$1.crt" >/dev/null 2>&1; }
mkcert default.test
mkcert lua.test
# Workers run as nobody: let them read the scratch prefix (test certs only).
chmod 0755 "$P" "$P/certs"; chmod 0644 "$P"/certs/*

# ngx_cfm's server: \$cfm_body_facts in an access log, the body proxied on.
# ... and the native WAF engine's, on the TLS server (HTTP/2 and HTTP/3 too).
RUSTCONF="" WAFLOC=""
if [ "$NGX_CFM" = 1 ]; then
    waf_needle="$(seq -s, 1000 1199)"
    printf '%s' '{"version": 1, "rules": [{"id": 7, "tag": "N", "where": [{"t": "file"}],' \
        ' "match": [{"op": "pm", "v": "'"$waf_needle"'"}]},' \
        '{"id": 90002, "tag": "FAULT", "phase": "request", "where": [{"t": "uri"}],' \
        ' "match": [{"op": "check", "v": "test_fault"}]},' \
        '{"id": 90003, "tag": "ASKED", "phase": "request", "where": [{"t": "uri"}],' \
        ' "match": [{"op": "pm", "v": "a"}]},' \
        '{"id": 90004, "tag": "HOST", "phase": "request", "where": [{"t": "header", "key": "host"}],' \
        ' "match": [{"op": "prefix", "v": "127.0.0.1"}],' \
        ' "all_of": [{"where": [{"t": "uri"}], "match": [{"op": "eq", "v": "host"}]}]}]}' >"$P/waf.rules"
    WAFLOC="location = /waf {
            cfm_body on;
            content_by_lua_block { ngx.req.read_body() ngx.say(ngx.var.cfm_waf_hits or 'none') }
        }
        # the rules on a request without its body, asked as CFM's Lua is to
        location = /ask {
            content_by_lua_block {
                local ffi = require 'ffi'
                ffi.cdef[[
                    typedef struct { const char *data; size_t len; } smoke_str_t;
                    typedef struct { uint32_t size, max; smoke_str_t method, uri, more[4]; } smoke_in_t;
                    typedef struct { uint32_t size, hits, unread; const uint32_t *hit, *unread_id; } smoke_out_t;
                    int cfm_waf_request_v1(void *r, const void *q, void *a);
                ]]
                local q, a = ffi.new('smoke_in_t'), ffi.new('smoke_out_t')
                local u = ngx.var.arg_u
                q.size, a.size, q.uri.data, q.uri.len = ffi.sizeof(q), ffi.sizeof(a), u, #u
                local n = ffi.C.cfm_waf_request_v1(require('resty.core.base').get_request(), q, a)
                ngx.say(n, ' ', n > 0 and a.hit[0] or '-', ' ', n > 1 and a.unread_id[0] or '-')
            }
        }"
    RUSTCONF="
    cfm_waf_rules $P/waf.rules;
    log_format facts '\$request_uri \$cfm_body_facts';
    server {
        listen 127.0.0.1:9098;
        client_max_body_size 16m;
        access_log $P/logs/body.log facts;
        cfm_body on;
        location /up  { proxy_pass http://127.0.0.1:9098/sink; }
        location /off { cfm_body off; proxy_pass http://127.0.0.1:9098/sink; }
        location = /sink { cfm_body off; access_log off; return 200 \"ok\\n\"; }
        # read, then redirected (a refused upstream, error_page to a named
        # location): nginx zeroes the module contexts, the facts must survive
        location /redir { proxy_pass http://127.0.0.1:1; error_page 502 = @after; }
        location @after { return 200 \"after\\n\"; }
    }"
fi

cat >"$P/conf/nginx.conf" <<EOF
user nobody $NOBODY_GROUP;
worker_processes 1;
error_log $P/logs/error.log info;
pid $P/logs/nginx.pid;
events { worker_connections 256; }
http {
    access_log off;
    server_tokens off;        # as CFM's edge config sets it
    client_body_temp_path $P/logs/cb;
    proxy_temp_path       $P/logs/px;
    lua_shared_dict smoke 1m;
$RUSTCONF

    upstream lua_balanced {
        server 0.0.0.1;
        balancer_by_lua_block {
            local b = require "ngx.balancer"
            assert(b.set_current_peer("127.0.0.1", 9099))
        }
    }

    server {
        listen 127.0.0.1:9099;
        location = /requires {
            default_type application/json;
            content_by_lua_block {
                local cjson = require "cjson.safe"
                local res = {}
                for _, m in ipairs({"cjson", "cjson.safe", "bit", "ngx.ssl", "ngx.balancer",
                                    "resty.core", "resty.lrucache", "resty.string", "resty.http"}) do
                    local ok, err = pcall(require, m)
                    res[m] = ok and "ok" or tostring(err)
                end
                res.shdict = ngx.shared.smoke:set("k", 1) and "ok" or "set failed"
                -- resty.sha256 over the FFI (cfm_clearance's HMAC-SHA256 backend here)
                local sha = require("resty.sha256"):new()
                sha:update("abc")
                local hex = require("resty.string").to_hex(sha:final())
                res.sha256 = (hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                             and "ok" or ("got " .. hex)
                ngx.say(cjson.encode(res))
            }
        }
        location = /hello { return 200 "hello\n"; }
        location = /tcpfp { return 200 "tcpfp=[\$cfm_tcpfp]\n"; }
        location = /hdrnames { return 200 "names=[\$cfm_hdr_names]\n"; }
        location = /ja4 { return 200 "ja4=[\$cfm_ja4] ja4n=[\$cfm_ja4n] qtp=[\$cfm_qtp]\n"; }
        location = /hello_types { content_by_lua_block { ngx.say(ngx.shared.smoke:get("hello_types")) } }
        location = /e404  { return 404; }
        location = /tokens { server_tokens on; return 404; }
    }

    server {
        listen 127.0.0.1:9081;
        location / { proxy_pass http://lua_balanced/hello; }
    }

    server {
        listen 127.0.0.1:9443 ssl;
        listen 127.0.0.1:9443 quic reuseport;
        http2 on;
        http3 on;
        ssl_certificate     $P/certs/default.test.crt;
        ssl_certificate_key $P/certs/default.test.key;
        ssl_certificate_by_lua_block {
            local ssl = require "ngx.ssl"
            if ssl.server_name() ~= "lua.test" then return end
            local function slurp(p) local f = assert(io.open(p)); local s = f:read("*a"); f:close(); return s end
            assert(ssl.clear_certs())
            assert(ssl.set_cert(assert(ssl.parse_pem_cert(slurp("$P/certs/lua.test.crt")))))
            assert(ssl.set_priv_key(assert(ssl.parse_pem_priv_key(slurp("$P/certs/lua.test.key")))))
        }
        # The raw extensions block from our OpenSSL patch
        # (patches/openssl), every type in wire order, unknown ones included.
        ssl_client_hello_by_lua_block {
            local ffi = require "ffi"
            local ssl = require "ngx.ssl"
            pcall(ffi.cdef, "size_t cfm_SSL_client_hello_get0_extensions_raw(void *s, const unsigned char **out);")
            local out = ffi.new("const unsigned char *[1]")
            local n = tonumber(ffi.C.cfm_SSL_client_hello_get0_extensions_raw(ssl.get_req_ssl_pointer(), out))
            local b = n > 0 and ffi.string(out[0], n) or ""
            local types, i = {}, 1
            while i + 3 <= #b do
                types[#types + 1] = b:byte(i) * 256 + b:byte(i + 1)
                i = i + 4 + b:byte(i + 2) * 256 + b:byte(i + 3)
            end
            ngx.shared.smoke:set("hello_types", "," .. table.concat(types, ",") .. ",")
        }
        $WAFLOC
        location = /h2fp { return 200 "h2fp=[\$cfm_h2fp]\n"; }
        location = /tlsrtt { return 200 "rtt=[\$cfm_tls_rtt]\n"; }
        location = /tcpfp { return 200 "tcpfp=[\$cfm_tcpfp]\n"; }
        location = /hdrnames { return 200 "names=[\$cfm_hdr_names]\n"; }
        location = /ja4 { return 200 "ja4=[\$cfm_ja4] ja4n=[\$cfm_ja4n] qtp=[\$cfm_qtp]\n"; }
        location / { return 200 "proto=\$server_protocol\n"; }
    }
}
EOF

echo "== CFM-shaped config"
check "-t on the smoke config (quic listener included)" "$BIN" -p "$P" -c "$P/conf/nginx.conf" -t -q
"$BIN" -p "$P" -c "$P/conf/nginx.conf"
for _ in $(seq 1 50); do [ -s "$P/logs/nginx.pid" ] && break; sleep 0.1; done
check "started" test -s "$P/logs/nginx.pid"

req="$(curl -fsS http://127.0.0.1:9099/requires || true)"
echo "  requires: $req"
for m in cjson cjson.safe bit ngx.ssl ngx.balancer resty.core resty.lrucache resty.string resty.http shdict sha256; do
    check "lua: $m" grep -q "\"$m\":\"ok\"" <<<"$req"
done


check "balancer_by_lua proxies" bash -c "curl -fsS http://127.0.0.1:9081/ | grep -q hello"
check "Server: cfm-edge on HTTP/1.1 (server_tokens off)" bash -c \
    "curl -sSI http://127.0.0.1:9099/hello | grep -qi '^server: cfm-edge.$'"
check "Server: cfm-edge on HTTP/2" bash -c \
    "curl -sSkI --http2 https://127.0.0.1:9443/ | grep -qi '^server: cfm-edge.$'"
check "server_tokens on: Server: cfm-edge/<nginx version>" bash -c \
    "curl -sSI http://127.0.0.1:9099/tokens | grep -qiE '^server: cfm-edge/[0-9]+\.[0-9]+\.[0-9]+.$'"
check "error page footer says cfm-edge, never nginx" bash -c \
    "body=\$(curl -sS http://127.0.0.1:9099/e404); grep -q '<center>cfm-edge</center>' <<<\"\$body\" && ! grep -qi 'nginx' <<<\"\$body\""
check "TLS + HTTP/2" bash -c "curl -fsSk --http2 https://127.0.0.1:9443/ | grep -q 'proto=HTTP/2.0'"
# \$cfm_h2fp (patches/nginx/0002): curl's h2 preface reads as Akamai's
# SETTINGS|WINDOW_UPDATE|PRIORITY|m/a/s/p|HEADERS-priority shape on HTTP/2,
# and the variable is empty on HTTP/1.1. CFM's h2 reading depends on both.
check "\$cfm_h2fp on HTTP/2" bash -c \
    "curl -fsSk --http2 https://127.0.0.1:9443/h2fp | grep -qE '^h2fp=\\[[0-9:;]+\\|[0-9]+\\|0\\|[masp,]+\\|0\\]\$'"
check "\$cfm_h2fp empty on HTTP/1.1" bash -c \
    "curl -fsSk --http1.1 https://127.0.0.1:9443/h2fp | grep -qx 'h2fp=\\[\\]'"
# \$cfm_tls_rtt (patches/nginx/0003): tls_us/tcp_srtt_us/tcp_rttvar_us/retrans
# on a full TLS 1.2 and 1.3 handshake (each version ends its flight with a
# different message), read as integers; CFM's relay reading needs both halves.
check "\$cfm_tls_rtt on TLS 1.3" bash -c \
    "curl -fsSk --tlsv1.3 https://127.0.0.1:9443/tlsrtt | grep -qE '^rtt=\\[[0-9]+/[0-9]+/[0-9]+/[0-9]+\\]\$'"
check "\$cfm_tls_rtt on TLS 1.2" bash -c \
    "curl -fsSk --tlsv1.2 --tls-max 1.2 https://127.0.0.1:9443/tlsrtt | grep -qE '^rtt=\\[[0-9]+/[0-9]+/[0-9]+/[0-9]+\\]\$'"
# A TLS 1.2 resumption ends the server's flight with Finished, not
# ServerHelloDone: the third path, and the one the TLS 1.2 fix (only the
# client's Finished ends the measurement) changed most.
tlsrtt_resumed() {
    openssl s_client -connect 127.0.0.1:9443 -tls1_2 -sess_out "$P/sess12" \
        </dev/null >/dev/null 2>&1 || return 1
    printf 'GET /tlsrtt HTTP/1.0\r\n\r\n' \
        | openssl s_client -connect 127.0.0.1:9443 -tls1_2 -sess_in "$P/sess12" \
              -ign_eof >"$P/res12" 2>&1
    grep -q '^Reused, TLSv1.2' "$P/res12" \
        && grep -qE '^rtt=\[[0-9]+/[0-9]+/[0-9]+/[0-9]+\]$' "$P/res12"
}
check "\$cfm_tls_rtt on a TLS 1.2 resumption" tlsrtt_resumed
# \$cfm_tcpfp (patches/nginx/0004): the client's SYN as JA4T|ttl|flags on
# plain HTTP and TLS. curl's SYN on loopback carries MSS, SACK, timestamps,
# NOP and window scale, so the option list is never empty; empty here means
# the listening socket lost TCP_SAVE_SYN (or this glibc has no TCP_SAVED_SYN).
check "\$cfm_tcpfp on HTTP/1.1" bash -c \
    "curl -fsS http://127.0.0.1:9099/tcpfp | grep -qE '^tcpfp=\\[[0-9]+_[0-9]+(-[0-9]+)+_[0-9]+_[0-9]+\\|[0-9]+\\|[de-]+\\]\$'"
check "\$cfm_tcpfp on HTTP/2" bash -c \
    "curl -fsSk --http2 https://127.0.0.1:9443/tcpfp | grep -qE '^tcpfp=\\[[0-9]+_[0-9]+(-[0-9]+)+_[0-9]+_[0-9]+\\|[0-9]+\\|[de-]+\\]\$'"
# \$cfm_hdr_names (patches/nginx/0007): the header names in arrival order,
# lower-cased, joined by ":"; CFM's header-order reading moves onto it.
check "\$cfm_hdr_names on HTTP/1.1" bash -c \
    "curl -fsS http://127.0.0.1:9099/hdrnames -H 'X-Smoke-A: 1' -H 'X-SMOKE-B: 2' | grep -qx 'names=\\[host:user-agent:accept:x-smoke-a:x-smoke-b\\]'"
check "\$cfm_hdr_names on HTTP/2" bash -c \
    "curl -fsSk --http2 https://127.0.0.1:9443/hdrnames -H 'X-Smoke-A: 1' | grep -qE '^names=\\[user-agent:accept:x-smoke-a:host\\]\$'"
# \$cfm_ja4, \$cfm_ja4n, \$cfm_qtp (patches/nginx/0008, ngx_cfm's cfm_fp): on by
# default over TLS, nothing on plain HTTP
check "\$cfm_ja4 on HTTP/2" bash -c \
    "curl -fsSk --http2 https://127.0.0.1:9443/ja4 | grep -qE '^ja4=\\[(t13i[0-9]{4}h2_[0-9a-f]{12}_[0-9a-f]{12})\\] ja4n=\\[\\1\\] qtp=\\[\\]\$'"
check "no \$cfm_ja4 on plain HTTP" bash -c \
    "curl -fsS http://127.0.0.1:9099/ja4 | grep -qxF 'ja4=[] ja4n=[] qtp=[]'"
check "ssl_certificate_by_lua swaps the cert by SNI" bash -c \
    "curl -sSkv --resolve lua.test:9443:127.0.0.1 https://lua.test:9443/ 2>&1 | grep -q 'CN=lua.test'"
check "default cert without that SNI" bash -c \
    "curl -sSkv --resolve other.test:9443:127.0.0.1 https://other.test:9443/ 2>&1 | grep -q 'CN=default.test'"
# The OpenSSL patch: a hand-made ClientHello with GREASE (0x0a0a = 2570),
# record_size_limit (28) and ALPS (17613), none of which OpenSSL knows, must
# reach the hook whole. Without the patch OpenSSL's own accessors drop all three.
HELLO='\x16\x03\x01\x00\x96\x01\x00\x00\x92\x03\x03\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x00\x00\x02\x13\x01\x01\x00\x00\x67\x0a\x0a\x00\x00\x00\x00\x00\x0f\x00\x0d\x00\x00\x0a\x73\x6d\x6f\x6b\x65\x2e\x74\x65\x73\x74\x00\x2b\x00\x03\x02\x03\x04\x00\x0a\x00\x04\x00\x02\x00\x1d\x00\x0d\x00\x04\x00\x02\x08\x04\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x00\x1c\x00\x02\x40\x01\x44\xcd\x00\x05\x00\x03\x02\x68\x32'
check "raw ClientHello extensions: unknown types reach the hook (patches/openssl)" bash -c \
    "exec 3<>/dev/tcp/127.0.0.1/9443 && printf '$HELLO' >&3 && timeout 2 cat <&3 >/dev/null; exec 3>&-; t=\$(curl -fsS http://127.0.0.1:9099/hello_types); [ \"\$t\" = ',2570,0,43,10,13,51,28,17613,' ]"
if [ "$NGX_CFM" = 1 ]; then
    # A 4 MB upload with a webshell at its very end: the scan must see the
    # whole body, Content-Length and chunked, and say nothing where it is off.
    { head -c 4194304 /dev/zero | tr '\0' 'A'; printf '<?php system($_GET[c]); ?>'; } >"$P/shell.jpg"
    for u in up up?chunked off redir; do
        te=(); [ "$u" = "up?chunked" ] && te=(-H 'Transfer-Encoding: chunked')
        curl -fsS "${te[@]}" -F "f=@$P/shell.jpg;filename=a.jpg;type=image/jpeg" \
            "http://127.0.0.1:9098/$u" >/dev/null || bad "ngx_cfm: POST /$u"
    done
    curl -fsS http://127.0.0.1:9098/up >/dev/null || bad "ngx_cfm: GET /up"
    # each line is written at the request's log phase, which can come after
    # curl has its response: wait for all five
    for _ in $(seq 1 50); do [ "$(wc -l <"$P/logs/body.log")" -ge 5 ] && break; sleep 0.1; done
    sed 's/^/  body.log: /' "$P/logs/body.log"
    check "ngx_cfm: Content-Length upload, php_tag at the end of 4 MB" \
        grep -qE '^/up .*F:f:\.jpg:.*php_tag.* us=[0-9]+$' "$P/logs/body.log"
    check "ngx_cfm: chunked upload, php_tag at the end of 4 MB" \
        grep -qE '^/up\?chunked .*F:f:\.jpg:.*php_tag.* us=[0-9]+$' "$P/logs/body.log"
    check "ngx_cfm: facts survive an internal redirect" \
        grep -qE '^/redir .*F:f:\.jpg:.*php_tag.* us=[0-9]+$' "$P/logs/body.log"
    check "ngx_cfm: no partial scan" bash -c "! grep -q 'partial=1' '$P/logs/body.log'"
    check "ngx_cfm: cfm_body off says nothing" grep -qx '/off -' "$P/logs/body.log"
    check "ngx_cfm: a GET says nothing" grep -qx '/up -' "$P/logs/body.log"
    # the native WAF engine reads an uploaded file the same whatever carries it: a
    # 1 KB needle, 20 KB into it, so it is split over packets and frames
    waf_upload() {
        head -c 20000 /dev/zero | tr '\0' x >"$P/waf.txt"
        printf '%s' "$waf_needle" >>"$P/waf.txt"
        curl -fsSk "$1" -F "f=@$P/waf.txt;filename=a.txt" https://127.0.0.1:9443/waf |
            grep -qE '^v=1 set=[0-9a-f]{12} done=1 7:N;t=file;k=f;o=20[0-9]{3};past=0$'
    }
    check "cfm_waf: an uploaded file over HTTP/1.1" waf_upload --http1.1
    check "cfm_waf: an uploaded file over HTTP/2" waf_upload --http2
    # a rule that panics (on purpose) goes unanswered, the next one still is, and
    # the worker lives: the unwinder is linked in, so this is this system's too
    waf_ask() { [ "$(curl -fsSk "${3:---http1.1}" "https://127.0.0.1:9443/ask?u=$1")" = "$2" ]; }
    check "cfm_waf: a request without a hit" waf_ask b "0 - -"
    check "cfm_waf: a rule that panics costs its own answer only" waf_ask fault "2 90003 90002"
    check "cfm_waf: a rule on the Host header" waf_ask host "1 90004 -"
    check "cfm_waf: a rule on the Host header over HTTP/2" waf_ask host "1 90004 -" --http2
    check "cfm_waf: the worker lives on" waf_ask a "1 90003 -"
    check "cfm_waf: the panic is logged" grep -q 'rule 90002 panicked: not reported for this request' "$P/logs/error.log"
fi
check "UDP 9443 bound for QUIC" bash -c "grep -qi ':24E3 ' /proc/net/udp"
if curl --version | grep -q HTTP3; then
    check "HTTP/3 request" bash -c "curl -fsSk --http3-only https://127.0.0.1:9443/ | grep -q 'proto=HTTP/3.0'"
    if [ "$NGX_CFM" = 1 ]; then
        check "cfm_waf: an uploaded file over HTTP/3" waf_upload --http3-only
        check "cfm_waf: a rule on the Host header over HTTP/3" waf_ask host "1 90004 -" --http3-only
    fi
else
    echo "  skip  HTTP/3 request (this curl has no HTTP/3)"
fi
# A real QUIC handshake on the QUIC listener, through the private OpenSSL:
# ALPN h3 negotiated, and the cert picked by ssl_certificate_by_lua
# (sslcollector's path) or the default one. No EL curl has HTTP/3, so before
# this the QUIC path was never exercised. openssl s_client -quic exists from
# OpenSSL 3.2: EL9, EL10 and Debian 13 carry 3.5; EL8 1.1.1, Debian 12 and
# Ubuntu 22.04 / 24.04 3.0. Skipped where the SYSTEM OpenSSL is older than 3.2
# only, a written-down environment limit (CLAUDE.md); with 3.2+ a missing
# -quic fails the check, and so does a system with no readable openssl
# version (no openssl at all): an unknown is not "too old".
# test-all runs EL9/EL10/Debian 13, so every build gets it.
sslv=$(openssl version 2>/dev/null | awk '{print $2}')
sslmaj=${sslv%%.*}; sslmin=${sslv#*.}; sslmin=${sslmin%%.*}
if ! [[ "$sslmaj" =~ ^[0-9]+$ && "$sslmin" =~ ^[0-9]+$ ]]; then
    bad "QUIC handshake: no system OpenSSL version to decide on (openssl: '${sslv:-not found}'); install openssl"
elif [ "$sslmaj" -lt 3 ] || { [ "$sslmaj" = 3 ] && [ "$sslmin" -lt 2 ]; }; then
    echo "  skip  QUIC handshake (system OpenSSL $sslv has no QUIC client; 3.2+ runs it: EL9, EL10, Debian 13)"
else
    for pair in lua.test:lua.test other.test:default.test; do
        check "QUIC handshake, ALPN h3, SNI ${pair%%:*} -> CN=${pair##*:}" bash -c \
            "out=\$(timeout 10 openssl s_client -quic -alpn h3 -connect 127.0.0.1:9443 -servername ${pair%%:*} </dev/null 2>&1); grep -q '^ALPN protocol: h3' <<<\"\$out\" && grep -qE '^subject=.*CN ?= ?${pair##*:}\$' <<<\"\$out\""
    done
fi
check "no [alert]/[emerg]/lua errors in error.log" bash -c \
    "! grep -E '\[(alert|emerg|crit)\]|lua entry thread aborted|runtime error' '$P/logs/error.log' | grep -v 'rule 90002 panicked'"

"$BIN" -p "$P" -c "$P/conf/nginx.conf" -s quit || true
if [ "$fail" = 0 ]; then echo "SMOKE OK"; else echo "SMOKE FAILED"; sed -n '1,80p' "$P/logs/error.log"; exit 1; fi
