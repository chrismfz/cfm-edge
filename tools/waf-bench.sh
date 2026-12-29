#!/bin/bash
# waf-bench.sh — CFM's WAF check on an installed cfm-edge: how long it takes, or
# whether it says the same, with the Lua alone, in shadow and with the native
# engine (BENCHMARKS.md).
#
#   waf-bench.sh speed   /path/to/cfm-checkout    tools/waf-speed.py
#   waf-bench.sh verdict /path/to/cfm-checkout    tools/waf-verdict.py
#
# `make bench-waf` runs both in a Debian container without a network
# (tools/container-build.sh). Never on a node: it wants the CPU to itself.
#
# Each configuration is an edge of its own, one worker, with CFM's Lua and rules
# file as the checkout has them and one line of cfm_waf_config.lua: native_source
# "lua", every rule at "shadow" or at "native". A rule whose Lua CFM has taken out
# (cfm_waf_native_request.lua ALONE) is the engine's in all of them: its cost is in the "Lua
# alone" figure too, and the verdicts leave it out. Older sections of BENCHMARKS.md are
# of a CFM that still had it. No CFM daemon, no origin: a
# location runs waf.check() and answers with what it took and said.
#
# ONLY='GET;login'  speed: only the requests with one of these in their name
# SEED=1 SECS=30    verdict: which random requests, and for how long
#
# It FAILS when it cannot measure what it says: no rule loaded, a rule the Lua
# kept off "native", an error in an edge's log.
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

WHAT="${1:?usage: $0 speed|verdict /path/to/cfm-checkout}"
CFM="${2:?usage: $0 speed|verdict /path/to/cfm-checkout}"
case "$WHAT" in speed|verdict) ;; *) echo "usage: $0 speed|verdict /path/to/cfm-checkout" >&2; exit 2 ;; esac
BIN="${BIN:-/usr/sbin/cfm-edge}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for f in "$CFM/configs/lua/cfm_waf.lua" "$CFM/configs/cfm-waf.rules" "$BIN"; do
    [ -f "$f" ] || { echo "waf-bench: no $f" >&2; exit 2; }
done

T="$(mktemp -d /tmp/cfm-waf-bench.XXXXXX)"
chmod 0755 "$T"
stop_all() {
    for p in "$T"/*/pid; do [ -s "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
    rm -rf "$T"
}
trap 'stop_all || true' EXIT

# The worker on one core and the client on another, where there are enough.
affinity="" pin=()
if [ "$(nproc)" -ge 3 ]; then affinity="worker_cpu_affinity 0100;"; pin=(taskset -c 1); fi

# edge NAME PORT SOURCE MODES: an edge in $T/NAME. SOURCE: lua | shadow | native;
# MODES: shipped | logonly (every rule only logs, so no hit ends the check).
edge() {
    local port="$2" source="$3" modes="$4" r="$T/$1"
    mkdir -p "$r/logs"
    cp -r "$CFM/configs/lua" "$r/lua"
    rm -f "$r/lua/cfm_waf_config.lua"
    case "$source" in
    lua)    echo 'return { native_source = "lua" }' >"$r/lua/cfm_waf_config.lua" ;;
    *) python3 - "$CFM/configs/cfm-waf.rules" "$source" "$CFM/configs/lua/cfm_waf_native_request.lua" >"$r/lua/cfm_waf_config.lua" <<'P'
import json, re, sys
alone = re.search(r"^local ALONE = \{(.*?)\}", open(sys.argv[3]).read(), re.M | re.S)
alone = re.findall(r"\[(\d+)\] = true", alone[1]) if alone else []
ids = [r["id"] for r in json.load(open(sys.argv[1]))["rules"] if str(r["id"]) not in alone]
print("return { native_source = {", ", ".join('[%d] = "%s"' % (i, sys.argv[2]) for i in ids), "} }")
P
    ;;
    esac
    cat >"$r/n.conf" <<N
daemon on; user root; worker_processes 1; pid $r/pid; error_log $r/logs/e.log warn; $affinity
events {}
http {
  access_log off; keepalive_requests 1000000; client_max_body_size 0; client_body_buffer_size 4m;
  large_client_header_buffers 8 64k; lingering_close off; underscores_in_headers on; ignore_invalid_headers off;
  cfm_waf_rules $CFM/configs/cfm-waf.rules; cfm_body on;
  lua_package_path "$r/lua/?.lua;;"; lua_shared_dict cfm_waf 10m;
  init_by_lua_block {
    waf, util, ffi = require "cfm_waf", require "cfm_waf_util", require "ffi"
    ov = {}   -- what the driver says of the next request's client and body
    replays = 0  -- bodies the engine was handed, and read
    ffi.cdef[[struct bench_ts { long s; long n; }; int clock_gettime(int, struct bench_ts *);]]
    local ts = ffi.new("struct bench_ts")
    -- CLOCK_THREAD_CPUTIME_ID, in microseconds: the worker's own time, not the clock's.
    function cpu() ffi.C.clock_gettime(3, ts); return tonumber(ts.s) * 1e6 + tonumber(ts.n) / 1e3 end
    local sip = require "cfm_selfip"
    sip.is_trusted_proxy = function(ip) return ov.proxy == ip:lower() end
    -- the rules only the engine has: the Lua alone cannot say the same
    if "$WHAT" == "verdict" then
      local alone, modes = {}, require("cfm_waf_modes")
      for _, id in ipairs(waf.NATIVE_ALONE or {}) do alone[id] = true end
      for id in pairs(require("cfm_waf_native_request").ALONE or {}) do alone[id] = true end
      for id in pairs(alone) do waf.set_rule(modes[id].name, "disabled") end
    end
    if "$modes" == "logonly" then
      for k, v in pairs(waf.get_config()) do if k:find("^rule_") and not (v == "disabled" and "$WHAT" == "verdict") then waf.set_rule(k, "logonly") end end
    end
  }
  server {
    listen 127.0.0.1:$port;
    location = /__set { content_by_lua_block {
      ngx.req.read_body(); ov = require("cjson").decode(ngx.req.get_body_data())
      for k, v in pairs(ov) do if type(v) == "string" then ov[k] = ngx.decode_base64(v) end end
      ngx.say("ok")
    } }
    location = /__state { content_by_lua_block {
      local s, n, all = waf.get_config().native_source, 0, 0
      if type(s) == "table" then for _, v in pairs(s) do all = all + 1; if v == "native" then n = n + 1 end end end
      local ok, q = pcall(require, "cfm_waf_native_request"); q = ok and type(q) == "table" and q._sum or {}
      ngx.say(n, " ", all, " ", q.asked or 0, " ", q.spared or 0, " ", q.error or 0, " ", q.decided or 0, " ", replays)
    } }
    location / { content_by_lua_block {
      -- A recorded body is told, not sent: handed to the engine as cfm.lua does with a POST
      -- it puts back after a challenge (cfm_waf_body_v1). A CFM from before that, or a body
      -- that check() is told of as unread: the Lua alone.
      local facts
      if ov.body then
        ngx.ctx.cfm_resumed_post = true
        if waf.native_replay and not ov.unread then
          facts = waf.native_replay(ov.body)
          if ngx.ctx.cfm_waf_replay then replays = replays + 1 end
        end
      else
        ngx.req.read_body()
      end
      local c = { uri = ngx.var.uri, args = ngx.var.args or "", raw_uri = ngx.var.request_uri,
        method = ngx.req.get_method(), host = ngx.var.host, cookie = ngx.var.http_cookie or "",
        ip = ov.ip or "194.36.27.9", peer = ov.peer or "194.36.27.9", shdict = ngx.shared.cfm_waf,
        body = ov.body or (ngx.req.get_body_data() or ""):sub(1, 32768), headers = util.waf_request_headers(),
        body_unread = ov.unread, no_body_length = ov.unmeasured }
      local line = ov.line or facts or not ov.body and ngx.var.cfm_body_facts or nil
      c.body_facts_line = line
      if line and waf.parse_body_facts then c.body_facts = waf.parse_body_facts(line) end -- a CFM older than its edge-native/0012
      local t = cpu(); local hit, reason, ttl, action, hits, id = waf.check(c); t = cpu() - t
      local o = { tostring(hit), tostring(reason), tostring(ttl), tostring(action), tostring(id) }
      for _, h in ipairs(hits or {}) do o[#o + 1] = h.waf_rule_id .. "=" .. h.reason .. "=" .. h.ttl .. "=" .. h.action end
      ngx.say(string.format("%.1f ", t), table.concat(o, "|"))
    } }
  }
}
N
    "$BIN" -p "$r" -c "$r/n.conf" >"$r/start" 2>&1 || { cat "$r/start" >&2; exit 1; }
    grep -qE 'loaded=[1-9]' "$r/start" || { echo "waf-bench: the edge loaded no rule:" >&2; cat "$r/start" >&2; exit 1; }
    engine="$(grep -m1 -oE 'engine=.*' "$r/start" || true)"
}

echo "cfm-edge: $("$BIN" -v 2>&1 | head -1); $(grep -m1 '^model name' /proc/cpuinfo | cut -d: -f2- | xargs), $(nproc) CPUs"
rc=0 engine=""
if [ "$WHAT" = speed ]; then
    edge lua 9601 lua shipped
    edge shadow 9602 shadow shipped
    edge native 9603 native shipped
    echo "the engine: $engine"
    "${pin[@]}" python3 "$HERE/waf-speed.py" 9601 9602 9603 || rc=1
else
    edge lua 9601 lua shipped
    edge lua-log 9602 lua logonly
    edge native 9603 native shipped
    edge native-log 9604 native logonly
    echo "the engine: $engine"
    python3 "$HERE/waf-verdict.py" "$CFM/scripts/tests/fixtures" 9601 9602 9603 9604 || rc=1
fi

# A disagreement, or an engine that could not answer, makes the numbers another thing's. Not
# the lines of an older CFM that refuses `native`: the scripts above say so themselves.
grep -ahE '\[(error|crit|alert|emerg)\]|kind=waf_(parity|request_error)[^_]' "$T"/*/logs/e.log >"$T/log" || [ $? = 1 ]
grep -av 'runs in shadow only for now' "$T/log" >"$T/bad" || [ $? = 1 ]
if [ -s "$T/bad" ]; then
    echo "waf-bench: $(wc -l <"$T/bad") lines in the edges' logs that should not be there, the first:" >&2
    head -8 "$T/bad" | cut -c1-300 >&2
    rc=1
fi
exit "$rc"
