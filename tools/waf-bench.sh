#!/bin/bash
# waf-bench.sh — CFM's WAF check on an installed cfm-edge: how long it takes, and
# whether it still says what it said before a change (BENCHMARKS.md).
#
#   waf-bench.sh speed   /path/to/cfm [/path/to/another-cfm]    tools/waf-speed.py
#   waf-bench.sh verdict /path/to/cfm  /path/to/another-cfm     tools/waf-verdict.py
#   waf-bench.sh corpus  /path/to/cfm [/path/to/another-cfm]    tools/waf-corpus.py
#
# The other checkout is what it was before: `git worktree add ../cfm-base origin/main`.
# BASE_BIN=/path/to/cfm-edge: that binary runs it (default the installed one), for a change
# to the engine; the checkout may then be the same one twice.
#
# `make bench-waf` runs both in a Debian container without a network
# (tools/container-build.sh, BASE_DIR= the other checkout). Never on a node: it wants the CPU to
# itself.
#
# Each configuration is an edge of its own, one worker, with that checkout's Lua and rules
# file. No CFM daemon, no origin: a location runs waf.check() and answers with what it took
# and said. No rule has a Lua any more (CFM's edge-native/0014); the sections of BENCHMARKS.md
# up to 2026-12-29 compared the engine with it.
#
# ONLY='GET;login'  speed: only the requests with one of these in their name
# SEED=1 SECS=30    verdict: which random requests, and for how long
# CORPORA='DIR DIR' corpus: the labelled requests (tools/waf-corpora.sh gets them; `make waf-corpus`)
# NOW_JUDGE=native BASE_JUDGE=lua   who decides on a hit, on each side: CFM's WAF_JUDGE (compare | native | lua); without
#                   it what CFM does by itself. The checkout and the binary may then be the same twice.
# OUT=DIR           corpus: a line for every request, in there
#
# It FAILS when it cannot measure what it says: no rule loaded, a rule left out, an error in
# an edge's log, nothing to compare with.
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

usage="usage: $0 speed|corpus /path/to/cfm [/path/to/another-cfm] | $0 verdict /path/to/cfm /path/to/another-cfm"
WHAT="${1:?$usage}"
CFM="${2:?$usage}"
BASE="${3:-}"
case "$WHAT:$BASE" in speed:*|corpus:*|verdict:?*) ;; *) echo "$usage" >&2; exit 2 ;; esac
read -rd '' -a corpora <<<"${CORPORA:-}" || true
if [ "$WHAT" = corpus ] && [ -z "${corpora[*]}" ]; then echo "waf-bench: corpus needs CORPORA=" >&2; exit 2; fi
BIN="${BIN:-/usr/sbin/cfm-edge}"
BASE_BIN="${BASE_BIN:-$BIN}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for f in "$CFM/configs/lua/cfm_waf.lua" "$CFM/configs/cfm-waf.rules" "$BIN" "$BASE_BIN" \
    ${BASE:+"$BASE/configs/lua/cfm_waf.lua" "$BASE/configs/cfm-waf.rules"}; do
    [ -f "$f" ] || { echo "waf-bench: no $f" >&2; exit 2; }
done

NOW_JUDGE="${NOW_JUDGE:-}" BASE_JUDGE="${BASE_JUDGE:-}"
if [ "$WHAT" != speed ] && [ -n "$BASE" ] && [ "$NOW_JUDGE" = "$BASE_JUDGE" ] && cmp -s "$BIN" "$BASE_BIN" && diff -rq "$CFM/configs/lua" "$BASE/configs/lua" >/dev/null \
    && cmp -s "$CFM/configs/cfm-waf.rules" "$BASE/configs/cfm-waf.rules"; then
    echo "waf-bench: the two checkouts have the same WAF, and the same cfm-edge runs both: nothing to compare" >&2; exit 2
fi

T="$(mktemp -d /tmp/cfm-waf-bench.XXXXXX)"
chmod 0755 "$T"
stop_all() {
    for p in "$T"/*/pid; do [ -s "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
    rm -rf "$T"
}
trap 'stop_all || true' EXIT

# The worker on one core and the client on another, where there are enough.
affinity="" pin=()
if [ "$WHAT" != corpus ] && [ "$(nproc)" -ge 3 ]; then affinity="worker_cpu_affinity 0100;"; pin=(taskset -c 1); fi

# The corpora's requests are as clients send them, and nginx takes them as it does on a node: a
# header name it finds invalid is dropped. The others' have odd names on purpose.
names="underscores_in_headers on; ignore_invalid_headers off;"
[ "$WHAT" != corpus ] || names=""

# edge NAME PORT BIN CFM MODES [JUDGE]: an edge in $T/NAME. MODES: shipped | logonly (every rule only
# logs, so no hit ends the check).
edge() {
    local port="$2" bin="$3" cfm="$4" modes="$5" judge="${6:-}" r="$T/$1"
    mkdir -p "$r/logs"
    cp -r "$cfm/configs/lua" "$r/lua"
    rm -f "$r/lua/cfm_waf_config.lua"
    cat >"$r/n.conf" <<N
daemon on; user root; worker_processes 1; pid $r/pid; error_log $r/logs/e.log warn; $affinity
events {}
http {
  access_log off; keepalive_requests 1000000; client_max_body_size 0; client_body_buffer_size 8m;
  large_client_header_buffers 8 64k; lingering_close off; $names
  cfm_waf_rules $cfm/configs/cfm-waf.rules; cfm_body on;
  lua_package_path "$r/lua/?.lua;;"; lua_shared_dict cfm_waf 10m; lua_shared_dict cfm_metrics 1m;
  init_by_lua_block {
    if "$judge" ~= "" then
      -- in place of the file that CFM's daemon writes
      local cfg = require "cfm_bridge_cfg"
      local get = cfg.get
      cfg.get = function(...) local c = get(...); c.waf_judge = "$judge"; return c end
    end
    waf, util, ffi = require "cfm_waf", require "cfm_waf_util", require "ffi"
    -- as on a cPanel node, whose Apache hands every such name to the panel
    require("cfm_panel_hosts").proxy_hosts_reach_panel = function() return true end
    ov = {}   -- what the driver says of the next request's client and body
    replays = 0  -- bodies the engine was handed, and read
    ffi.cdef[[struct bench_ts { long s; long n; }; int clock_gettime(int, struct bench_ts *);
              int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);]]
    local ts = ffi.new("struct bench_ts")
    -- CLOCK_THREAD_CPUTIME_ID, in microseconds: the worker's own time, not the clock's.
    function cpu() ffi.C.clock_gettime(3, ts); return tonumber(ts.s) * 1e6 + tonumber(ts.n) / 1e3 end
    require("cfm_tables").addr = function(ip) return false, ov.proxy == ip:lower() end
  }
  # (no cfm_node here, so a worker goes by what it is told: every engine since 22 takes it)
  init_worker_by_lua_block {
    if "$modes" == "logonly" then
      pcall(ffi.cdef, "int cfm_waf_node_v1(const char *name, size_t name_len, const char *value, size_t value_len);")
      for id in pairs(require "cfm_waf_modes") do
        id = tostring(id)
        assert(ffi.C.cfm_waf_node_v1(id, #id, "logonly", 7) == 1)
      end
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
      local n, all = 0, 0
      for id in pairs(require("cfm_waf_modes")) do all = all + 1; n = n + ffi.C.cfm_waf_loaded_v1(nil, 0, id) end
      ngx.say(n, " ", all, " ", replays)
    } }
    location = /__judge { content_by_lua_block {
      local ok, m = pcall(require, "cfm_waf_judge")
      local st = ok and m.native_stats()
      ngx.say(st and (st.by == "native" and "native " .. (st.decided or 0) or st.agree .. " " .. st.differ) .. " " .. st.failed .. " " .. tostring(st.what or st.off)
        or ok and "none" or "no")
    } }
    location / { content_by_lua_block {
      -- A labelled request comes from an address of its own, and its body is read as cfm.lua
      -- reads one in its \`location /\` (waf_should_read_body, without its list of paths).
      local own = ngx.var.remote_addr:match("^127%.(18%..+)")
      local unread
      if own then
        local m, cl = ngx.req.get_method(), tonumber(ngx.var.http_content_length or "")
        unread = m ~= "POST" and m ~= "PUT" and m ~= "PATCH" or not util.waf_body_gate(
          (ngx.var.http_content_type or ""):lower(), cl, 1048576, m == "POST")
        own = "198." .. own
      end
      -- A recorded body is told, not sent: handed to the engine as cfm.lua does with a POST
      -- it puts back after a challenge (cfm_waf_body_v1), unless check() is told of it as unread.
      local facts
      if ov.body then
        ngx.ctx.cfm_resumed_post = true
        if not ov.unread then
          facts = waf.native_replay(ov.body)
          if ngx.ctx.cfm_waf_replay then replays = replays + 1 end
        end
      elseif not unread then
        ngx.req.read_body()
      end
      local c = { uri = ngx.var.uri, args = ngx.var.args or "", raw_uri = ngx.var.request_uri,
        method = ngx.req.get_method(), host = ngx.var.host, cookie = ngx.var.http_cookie or "",
        ip = ov.ip or own or "194.36.27.9", peer = ov.peer or own or "194.36.27.9", shdict = ngx.shared.cfm_waf,
        body = ov.body or (not unread and ngx.req.get_body_data() or ""):sub(1, 32768), headers = util.waf_request_headers(),
        body_unread = ov.unread, no_body_length = ov.unmeasured, critical_only = ov.critical or nil }
      if ov.skip then
        c.skip_rule_ids = {}
        for _, id in ipairs(ov.skip) do c.skip_rule_ids[id] = true end
      end
      c.body_facts_line = ov.line or facts or not ov.body and ngx.var.cfm_body_facts or nil
      local t = cpu(); local hit, reason, ttl, action, hits, id, cleared = waf.check(c); t = cpu() - t
      local o = { tostring(hit), tostring(reason), tostring(ttl), tostring(action), tostring(id) }
      for _, h in ipairs(hits or {}) do o[#o + 1] = h.waf_rule_id .. "=" .. h.reason .. "=" .. h.ttl .. "=" .. h.action end
      if hit then
        -- as cfm.lua goes on with a client who has solved a challenge
        local to, turned
        if cleared then
          to, reason, ttl, id, turned = cleared[2], cleared[1].reason, cleared[1].ttl, cleared[1].waf_rule_id, cleared[3]
        elseif waf.after_clearance then -- a CFM whose Lua decided (until 2026-12-30)
          to, reason, ttl, id, turned = waf.after_clearance(hits, action, reason, ttl, id, "logonly", "block")
        else
          local h = action == "block" and waf.cleared_headline(hits, id, "block")
          if h then reason, ttl, id = h.reason, h.ttl or ttl, h.waf_rule_id end
          to, turned = waf.post_clearance_action(action, reason, "logonly", "block")
        end
        o[#o + 1] = "cleared=" .. table.concat({ to, reason, ttl, id or "-", tostring(turned) }, "=")
      end
      local said = string.format("%.1f ", t) .. table.concat(o, "|")
      if own or c.method == "HEAD" then ngx.header["X-Said"] = said end -- a HEAD has no body to say it in
      ngx.say(said)
    } }
  }
}
N
    "$bin" -p "$r" -c "$r/n.conf" >"$r/start" 2>&1 || { cat "$r/start" >&2; exit 1; }
    grep -qE 'loaded=[1-9]' "$r/start" || { echo "waf-bench: the edge loaded no rule:" >&2; cat "$r/start" >&2; exit 1; }
    engine="$(grep -m1 -oE 'engine=.*' "$r/start" || true)"
}

echo "cfm-edge: $("$BIN" -v 2>&1 | head -1); $(grep -m1 '^model name' /proc/cpuinfo | cut -d: -f2- | xargs), $(nproc) CPUs"
rc=0 engine=""
edge now 9601 "$BIN" "$CFM" shipped "$NOW_JUDGE"
echo "the engine: $engine"
if [ -n "$BASE" ]; then
    edge base 9602 "$BASE_BIN" "$BASE" shipped "$BASE_JUDGE"
    echo "before: $("$BASE_BIN" -v 2>&1 | head -1); $engine"
fi
if [ "$WHAT" = speed ]; then
    "${pin[@]}" python3 "$HERE/waf-speed.py" 9601 ${BASE:+9602} || rc=1
elif [ "$WHAT" = corpus ]; then
    edge now-log 9603 "$BIN" "$CFM" logonly
    [ -z "$BASE" ] || edge base-log 9604 "$BASE_BIN" "$BASE" logonly
    python3 "$HERE/waf-corpus.py" 9601 9603 ${BASE:+9602 9604} "${corpora[@]}" || rc=1
else
    edge now-log 9603 "$BIN" "$CFM" logonly
    edge base-log 9604 "$BASE_BIN" "$BASE" logonly
    python3 "$HERE/waf-verdict.py" "$HERE/../modules/cfm_waf/tests/fixtures" 9601 9602 9603 9604 || rc=1
fi

# Each verdict on a hit was compared with that of the engine's own judge (CFM's cfm_waf_judge.lua; a CFM from
# before it has none): real requests, through nginx, where the judge's own tests make theirs up. (Not in now-log: a
# rule of another mode than shipped is not compared.)
for p in "now 9601" ${BASE:+"base 9602"}; do
    read -r agree differ failed what < <(exec 3<>"/dev/tcp/127.0.0.1/${p#* }"; printf 'GET /__judge HTTP/1.0\r\n\r\n' >&3; tr -d '\r' <&3 | tail -1) || true
    # asked to decide, and did not: the numbers are the Lua's
    judge="$NOW_JUDGE"; [ "${p% *}" = now ] || judge="$BASE_JUDGE"
    if [ "$judge" = native ] && [ "$agree" != native ]; then
        echo "waf-bench: ${p% *}: the engine was to decide, and does not ($agree $what)" >&2; rc=1; continue
    fi
    case "$agree" in
        native)
            echo "the engine decides, ${p% *}: $differ requests, $failed without its verdict"
            if [ "$differ" = 0 ] || [ "$failed" != 0 ]; then
                echo "waf-bench: ${p% *}: the engine did not decide on every request" >&2
                grep -ah 'kind=waf_judge_' "$T/${p% *}/logs/e.log" | sed 's/.*kind=/kind=/' | cut -c1-300 | head -5 >&2
                rc=1
            fi ;;
        0) [ "$what" = WAF_JUDGE ] && echo "the engine's judge, ${p% *}: not asked (WAF_JUDGE = lua)" || { echo "waf-bench: ${p% *}: the judge agreed on nothing" >&2; rc=1; } ;;
        no) echo "the engine's judge, ${p% *}: this CFM does not ask it" ;;
        none) [ "$WHAT" = speed ] || { echo "waf-bench: ${p% *}: the engine's judge was asked about no hit" >&2; rc=1; } ;;
        *[!0-9]*|'') echo "waf-bench: ${p% *}: no answer about the engine's judge" >&2; rc=1 ;;
        *)
            echo "the engine's judge, ${p% *}: $agree verdicts the same, $differ not, $failed not compared"
            if [ "$differ$failed" != 00 ]; then
                echo "waf-bench: ${p% *}: the engine's judge says something else (the last in $what):" >&2
                grep -ah 'kind=waf_judge_' "$T/${p% *}/logs/e.log" | sed 's/.*kind=/kind=/' | cut -c1-400 | sort | uniq -c | sort -rn | head -20 >&2
                rc=1
            fi ;;
    esac
done

# An engine that could not answer, or could not count, makes the numbers another thing's.
# (what=body is no fault here: some recorded bodies are told as unread, so no engine reads them.)
grep -ahE '\[(error|crit|alert|emerg)\]|kind=waf_(parity |request_error |no_answer what=(verdict|judge|rules|request|gave_up) )' "$T"/*/logs/e.log >"$T/bad" || [ $? = 1 ]
if [ -s "$T/bad" ]; then
    echo "waf-bench: $(wc -l <"$T/bad") lines in the edges' logs that should not be there, the first:" >&2
    head -8 "$T/bad" | cut -c1-300 >&2
    rc=1
fi
exit "$rc"
