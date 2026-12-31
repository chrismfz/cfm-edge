#!/bin/bash
# edge-cost.sh [SECONDS] — what a request costs the edge of a node, to compare before and after a deploy (BENCHMARKS.md).
# It only reads: the CPU time of nginx's workers (/proc), and the lines the access log gained meanwhile. Run it at the
# same hour of the day: a quiet node pays more a request than a busy one.
set -euo pipefail
SECS="${1:-45}"; LOG="${LOG:-/var/log/cfm-edge/access.log}"
master="$(systemctl show cfm-edge -p MainPID --value)"   # (the oldest may be one that drains after a hot upgrade)
cpu() {   # ns of every process of the edge; one that ends or starts meanwhile spoils the run
    local p; for p in "$master" $(pgrep -P "$master"); do echo "$p $(cut -d' ' -f1 "/proc/$p/schedstat")"; done
}
before="$(cpu)"; at="$(stat -c '%i %s' "$LOG")"
sleep "$SECS"
after="$(cpu)"; now="$(stat -c '%i %s' "$LOG")"
if [ "$(cut -d' ' -f1 <<<"$before")" != "$(cut -d' ' -f1 <<<"$after")" ]; then echo "edge-cost: a worker came or went: again" >&2; exit 1; fi
if [ "${at% *}" != "${now% *}" ]; then echo "edge-cost: the log was rotated: again" >&2; exit 1; fi
ns="$(paste -d' ' <(echo "$before") <(echo "$after") | awk '{s += $4 - $2} END {printf "%.0f", s}')"
tail -c "+$((${at#* } + 1))" "$LOG" | head -c "$((${now#* } - ${at#* }))" | LC_ALL=C awk -v ns="$ns" -v secs="$SECS" '
    { u = l = m = ""
      for (i = 1; i <= NF; i++) { k = substr($i, 1, 3)
          if (k == "up=") u = substr($i, 4); else if (k == "lua") l = substr($i, 7); else if (k == "met") m = substr($i, 8) }
      n++; if (u == "cfm_apache_static") s++
      if (u ~ /^cfm_apache(_micro)?$/ && (m == "GET" || m == "HEAD") && l != "-" && l != "") {
          g++; if (l + 0 < 1) a++; else { w++; sum += l }; if (l + 0 >= 5) five++ } }
    END { if (!n) { print "edge-cost: no request" > "/dev/stderr"; exit 1 }
          printf "%.1f req/s, %.2f ms CPU a request, %.1f %% of a core; static %.0f %%; GET by the flow: %d, under 1 ms %.0f %%, the others %.2f ms on average, 5 ms or more %.1f %%\n",
              n / secs, ns / n / 1e6, ns / secs / 1e7, 100 * s / n, g, g ? 100 * a / g : 0, w ? sum / w : 0, g ? 100 * five / g : 0 }'
