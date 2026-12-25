#!/bin/bash
# upgrade-restart_test.sh — the rpm's post-upgrade restart, every branch, with
# stubs for systemctl / systemd-run / cfm / cfm-edge / ss / curl (no root, no
# container). Run by `make lint`. It pins:
#   - an edge in the path is never restarted unless the DNAT reads OFF;
#   - a stopped edge is never started;
#   - a config the new binary refuses (in the unit's sandbox too) never
#     restarts it;
#   - another engine's DNAT is never touched;
#   - the web DNAT comes back with the live priority and ports;
#   - a failed restart, or one that never serves, leaves the DNAT off.
# The script never reaches the host's cfm or systemctl: CFM_BIN and the PATH
# point at stubs only (a test run as root on a CFM node must not move its DNAT).
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT=packaging/rpm/cfm-edge-upgrade-restart.sh
[ -f "$SCRIPT" ] || { echo "FAIL: $SCRIPT missing" >&2; exit 1; }
sh -n "$SCRIPT" || { echo "FAIL: $SCRIPT does not parse (sh -n)" >&2; exit 1; }
if command -v dash >/dev/null 2>&1; then dash -n "$SCRIPT" || { echo "FAIL: $SCRIPT is not POSIX (dash -n)" >&2; exit 1; }; fi

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin"

# Per-scenario state in $STUB_STATE: unit (active|inactive), web / panel
# (ON|OFF|UNKNOWN), engine (the Engine: text), and knobs (files):
#   cfgbad      cfm-edge -t fails everywhere
#   sandboxbad  -t fails only inside systemd-run (a sandbox the unit adds)
#   runrw       the sandbox leaves /run writable (the read-only probe succeeds)
#   nosdrun     systemd-run unusable (no bus): plain -t is used
#   oldcfm      `cfm edge` is an unknown command
#   offfail     `cfm edge off` fails and the DNAT reads UNKNOWN after it
#   offstuck    `cfm edge off` / `panel off` do nothing
#   panelstuck  only `cfm edge panel off` does nothing
#   startfail   restart/start leave the unit down
#   notserving  the unit is active but does not listen / answer
#   nolisten    active and answers, but nothing listens on :9043 as cfm-edge
#   noanswer    listens, but https://127.0.0.1:9043/ gets no answer (000)
#   offrc       `cfm edge off` turns it OFF but exits non-zero
#   bypass      CFM prints a bypass note right after the state ("OFF; 1 bypass source(s)")
#   optout      the opt-out file exists
#   nocfm       CFM_BIN points at nothing
#   pidline     the live config (cfm-edge -T) sets its own pid
#   onfails     a number: `cfm edge on` fails that many times first (the cfm
#               daemon restarting in the same yum transaction holds nft)
#   offfails    a number: `cfm edge off` fails that many times first
#   panelofffails a number: `cfm edge panel off` fails that many times first,
#               its error after CFM's structured log lines (error="")
#   paneloffhang  `cfm edge panel off` exits 124 once (cfm_run's timeout)
#   panelbackn  a number: `cfm edge panel off` succeeds but the panel stays ON
#               that many times (the cfm daemon putting it back as it starts)
#   cfmage      a number: the cfm daemon (pid 4242) has run that many seconds
#   cfmstate    what `systemctl is-active cfm.service` prints (default active);
#               the first sleep turns "activating" into "active"
#   cfmmarker   cfm.service carries Markers=needs-restart (EL9+: its restart
#               comes at the end of the transaction)
#   cfmrestarts the first sleep restarts it (the marker clears)
#   deferred    run the script as its transient unit does (--deferred)
#   lockheld    another run holds the lock (and CFM_EDGE_DEFER_MAX is 1)
#   killonrestart  the script gets SIGTERM during the restart
# The hot binary upgrade (master 1001, new master 2002):
#   master      a running master: pid file and MainPID 1001
#   recorded    master + the unit recorded at its start (--record-unit)
#   unitchanged the unit changed after the record
#   staledigest the record names another master (999)
#   ndr         NeedDaemonReload reads yes after the record
#   sdupgrade   systemd's version changed after the record
#   sderrata    only systemd's distro release changed after the record
#   sdel8       systemd reports its version as EL8 does ("239 (239-82.el8...)")
#   nohot       the hot-upgrade opt-out file exists
#   mainother   systemd follows another pid than the pid file's
#   oldbin      a stale cfm-edge.pid.oldbin is left over (its master 777 is gone)
#   oldbinlive  ...and its master 777 is alive (still draining)
#   usr2dead    USR2 brings no new master up
#   rootchild   the old master has a root child (2002) from the start
#   notchild    the pid file names a process that is not the old master's child
#   usr2late    the new master is up (a root child) but writes no pid file in time
#   noworkers   the new master starts no workers
#   lateworkers=1  they take their title only at the second look
#   crashworkers   each look finds other workers (they die and are respawned)
#   norepoint   systemd keeps the old MainPID after the reload
#   confchange  a config file changes between the USR2 and the reload
#   hotbroken   after the old master's QUIT the edge does not serve (a
#               restart fixes it)
#   killonusr2  the script gets SIGTERM right after the USR2
#   killonquit  the script gets SIGTERM right after the old master's QUIT
cat >"$W/bin/systemctl" <<'EOF'
#!/bin/sh
S="$STUB_STATE"; echo "systemctl $*" >>"$S/calls"
case "$1" in
  is-active) case "$*" in
               *cfm.service*) st="$(cat "$S/cfmstate" 2>/dev/null || echo active)"; echo "$st"; [ "$st" = active ] ;;
               *) [ "$(cat "$S/unit")" = active ] ;;
             esac ;;
  daemon-reload) : ;;
  show) case "$*" in
          *"cfm.service -p Markers"*) [ -e "$S/cfmmarker" ] && echo needs-restart ;;
          *"cfm.service -p MainPID"*) if [ -e "$S/cfmage" ]; then echo 4242; else echo 0; fi ;;
          *"cfm-edge.service -p MainPID"*) cat "$S/mainpid" 2>/dev/null || echo 0 ;;
          "show -p Version --value")   # the real formats (Debian; EL8 with sdel8)
            if [ -e "$S/sdel8" ]; then
              if [ -e "$S/sderrata_now" ]; then echo "239 (239-83.el8_10.22)"; else echo "239 (239-82.el8_10.21)"; fi
            elif [ -e "$S/sdupgrade_now" ]; then echo "258.1-1~deb13u1"
            elif [ -e "$S/sderrata_now" ]; then echo "257.14-1~deb13u2"
            else echo "257.13-1~deb13u1"; fi ;;
          *"cfm-edge.service -p NeedDaemonReload"*) if [ -e "$S/ndr_now" ]; then echo yes; else echo no; fi ;;
        esac ;;
  cat) printf '[Service]\nProtectSystem=strict\nReadWritePaths=/var/log/cfm-edge /var/cache/nginx\nNoNewPrivileges=yes\nProtectClock=yes\n'
       if [ -e "$S/unitchanged_now" ]; then printf 'ProtectHostname=yes\n'; fi ;;
  reload) [ -e "$S/norepoint" ] || cp "$S/rundir/cfm-edge.pid" "$S/mainpid" 2>/dev/null; exit 0 ;;
  restart|start) if [ -e "$S/startfail" ]; then echo inactive >"$S/unit"; exit 1; fi
                 # The restart must never happen while cfm-edge is in the path,
                 # unless it serves nothing there (a hot upgrade gone wrong).
                 if [ "$(cat "$S/enginename")" = cfm-edge ] && [ ! -e "$S/notserving.hot" ] && ! { grep -qx OFF "$S/web" && grep -qx OFF "$S/panel"; }; then
                   echo "RESTART-WHILE-IN-PATH" >>"$S/calls"; fi
                 rm -f "$S/notserving.hot"
                 if [ -e "$S/killonrestart" ] && [ ! -e "$S/killed" ]; then : >"$S/killed"; kill -TERM "$PPID"; fi
                 echo active >"$S/unit" ;;
esac
EOF
cat >"$W/bin/systemd-run" <<'EOF'
#!/bin/sh
S="$STUB_STATE"; echo "systemd-run $*" >>"$S/calls"
[ -e "$S/nosdrun" ] && { echo "Failed to connect to bus" >&2; exit 1; }
case "$*" in
  *--deferred*) exit 0 ;;   # the handoff to a transient unit
  *ProtectClock*/bin/true) exit 1 ;;   # as EL8: refused transiently
  */bin/true) exit 0 ;;
  *cfm-edge-ro-probe*) [ -e "$S/runrw" ] && exit 0; exit 1 ;;   # EROFS, as the unit's sandbox
  *" -t -q") [ -e "$S/sandboxbad" ] && { echo "nginx: [emerg] open() failed (30: Read-only file system)" >&2; exit 1; }
             [ -e "$S/cfgbad" ] && exit 1; exit 0 ;;
esac
exit 0
EOF
cat >"$W/bin/cfm" <<'EOF'
#!/bin/sh
S="$STUB_STATE"; echo "cfm $*" >>"$S/calls"
[ -e "$S/oldcfm" ] && { echo "unknown command: edge"; exit 2; }
w="$(cat "$S/web")"; p="$(cat "$S/panel")"
case "$*" in
  "edge")
    echo "Edge"; echo "  Engine:      $(cat "$S/engine")"
    b=""; [ -e "$S/bypass" ] && b="; 1 bypass source(s)"   # cfm's bypassNote(), as on orion
    case "$w" in
      ON) echo "  Web DNAT:    ON   priority -101, tcp/80 -> :9080, tcp+udp/443 -> :9043$b" ;;
      OFF) echo "  Web DNAT:    OFF  (the origin serves 80/443 directly)$b" ;;
      *) echo "  Web DNAT:    UNKNOWN (nft: resource busy, ON maybe)"; rc=1 ;;
    esac
    case "$p" in ON) echo "  Panel DNAT:  ON   priority -101, mode auto$b" ;; OFF) echo "  Panel DNAT:  OFF$b" ;; *) echo "  Panel DNAT:  UNKNOWN"; rc=1 ;; esac
    exit "${rc:-0}" ;;
  "edge off") if [ -s "$S/offfails" ] && [ "$(cat "$S/offfails")" -gt 0 ]; then
                echo $(( $(cat "$S/offfails") - 1 )) >"$S/offfails"; echo "Error: nft: timed out (slot busy)" >&2; exit 1; fi
              [ -e "$S/offfail" ] && { echo UNKNOWN >"$S/web"; exit 1; }
              [ -e "$S/offrc" ] && { echo OFF >"$S/web"; exit 1; }
              [ -e "$S/offstuck" ] || echo OFF >"$S/web" ;;
  "edge on"*) if [ -s "$S/onfails" ] && [ "$(cat "$S/onfails")" -gt 0 ]; then
                echo $(( $(cat "$S/onfails") - 1 )) >"$S/onfails"; echo "Error: nft: timed out (slot busy)" >&2
                printf '  add rule inet cfm input ct original ip daddr 1.2.3.4\n  } }\n  } } );\n' >&2; exit 1; fi
              echo ON >"$S/web" ;;
  "edge panel off") if [ -s "$S/panelofffails" ] && [ "$(cat "$S/panelofffails")" -gt 0 ]; then
                      echo $(( $(cat "$S/panelofffails") - 1 )) >"$S/panelofffails"
                      printf '%s\n' '2026-11-23 04:07:27 [firewall] engine=nft phase=PanelDNATOff status=start duration=0s error="" op=dnat scope=cpanel' \
                        '2026-11-23 04:07:27 [firewall] engine=nft phase=PanelDNATOff status=ok duration=16ms error="" op=dnat scope=cpanel' \
                        'dnat cpanel off failed: reloading the listener service failed: exit status 1' >&2; exit 1; fi
                    if [ -e "$S/paneloffhang" ] && [ ! -e "$S/hung" ]; then : >"$S/hung"; echo "Error: nft: timed out (slot busy)" >&2; exit 124; fi
                    if [ -s "$S/panelbackn" ] && [ "$(cat "$S/panelbackn")" -gt 0 ]; then
                      echo $(( $(cat "$S/panelbackn") - 1 )) >"$S/panelbackn"; exit 0; fi
                    [ -e "$S/offstuck" ] || [ -e "$S/panelstuck" ] || echo OFF >"$S/panel" ;;
  "edge panel on") echo ON >"$S/panel" ;;
esac
EOF
cat >"$W/bin/cfm-edge" <<'EOF'
#!/bin/sh
echo "cfm-edge $*" >>"$STUB_STATE/calls"
[ -e "$STUB_STATE/cfgbad" ] && { echo "nginx: [emerg] unknown directive" >&2; exit 1; }
if [ "$1" = -T ]; then
  # Always an inline-Lua "pid =" line: it must never read as a pid directive.
  printf '# configuration file /etc/cfm-edge/nginx.conf:\nworker_processes 6;\n'
  [ -e "$STUB_STATE/pidline" ] && printf 'pid       /run/cfm-edge.pid;\n'
  printf 'http {\n    init_worker_by_lua_block {\n        local t = { pid = ngx.worker.pid() }\n        pid = t.pid\n    }\n}\n'
fi
exit 0
EOF
# kill: the script's CFM_EDGE_KILL (the shell's kill is a builtin). Masters:
# 1001 the running one, 2002 the one USR2 starts.
cat >"$W/bin/killstub" <<'EOF'
#!/bin/sh
S="$STUB_STATE"; R="$S/rundir"; echo "kill $*" >>"$S/calls"
case "$1" in
  -0) [ -e "$S/alive.$2" ]; exit ;;
  -USR2) [ -e "$S/usr2dead" ] && exit 0
         mv "$R/cfm-edge.pid" "$R/cfm-edge.pid.oldbin"; : >"$S/alive.2002"
         [ -e "$S/usr2late" ] || echo 2002 >"$R/cfm-edge.pid"
         if [ -e "$S/confchange" ]; then : >"$S/conf/cfm.lua"; fi
         if [ -e "$S/killonusr2" ]; then kill -TERM "$PPID"; fi ;;
  -QUIT) rm -f "$S/alive.$2"
         if [ "$2" = 2002 ] && [ -e "$R/cfm-edge.pid.oldbin" ]; then mv "$R/cfm-edge.pid.oldbin" "$R/cfm-edge.pid"; fi
         if [ "$2" = 1001 ]; then rm -f "$R/cfm-edge.pid.oldbin"; if [ -e "$S/hotbroken" ]; then : >"$S/notserving.hot"; fi
           if [ -e "$S/killonquit" ]; then kill -TERM "$PPID"; fi; fi ;;
esac
exit 0
EOF
# pgrep: -u root -P 1001 -> the new master (alive, root); -c -P 2002 -f 'worker
# process' -> its workers. Anything else answers nothing.
cat >"$W/bin/pgrep" <<'EOF'
#!/bin/sh
S="$STUB_STATE"
case "$*" in
  "-u root -P 1001") if [ -e "$S/alive.2002" ] && [ ! -e "$S/notchild" ]; then echo 2002; exit 0; fi; exit 1 ;;
  "-P 2002 -f worker process") if [ -e "$S/crashworkers" ]; then echo x >>"$S/crashworkers"; wc -l <"$S/crashworkers"; else printf '3001\n3002\n'; fi ;;
  "-c -P 2002 -f worker process") if [ -e "$S/noworkers" ]; then echo 0; exit 1; fi
    if [ -s "$S/lateworkers" ]; then sed -i 1d "$S/lateworkers"; echo 0; exit 1; fi; echo 4 ;;
  *) echo 0; exit 1 ;;
esac
EOF
cat >"$W/bin/ss" <<'EOF'
#!/bin/sh
[ "$(cat "$STUB_STATE/unit")" = active ] && [ ! -e "$STUB_STATE/notserving" ] && [ ! -e "$STUB_STATE/notserving.hot" ] && [ ! -e "$STUB_STATE/nolisten" ] && echo 'LISTEN 0 511 0.0.0.0:9043 0.0.0.0:* users:(("cfm-edge",pid=1,fd=12))'
exit 0
EOF
cat >"$W/bin/curl" <<'EOF'
#!/bin/sh
echo "curl $*" >>"$STUB_STATE/calls"
if [ "$(cat "$STUB_STATE/unit")" = active ] && [ ! -e "$STUB_STATE/notserving" ] && [ ! -e "$STUB_STATE/notserving.hot" ] && [ ! -e "$STUB_STATE/noanswer" ]; then printf 200; else printf 000; fi
EOF
printf '#!/bin/sh\nexit 0\n' >"$W/bin/logger"
cat >"$W/bin/sleep" <<'STUB'
#!/bin/sh
echo "sleep $*" >>"$STUB_STATE/calls"
# cfm's restart, later in the same transaction, happens while the deferred run waits
[ -e "$STUB_STATE/cfmrestarts" ] && rm -f "$STUB_STATE/cfmmarker"
[ "$(cat "$STUB_STATE/cfmstate" 2>/dev/null)" = activating ] && echo active >"$STUB_STATE/cfmstate"
exit 0
STUB
cat >"$W/bin/ps" <<'STUB'
#!/bin/sh
case "$*" in
  *"ppid= -p 2002"*) if [ -e "$STUB_STATE/notchild" ]; then echo 1; else echo 1001; fi ;;   # the new master is the old one's child
  *ppid=*) echo 1 ;;
  *"-p 1001"*) echo 100 ;;     # the running master's age
  *) cat "$STUB_STATE/cfmage" 2>/dev/null || echo 999 ;;
esac
STUB
chmod +x "$W/bin/"*

n=0; OUT=""; CALLS=""
# script_env CFMBIN DEFERMAX [ARG]: the script, with only the stubs on its PATH.
script_env() {
  env -i PATH="$W/bin:/usr/bin:/bin" STUB_STATE="$S" CFM_EDGE_BIN="$W/bin/cfm-edge" CFM_BIN="$1" \
    CFM_EDGE_OPTOUT="$S/optout" CFM_EDGE_UPGRADE_WAIT=3 CFM_EDGE_LOCK="$S/lock" CFM_EDGE_RUNDIR="$S/rundir" CFM_EDGE_DEFER_MAX="$2" \
    CFM_EDGE_KILL="$W/bin/killstub" CFM_EDGE_NOHOT="$S/nohot" CFM_EDGE_HOT_WAIT=3 CFM_EDGE_CONF_DIRS="$S/conf" \
    sh "$SCRIPT" ${3:+"$3"}
}
fail() { echo "FAIL: $*"; echo "--- output:"; echo "$OUT"; echo "--- calls:"; echo "$CALLS"; exit 1; }
# run NAME UNIT WEB PANEL ENGINE [knob...]   (ENGINE: cfm-edge | any other name | ambiguous)
run() {
  CURRENT="$1"; local unit="$2" web="$3" panel="$4" engine="$5"; shift 5
  n=$((n + 1)); S="$W/s$n"; mkdir -p "$S"
  echo "$unit" >"$S/unit"; echo "$web" >"$S/web"; echo "$panel" >"$S/panel"; : >"$S/calls"
  echo "$engine" >"$S/enginename"
  case "$engine" in
    ambiguous) echo "WARNING: more than one of angie, openresty, cfm-edge is active" >"$S/engine" ;;
    *) echo "$engine (running)" >"$S/engine" ;;
  esac
  local cfmbin="$W/bin/cfm" k arg="" defermax=600
  for k in "$@"; do
    case "$k" in *=*) echo "${k#*=}" >"$S/${k%%=*}" ;; *) : >"$S/$k" ;; esac   # knob=N sets a count
    if [ "$k" = nocfm ]; then cfmbin="$W/does-not-exist/cfm"; fi
    if [ "$k" = deferred ]; then arg=--deferred; fi
    if [ "$k" = lockheld ]; then defermax=1; fi
  done
  if [ -e "$S/lockheld" ]; then flock "$S/lock" sleep 5 & sleep 0.3; fi
  mkdir -p "$S/conf"
  if [ -e "$S/master" ] || [ -e "$S/recorded" ]; then
    mkdir -p "$S/rundir"; echo 1001 >"$S/rundir/cfm-edge.pid"; : >"$S/alive.1001"
    if [ -e "$S/mainother" ]; then echo 999 >"$S/mainpid"; else echo 1001 >"$S/mainpid"; fi
  fi
  if [ -e "$S/recorded" ]; then
    script_env "$cfmbin" "$defermax" --record-unit >/dev/null 2>&1 || :
    [ -s "$S/rundir/unit.digest" ] || fail "$CURRENT: --record-unit wrote no unit.digest"
    if [ -e "$S/staledigest" ]; then sed -i 's/^1001 /999 /' "$S/rundir/unit.digest"; fi
    if [ -e "$S/unitchanged" ]; then : >"$S/unitchanged_now"; fi
    if [ -e "$S/ndr" ]; then : >"$S/ndr_now"; fi
    if [ -e "$S/sdupgrade" ]; then : >"$S/sdupgrade_now"; fi
    if [ -e "$S/sderrata" ]; then : >"$S/sderrata_now"; fi
    : >"$S/calls"
  fi
  if [ -e "$S/oldbin" ] || [ -e "$S/oldbinlive" ]; then echo 777 >"$S/rundir/cfm-edge.pid.oldbin"; fi
  if [ -e "$S/oldbinlive" ]; then : >"$S/alive.777"; fi
  if [ -e "$S/rootchild" ]; then : >"$S/alive.2002"; fi
  set +e
  OUT="$(script_env "$cfmbin" "$defermax" $arg 2>&1)"
  RC=$?
  set -e
  CALLS="$(cat "$S/calls")"
  [ "$RC" = 0 ] || fail "$CURRENT: exit $RC (must always be 0, never fail the rpm transaction)"
  if grep -q RESTART-WHILE-IN-PATH <<<"$CALLS"; then fail "$CURRENT: restarted while the DNAT was not OFF"; fi
}
has()   { grep -qF -- "$1" <<<"$CALLS" || fail "$CURRENT: expected call: $1"; }
hasnt() { if grep -qF -- "$1" <<<"$CALLS"; then fail "$CURRENT: unexpected call: $1"; fi; }
state() { [ "$(cat "$S/$1")" = "$2" ] || fail "$CURRENT: $1 is $(cat "$S/$1"), want $2"; }
says()  { grep -qF -- "$1" <<<"$OUT" || fail "$CURRENT: expected output: $1"; }
order() { # the first call A happens before the first call B
  local a b; a="$(grep -nF -- "$1" <<<"$CALLS" | head -1 | cut -d: -f1)"; b="$(grep -nF -- "$2" <<<"$CALLS" | head -1 | cut -d: -f1)"
  [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || fail "$CURRENT: '$1' must come before '$2'"; }
lastorder() { # the last call A happens after the last call B
  local a b; a="$(grep -nF -- "$1" <<<"$CALLS" | tail -1 | cut -d: -f1)"; b="$(grep -nF -- "$2" <<<"$CALLS" | tail -1 | cut -d: -f1)"
  [ -n "$a" ] && [ -n "$b" ] && [ "$a" -gt "$b" ] || fail "$CURRENT: the last '$1' must come after the last '$2'"; }

run "not running" inactive ON ON cfm-edge
has "systemctl is-active"   # the stubs ran, not the host's systemctl
hasnt "systemctl restart"; hasnt "systemctl start"; hasnt "cfm edge off"; hasnt "cfm-edge -t"; hasnt "systemd-run"

run "opt-out" active ON ON cfm-edge optout
hasnt "systemctl restart"; hasnt "cfm edge off"; says "not restarting"

run "config refused" active ON ON cfm-edge cfgbad
hasnt "systemctl restart"; hasnt "cfm edge off"; state web ON; says "refuses the live config"

run "config refused only in the sandbox" active ON ON cfm-edge sandboxbad
hasnt "systemctl restart"; hasnt "cfm edge off"; state web ON; says "Read-only file system"
has "-p ProtectSystem=strict"; has "-p ReadWritePaths=/var/log/cfm-edge /var/cache/nginx"   # the unit's own properties, spaces intact
if grep -- ' -t -q' <<<"$CALLS" | grep -q 'ProtectClock'; then fail "$CURRENT: a property systemd-run refuses transiently must be dropped from the -t run"; fi

run "live config sets its own pid" active ON ON cfm-edge pidline
hasnt "systemctl restart"; hasnt "cfm edge off"; state web ON; state panel ON; says "sets its own pid"
has "cfm-edge -T"

run "a config pid is reported as such, before the config test" active ON ON cfm-edge pidline sandboxbad
says "sets its own pid"; hasnt "refuses the live config"; hasnt "systemctl restart"; state web ON

# rigel / qualityweb, 2026-11-23: /run stayed rw in the sandbox on EL9/EL10
# until the unit listed ReadOnlyPaths=/run; the probe catches it coming back.
run "/run writable in the sandbox: a warning, the restart still happens" active ON ON cfm-edge runrw
says "WARNING: /run is writable inside cfm-edge's sandbox"; has "systemctl restart"; state web ON; state panel ON
has "cfm-edge-ro-probe"

run "/run read-only in the sandbox: no warning" active ON ON cfm-edge
hasnt "/run is writable"; has "cfm-edge-ro-probe"; has "systemctl restart"
# The probe is meant to fail: every transient run is collected, or each upgrade
# leaves a failed run-u*.service behind (all 8 nodes, 2026-12-18).
if awk '/^systemd-run / && !/--collect/ { f = 1 } END { exit !f }' <<<"$CALLS"; then fail "$CURRENT: a systemd-run without --collect"; fi

# virgo, 2026-11-23 (the canary): nginx -t opens the pid file, and the
# transient -t has no RuntimeDirectory, so its dir comes as a write path; the
# script makes the dir when the boot's tmpfiles.d has not yet.
run "the sandboxed -t gets the pid dir as a write path" active ON ON cfm-edge
[ -d "$S/rundir" ] || fail "$CURRENT: the pid dir was not made"
grep -- ' -t -q' <<<"$CALLS" | grep -qF -- "-p ReadWritePaths=$S/rundir" || fail "$CURRENT: the -t run lacks ReadWritePaths=<pid dir>"
has "systemctl restart"

run "inline Lua 'pid =' is not a pid directive" active OFF OFF cfm-edge
has "cfm-edge -T"; has "systemctl restart"

run "no systemd-run: plain -t" active OFF OFF cfm-edge nosdrun
has "cfm-edge -t -q"; has "systemctl restart cfm-edge.service"

run "old cfm" active ON ON cfm-edge oldcfm
hasnt "systemctl restart"; hasnt "cfm edge off"; says "older than 2026.11.20"

run "no cfm" active ON ON cfm-edge nocfm
hasnt "systemctl restart"; says "no cfm on this node"

run "DNAT state unreadable" active UNKNOWN ON cfm-edge
hasnt "systemctl restart"; hasnt "cfm edge off"; says "cannot read the DNAT state"

run "dnat off" active OFF OFF cfm-edge
has "systemctl restart cfm-edge.service"; hasnt "cfm edge off"; hasnt "cfm edge on"; order "cfm-edge -t" "systemctl restart"

run "another engine in the path" active ON ON openresty
has "systemctl restart cfm-edge.service"; hasnt "cfm edge off"; hasnt "cfm edge panel off"; hasnt "cfm edge on"; state web ON; state panel ON

# Any other running engine is "another engine", not only the names an older
# CFM knew (no list of names in the script).
run "an unnamed engine in the path" active ON ON edge2
has "systemctl restart cfm-edge.service"; hasnt "cfm edge off"; hasnt "cfm edge panel off"; hasnt "cfm edge on"; state web ON; state panel ON

run "engine ambiguous" active ON ON ambiguous
hasnt "systemctl restart"; hasnt "cfm edge off"; says "cannot tell which engine"

run "web on, panel off" active ON OFF cfm-edge
order "cfm edge off" "systemctl restart"; lastorder "cfm edge on" "systemctl restart"; hasnt "cfm edge panel"; state web ON; state panel OFF
has "cfm edge on --priority -101 --http-port 9080 --https-port 9043"   # the live priority comes back
has "https://127.0.0.1:9043/"; has "--noproxy"

run "web + panel on" active ON ON cfm-edge
order "cfm edge off" "systemctl restart"; order "cfm edge panel off" "systemctl restart"
lastorder "cfm edge on --priority" "systemctl restart"; lastorder "cfm edge panel on" "systemctl restart"; state web ON; state panel ON
order "cfm-edge -t" "cfm edge off"; order "systemctl daemon-reload" "systemctl restart"

run "panel only" active OFF ON cfm-edge
order "cfm edge panel off" "systemctl restart"; hasnt "cfm edge off"; hasnt "cfm edge on"; state panel ON; state web OFF

run "off did not take" active ON ON cfm-edge offstuck
hasnt "systemctl restart"; state web ON; state panel ON; says "did not turn off"

run "panel off did not take" active ON ON cfm-edge panelstuck
hasnt "systemctl restart"; state web ON; state panel ON; says "did not turn off"

run "off failed, state unknown" active ON ON cfm-edge offfail
hasnt "systemctl restart"; state web ON; says "did not turn off"

run "restart fails" active ON ON cfm-edge startfail
has "systemctl start cfm-edge.service"; state web OFF; state panel OFF; says "DNAT STAYS OFF"; hasnt "cfm edge on"

run "active but never serves" active ON ON cfm-edge notserving
hasnt "systemctl start"; state web OFF; state panel OFF; says "DNAT STAYS OFF"; hasnt "cfm edge on"

run "off reads OFF but its command failed" active ON OFF cfm-edge offrc
hasnt "systemctl restart"; state web ON; says "did not turn off"

run "active, answers, but not listening as cfm-edge" active ON ON cfm-edge nolisten
state web OFF; says "DNAT STAYS OFF"; hasnt "cfm edge on"

run "listening but no answer" active ON ON cfm-edge noanswer
state web OFF; says "DNAT STAYS OFF"; hasnt "cfm edge on"

run "bypass sources noted after the state" active ON ON cfm-edge bypass
order "cfm edge off" "systemctl restart"; order "cfm edge panel off" "systemctl restart"
lastorder "cfm edge on --priority -101 --http-port 9080 --https-port 9043" "systemctl restart"; lastorder "cfm edge panel on" "systemctl restart"
state web ON; state panel ON

# earth, 2026-11-22: the same yum transaction restarted the cfm daemon, whose
# firewall setup held nft, and the one `cfm edge on` failed: the web DNAT
# stayed off 53 minutes. It is retried, and the CLI's error is logged.
run "cfm edge on fails twice, then works" active ON ON cfm-edge onfails=2
state web ON; state panel ON; says "retrying in"; says "timed out (slot busy)"
if grep -qF "failed; run it by hand" <<<"$OUT"; then fail "$CURRENT: gave up although the third try worked"; fi
[ "$(grep -c '^cfm edge on --priority' <<<"$CALLS")" = 3 ] || fail "$CURRENT: want 3 tries of cfm edge on, got $(grep -c '^cfm edge on --priority' <<<"$CALLS")"
says "restarted;"

run "cfm edge on never works" active ON ON cfm-edge onfails=99
state web OFF; says "still failing after retries"; says "timed out (slot busy)"
says "ERROR: cfm-edge restarted, but the DNAT is not back"; says "Run: cfm edge on --priority -101 --http-port 9080 --https-port 9043"
if grep -qF "restarted; " <<<"$OUT"; then fail "$CURRENT: reported a plain restart with the web DNAT off"; fi

run "cfm edge off fails once, then works" active ON ON cfm-edge offfails=1
has "systemctl restart"; order "cfm edge off" "systemctl restart"; state web ON; state panel ON; says "retrying in"

# rigel, 2026-11-23 (EL9): the old cfm package's %postun marks cfm.service
# needs-restart, and systemd restarts it at the end of the transaction, after
# this script: the daemon put the panel DNAT back as it started, the off never
# read OFF, and the edge was not restarted.
run "cfm's restart still to come (needs-restart): handed to a transient unit" active ON ON cfm-edge cfmmarker
has "systemd-run --no-block --quiet --collect --unit cfm-edge-upgrade-restart-"; has " --deferred"
hasnt "cfm edge off"; hasnt "systemctl restart"; state web ON; state panel ON; says "in the background"

run "the deferred run waits for cfm's restart, then restarts the edge" active ON ON cfm-edge cfmmarker cfmrestarts deferred
has "sleep 5"; order "sleep 5" "cfm edge off"; has "systemctl restart"; state web ON; state panel ON
hasnt "systemd-run --no-block"

run "the cfm daemon between stop and start: wait until it runs" active ON ON cfm-edge cfmstate=activating
says "the cfm daemon is starting"; has "sleep 2"; order "sleep 2" "cfm edge off"; has "systemctl restart"; state web ON

run "another run holds the lock: no restart" active ON ON cfm-edge lockheld
says "another cfm-edge upgrade restart still holds"; hasnt "cfm edge off"; hasnt "systemctl restart"; state web ON

run "SIGTERM during the restart, the new edge serves: the DNAT goes back" active ON ON cfm-edge killonrestart
says "interrupted with the DNAT taken out: putting it back"; state web ON; state panel ON

run "SIGTERM during the restart, the new edge does not serve: the DNAT stays off" active ON ON cfm-edge killonrestart notserving
says "interrupted after the restart, and cfm-edge does not serve"; state web OFF; state panel OFF

run "a cfm daemon 10 s old: wait for its firewall setup" active ON ON cfm-edge cfmage=10
says "the cfm daemon is starting (or started less than 30s ago)"; has "sleep 20"; order "sleep 20" "cfm edge off"; has "systemctl restart"; state web ON

run "a cfm daemon that has run long: no wait" active ON ON cfm-edge cfmage=500
hasnt "sleep 20"; hasnt "the cfm daemon is starting"; has "systemctl restart"

run "panel off succeeds but reads ON once (the daemon put it back)" active ON ON cfm-edge panelbackn=1
says "does not read OFF"; has "systemctl restart"; state web ON; state panel ON
[ "$(grep -c '^cfm edge panel off' <<<"$CALLS")" = 2 ] || fail "$CURRENT: want 2 panel offs, got $(grep -c '^cfm edge panel off' <<<"$CALLS")"

# virgo, 2026-11-23: two `[firewall] ... error=""` lines hid the real
# `dnat cpanel off failed: ...` line, and a CLI stopped by the 60 s timeout
# was logged with whatever it had printed.
run "the CLI's error line, not CFM's structured log lines" active ON ON cfm-edge panelofffails=1
says "dnat cpanel off failed: reloading the listener service failed"; hasnt 'error=""'; has "systemctl restart"; state panel ON

run "a CLI stopped by the timeout is logged as such" active ON ON cfm-edge paneloffhang
says "no answer within 60s, stopped by the timeout (before it: Error: nft: timed out (slot busy)"; has "systemctl restart"; state panel ON

run "a CLI error is logged by its error line, not the script's tail" active ON ON cfm-edge onfails=1
says "Error: nft: timed out (slot busy)"

# --- The hot binary upgrade -------------------------------------------------
# The unit runs --record-unit on every start (as root, its failure ignored).
grep -qx 'ExecStartPost=-+/usr/lib/cfm-edge/upgrade-restart.sh --record-unit' packaging/rpm/cfm-edge.service \
  || { echo "FAIL: cfm-edge.service does not record its unit at start (ExecStartPost=-+... --record-unit)"; exit 1; }

run "hot upgrade: in the path, the unit unchanged" active ON ON cfm-edge recorded
has "kill -USR2 1001"; has "kill -QUIT 1001"; hasnt "kill -QUIT 2002"; hasnt "systemctl restart"; hasnt "cfm edge"
order "cfm-edge -t" "kill -USR2 1001"; order "kill -USR2 1001" "kill -QUIT 1001"; order "kill -QUIT 1001" "systemctl reload"
[ "$(grep -c '^systemctl reload' <<<"$CALLS")" = 1 ] || fail "$CURRENT: want 1 reload (the re-point), got $(grep -c '^systemctl reload' <<<"$CALLS")"
state mainpid 2002; state web ON; state panel ON; says "hot upgrade done: master 2002 serves"
grep -q '^2002 ' "$S/rundir/unit.digest" || fail "$CURRENT: the record does not name the new master: the next upgrade would restart"

run "hot upgrade needs no cfm (the DNAT never moves)" active ON ON cfm-edge recorded nocfm
has "kill -QUIT 1001"; hasnt "systemctl restart"; says "hot upgrade done"

run "hot upgrade: a config written during it gets one more reload" active ON ON cfm-edge recorded confchange
[ "$(grep -c '^systemctl reload' <<<"$CALLS")" = 2 ] || fail "$CURRENT: want 2 reloads, got $(grep -c '^systemctl reload' <<<"$CALLS")"
says "changed during the upgrade: reloading"; hasnt "systemctl restart"

run "hot upgrade: systemd keeps the old MainPID, no reload is sent to it" active ON ON cfm-edge recorded norepoint confchange
[ "$(grep -c '^systemctl reload' <<<"$CALLS")" = 1 ] || fail "$CURRENT: a config reload went to the quitting master"
says "systemd still follows the old master"; hasnt "systemctl restart"; says "hot upgrade done"

run "the unit changed since the start: a full restart, out of the path" active ON ON cfm-edge recorded unitchanged
hasnt "kill -USR2"; says "the unit changed since cfm-edge started"; order "cfm edge off" "systemctl restart"; state web ON

run "no unit record (an edge started by an older package): a full restart" active ON ON cfm-edge master
hasnt "kill -USR2"; says "no record of the unit"; order "cfm edge off" "systemctl restart"; state web ON

run "a unit record of another master: a full restart" active ON ON cfm-edge recorded staledigest
hasnt "kill -USR2"; says "not the running master's"; has "systemctl restart"

run "NeedDaemonReload after the record: a full restart" active ON ON cfm-edge recorded ndr
hasnt "kill -USR2"; says "the unit changed"; has "systemctl restart"

run "systemd's version changed after the record: a full restart" active ON ON cfm-edge recorded sdupgrade
hasnt "kill -USR2"; says "the unit changed"; has "systemctl restart"

run "an errata build of the same systemd: still a hot upgrade" active ON ON cfm-edge recorded sderrata
has "kill -USR2 1001"; says "hot upgrade done"

run "an errata build of EL8's systemd: still a hot upgrade" active ON ON cfm-edge recorded sderrata sdel8
has "kill -USR2 1001"; says "hot upgrade done"

run "the edge does not answer before the upgrade: no hot upgrade" active ON ON cfm-edge recorded noanswer
hasnt "kill -USR2"; says "does not answer on 127.0.0.1:9043"

run "the hot-upgrade opt-out: a full restart" active ON ON cfm-edge recorded nohot
hasnt "kill -USR2"; says "no hot upgrade"; has "systemctl restart"

run "the pid file is not systemd's MainPID: a full restart" active ON ON cfm-edge recorded mainother
hasnt "kill -USR2"; says "not the master systemd follows"; has "systemctl restart"

run "a stale .oldbin (its master gone): removed, hot upgrade" active ON ON cfm-edge recorded oldbin
says "removed a stale"; has "kill -USR2 1001"; hasnt "systemctl restart"; says "hot upgrade done"

run "the last upgrade's old master still drains: a full restart" active ON ON cfm-edge recorded oldbinlive
hasnt "kill -USR2"; says "still drains"; has "systemctl restart"

run "a stopped edge: no hot upgrade either" inactive ON ON cfm-edge recorded
hasnt "kill -USR2"; hasnt "systemctl restart"

run "a config the new binary refuses: no USR2" active ON ON cfm-edge recorded cfgbad
hasnt "kill -USR2"; hasnt "systemctl restart"; says "refuses the live config"

run "USR2 brings no new master: the old one serves, then a full restart" active ON ON cfm-edge recorded usr2dead
has "kill -USR2 1001"; hasnt "kill -QUIT 1001"; says "did not come up"; order "kill -USR2" "cfm edge off"; has "systemctl restart"; state web ON

run "a new master still starting at the timeout (no pid file yet) is stopped" active ON ON cfm-edge recorded usr2late
has "kill -USR2 1001"; has "kill -QUIT 2002"; hasnt "kill -QUIT 1001"; says "did not come up"; order "kill -QUIT 2002" "cfm edge off"
[ ! -e "$S/alive.2002" ] || fail "$CURRENT: the late new master is still running"; state rundir/cfm-edge.pid 1001

# A root child of the old master with no .oldbin (USR2 did nothing: e.g. a
# worker just forked, before it drops root) is never taken for a new master.
run "no .oldbin: a root child of the master is not signalled" active ON ON cfm-edge recorded usr2dead rootchild
has "kill -USR2 1001"; hasnt "kill -QUIT 2002"; says "did not come up"; has "systemctl restart"

run "a pid file naming a process that is not the master's child: never signalled" active ON ON cfm-edge recorded notchild
has "kill -USR2 1001"; hasnt "kill -QUIT 2002"; hasnt "kill -QUIT 1001"; says "did not come up"; has "systemctl restart"

run "the new master starts no workers: it is stopped, the old one serves, then a full restart" active ON ON cfm-edge recorded noworkers
has "kill -QUIT 2002"; hasnt "kill -QUIT 1001"; says "did not start its workers"; state rundir/cfm-edge.pid 1001
order "kill -QUIT 2002" "cfm edge off"; has "systemctl restart"; state web ON

run "the new workers are slow to start (a cold start): waited for, no restart" active ON ON cfm-edge recorded lateworkers=1
has "sleep 1"; hasnt "kill -QUIT 2002"; order "sleep 1" "kill -QUIT 1001"; hasnt "systemctl restart"; hasnt "cfm edge off"

run "the new workers start late and keep dying: the new master is stopped, a full restart" active ON ON cfm-edge recorded lateworkers=1 crashworkers
has "kill -QUIT 2002"; hasnt "kill -QUIT 1001"; says "did not start its workers"; order "kill -QUIT 2002" "cfm edge off"; has "systemctl restart"; state web ON

run "after the QUIT the new edge does not serve: restarted out of the path" active ON ON cfm-edge recorded hotbroken
says "does not serve after the hot upgrade"; order "kill -QUIT 1001" "cfm edge off"; order "cfm edge off" "systemctl restart"
state web ON; state panel ON; says "restarted;"

run "after the QUIT the new edge does not serve, and no cfm: restarted in place" active ON ON cfm-edge recorded hotbroken nocfm
says "no cfm on this node"; says "restarting it in place"; has "systemctl restart"

run "SIGTERM right after the USR2: the new master is stopped, the old one serves" active ON ON cfm-edge recorded killonusr2
has "kill -QUIT 2002"; hasnt "kill -QUIT 1001"; hasnt "systemctl restart"; hasnt "cfm edge off"; says "interrupted during the hot upgrade"

run "SIGTERM right after the old master's QUIT: the new master keeps serving" active ON ON cfm-edge recorded killonquit
hasnt "kill -QUIT 2002"; has "systemctl reload"; hasnt "systemctl restart"; hasnt "cfm edge off"; says "after the old master's QUIT"; state mainpid 2002

# The record removes a stale .oldbin (a start has an empty cgroup) and names
# the master it describes.
n=$((n + 1)); S="$W/s$n"; mkdir -p "$S/rundir"; : >"$S/calls"; echo active >"$S/unit"
echo 1001 >"$S/rundir/cfm-edge.pid"; echo 777 >"$S/rundir/cfm-edge.pid.oldbin"
script_env "$W/bin/cfm" 600 --record-unit >/dev/null 2>&1 || :
[ ! -e "$S/rundir/cfm-edge.pid.oldbin" ] || { echo "FAIL: --record-unit kept a stale .oldbin"; exit 1; }
grep -qE '^1001 [0-9a-f]{64}$' "$S/rundir/unit.digest" || { echo "FAIL: --record-unit wrote no '<pid> <digest>' record"; exit 1; }
# ...and never writes through a symlink the sandboxed master planted.
ln -sf "$S/victim" "$S/rundir/.unit.digest.tmp"; ln -sf "$S/victim" "$S/rundir/unit.digest"; : >"$S/victim"
script_env "$W/bin/cfm" 600 --record-unit >/dev/null 2>&1 || :
[ ! -s "$S/victim" ] || { echo "FAIL: --record-unit wrote through a symlink"; exit 1; }
# ...nor moves it into a directory a symlink points at.
mkdir -p "$S/victimdir"; rm -f "$S/rundir/unit.digest"; ln -s "$S/victimdir" "$S/rundir/unit.digest"
script_env "$W/bin/cfm" 600 --record-unit >/dev/null 2>&1 || :
[ -z "$(ls -A "$S/victimdir")" ] || { echo "FAIL: --record-unit moved the record into a symlinked directory"; exit 1; }
[ -f "$S/rundir/unit.digest" ] && [ ! -L "$S/rundir/unit.digest" ] || { echo "FAIL: the record did not replace the symlink"; exit 1; }
# A FIFO where the script reads a pid never hangs it (yum's transaction).
n=$((n + 1)); S="$W/s$n"; mkdir -p "$S/rundir" "$S/conf"; : >"$S/calls"; echo active >"$S/unit"; echo OFF >"$S/web"; echo OFF >"$S/panel"; echo cfm-edge >"$S/enginename"; echo "cfm-edge (running)" >"$S/engine"
echo 1001 >"$S/mainpid"; : >"$S/alive.1001"; mkfifo "$S/rundir/cfm-edge.pid"
script_env "$W/bin/cfm" 600 >/dev/null 2>&1 &
rp=$!; sleep 8; if kill -0 "$rp" 2>/dev/null; then kill "$rp"; echo "FAIL: a FIFO as the pid file hung the script"; exit 1; fi
script_env "$W/bin/cfm" 600 --record-unit >/dev/null 2>&1 &
rp=$!; sleep 3; if kill -0 "$rp" 2>/dev/null; then kill "$rp"; echo "FAIL: a FIFO as the pid file hung --record-unit"; exit 1; fi

# --stop (the unit's ExecStop): QUIT $MAINPID and wait until it has exited,
# whether or not systemd forked it (after a hot upgrade it did not, and
# systemd's own stop would SIGKILL at once).
grep -qx 'ExecStop=-/usr/lib/cfm-edge/upgrade-restart.sh --stop' packaging/rpm/cfm-edge.service \
  || { echo "FAIL: cfm-edge.service does not wait for the master's drain on stop (ExecStop=-... --stop)"; exit 1; }
cat >"$W/bin/stopkill" <<'EOF'
#!/bin/sh
# kill -0 PID: alive while $S/drain.PID counts down (one tick per probe);
# a pid with no alive file is gone.
S="$STUB_STATE"; echo "kill $*" >>"$S/calls"
case "$1" in
  -QUIT | -TERM) [ -e "$S/alive.$2" ] || exit 1; exit 0 ;;
  -0) [ -e "$S/alive.$2" ] || exit 1
      c="$(cat "$S/drain.$2" 2>/dev/null || echo 0)"
      if [ "$c" -le 0 ]; then
        rm -f "$S/alive.$2" "$S/proc/$2/comm"
        # nginx: when the new binary's master exits, the old one takes its pid file back
        if [ "$(cat "$S/backto" 2>/dev/null)" = "$2" ] && [ -e "$S/run/cfm-edge.pid.oldbin" ]; then
          mv "$S/run/cfm-edge.pid.oldbin" "$S/run/cfm-edge.pid"
        fi
        exit 1
      fi
      echo $((c - 1)) >"$S/drain.$2"; exit 0 ;;
esac
exit 0
EOF
cat >"$W/bin/stopnow" <<'EOF'
#!/bin/sh
# date +%s: one second per call.
S="$STUB_STATE"; c="$(cat "$S/now" 2>/dev/null || echo 1000)"; echo $((c + 1)) >"$S/now"; echo "$c"
EOF
chmod +x "$W/bin/stopkill" "$W/bin/stopnow"
master() { # master PID TICKS [COMM]
  : >"$S/alive.$1"; echo "$2" >"$S/drain.$1"; mkdir -p "$S/proc/$1"; echo "${3:-cfm-edge}" >"$S/proc/$1/comm"
}
stop_prep() { CURRENT="$1"; n=$((n + 1)); S="$W/s$n"; mkdir -p "$S/run"; : >"$S/calls"; }
stop_go() { # stop_go MAINPID [STOP_DRAIN_SEC]
  set +e
  OUT="$(env -i PATH="$W/bin:/usr/bin:/bin" STUB_STATE="$S" CFM_EDGE_KILL="$W/bin/stopkill" CFM_EDGE_NOW="$W/bin/stopnow" \
    CFM_EDGE_PROC="$S/proc" CFM_EDGE_RUNDIR="$S/run" ${1:+MAINPID="$1"} ${2:+STOP_DRAIN_SEC="$2"} \
    timeout 20 sh "$SCRIPT" --stop 2>&1)"; RC=$?
  set -e
  CALLS="$(cat "$S/calls")"
  [ "$RC" = 0 ] || fail "$CURRENT: exit $RC (want 0)"
}
sleeps() { grep -c '^sleep' <<<"$CALLS" || :; }
stop_prep "stop: QUIT the master, wait for its drain"; master 2002 3; stop_go 2002
has "kill -QUIT 2002"; hasnt "kill -TERM"
[ "$(sleeps)" -ge 2 ] || fail "$CURRENT: did not wait while it drained (got $(sleeps) sleeps)"
[ ! -e "$S/alive.2002" ] || fail "$CURRENT: returned while the master still ran"
hasnt "systemctl"
stop_prep "stop: no MAINPID, nothing signalled"; master 2002 3; stop_go ""
hasnt "kill"
stop_prep "stop: a MAINPID that is not a number, nothing signalled"; master 2002 3; stop_go "2002 1"
hasnt "kill"
stop_prep "stop: a master already gone, no QUIT, no wait"; stop_go 3003
hasnt "kill -QUIT"; [ "$(sleeps)" = 0 ] || fail "$CURRENT: waited"
stop_prep "stop: a stale MAINPID now another process (pid reuse), never signalled"; master 2002 3 sshd; stop_go 2002
hasnt "kill -QUIT"; hasnt "kill -TERM"; [ "$(sleeps)" = 0 ] || fail "$CURRENT: waited"
stop_prep "stop: a drain past the bound, TERM (fast stop)"; master 2002 50; stop_go 2002 3
has "kill -QUIT 2002"; has "kill -TERM 2002"
[ "$(sleeps)" -le 3 ] || fail "$CURRENT: waited past the bound ($(sleeps) sleeps)"
stop_prep "stop: a drain within the bound, no TERM"; master 2002 1; stop_go 2002 5
hasnt "kill -TERM"
stop_prep "stop: the old master of a hot upgrade still drains, wait for it too"
master 2002 1; master 1001 4; echo 1001 >"$S/run/cfm-edge.pid.oldbin"; stop_go 2002
has "kill -QUIT 2002"; has "kill -QUIT 1001"; hasnt "kill -TERM"
[ ! -e "$S/alive.1001" ] || fail "$CURRENT: returned while the old master still ran"
stop_prep "stop: the new master exits first, the old one takes the pid file back: still waited for (virgo canary)"
master 2002 1; master 1001 5; echo 2002 >"$S/run/cfm-edge.pid"; echo 1001 >"$S/run/cfm-edge.pid.oldbin"; echo 2002 >"$S/backto"; stop_go 2002
[ "$(cat "$S/run/cfm-edge.pid")" = 1001 ] || fail "$CURRENT: the stub did not move .oldbin back"
has "kill -QUIT 1001"; hasnt "kill -TERM"
[ ! -e "$S/alive.1001" ] || fail "$CURRENT: returned while the old master (now in the pid file) still ran"
stop_prep "stop: a master only in the pid file (a rollback's, not MAINPID): QUIT and waited for"
master 2002 1; master 1001 3; echo 1001 >"$S/run/cfm-edge.pid"; stop_go 2002
has "kill -QUIT 2002"; has "kill -QUIT 1001"; hasnt "kill -TERM"
[ ! -e "$S/alive.1001" ] || fail "$CURRENT: returned while the pid file's master still ran"
[ "$(grep -c '^kill -QUIT 1001' <<<"$CALLS")" = 1 ] || fail "$CURRENT: QUIT sent more than once"
stop_prep "stop: MAINPID already gone, the old master still drains in the pid file: waited for"
master 1001 3; echo 1001 >"$S/run/cfm-edge.pid"; stop_go 2002
hasnt "kill -QUIT 2002"; has "kill -QUIT 1001"; hasnt "kill -TERM"
[ ! -e "$S/alive.1001" ] || fail "$CURRENT: returned while the pid file's master still ran"
stop_prep "stop: the old master in .oldbin gets one QUIT only"
master 2002 2; master 1001 4; echo 1001 >"$S/run/cfm-edge.pid.oldbin"; stop_go 2002
[ "$(grep -c '^kill -QUIT 1001' <<<"$CALLS")" = 1 ] || fail "$CURRENT: QUIT sent more than once"
stop_prep "stop: a FIFO as the pid file does not hang the stop"
master 2002 1; mkfifo "$S/run/cfm-edge.pid"; t0=$(date +%s); stop_go 2002 3; t1=$(date +%s)
[ $((t1 - t0)) -lt 10 ] || fail "$CURRENT: took $((t1 - t0)) s"
has "kill -QUIT 2002"; hasnt "kill -TERM"
stop_prep "stop: a symlink as the pid file is not followed"
master 2002 1; master 1001 50; echo 1001 >"$S/elsewhere"; ln -s "$S/elsewhere" "$S/run/cfm-edge.pid"; stop_go 2002
hasnt "kill -QUIT 1001"; hasnt "kill -TERM"
stop_prep "stop: a pid file naming another process is ignored"
master 2002 1; master 1001 50 sshd; echo 1001 >"$S/run/cfm-edge.pid"; stop_go 2002
hasnt "kill -QUIT 1001"; hasnt "kill -TERM"
[ "$(sleeps)" -le 1 ] || fail "$CURRENT: waited for a process not ours"
stop_prep "stop: an old master past the bound gets TERM too"
master 2002 50; master 1001 50; echo 1001 >"$S/run/cfm-edge.pid.oldbin"; stop_go 2002 3
has "kill -TERM 2002"; has "kill -TERM 1001"
stop_prep "stop: a .oldbin naming another process is ignored"
master 2002 1; master 1001 50 sshd; echo 1001 >"$S/run/cfm-edge.pid.oldbin"; stop_go 2002
hasnt "kill -TERM"; hasnt "kill -QUIT 1001"
[ "$(sleeps)" -le 1 ] || fail "$CURRENT: waited for a process not ours"

# --record-unit: nothing without the pid dir; the digest of an empty answer is never written.
n=$((n + 1)); S="$W/s$n"; mkdir -p "$S"; : >"$S/calls"; echo active >"$S/unit"
script_env "$W/bin/cfm" 600 --record-unit >/dev/null 2>&1 || :
[ ! -e "$S/rundir" ] || { echo "FAIL: --record-unit made the pid dir"; exit 1; }

echo "OK: upgrade-restart: $n scenarios (restarts only on a DNAT read OFF, never starts a stopped edge, refused config / sandbox / a config pid / old cfm / unreadable state / opt-out keep the old edge, another engine's DNAT untouched, live priority restored, a restart that does not serve keeps the DNAT off, a failing cfm edge on/off retried and a DNAT not back reported as an ERROR, an off that does not read OFF retried, a cfm daemon just started waited for, its restart still to come handed to a transient unit, one run at a time, a signal after the off puts the DNAT back only to an edge that serves; the hot upgrade only for the unit the edge started with, every failed step falling back to the restart, a signal before the old master's QUIT stopping the new one)"
