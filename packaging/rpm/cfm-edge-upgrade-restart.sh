#!/bin/sh
# cfm-edge-upgrade-restart.sh — after an rpm upgrade, restart a RUNNING
# cfm-edge so the new binary and unit apply, without refusing connections.
#
# Installed as /usr/lib/cfm-edge/upgrade-restart.sh; the spec's posttrans
# runs it on every install/upgrade. It never fails the transaction (exit 0
# always) and never starts an edge that was not running.
#
# Why not restart in postun: a plain restart of an edge in the path (CFM's
# web/panel DNAT on) closes its ports at once and drains for up to
# TimeoutStopSec; every new connection meanwhile is refused (virgo,
# 2026-11-20: 30 s). With the DNAT off the edge gets no traffic, so the
# restart costs nothing (the sites are served by the origin meanwhile, with
# no WAF, for as long as the old workers drain). So:
#
#   cfm-edge not running             -> nothing
#   /etc/cfm-edge/no-upgrade-restart -> nothing (the operator restarts it)
#   new binary refuses the config    -> nothing: the old edge keeps serving
#   the unit is the one the edge     -> hot binary upgrade, in the path: the
#     started with (unit.digest)        new binary takes over the listening
#                                       sockets (USR2), the old master quits
#                                       and drains (QUIT); the DNAT never
#                                       moves. Any step that fails, or a unit
#                                       that changed (a new sandbox needs a
#                                       new process): the restart below
#   live config sets its own pid     -> nothing (the start would fail: the
#                                       pid path is the package's)
#     (tested inside the new unit's sandbox when systemd-run can, so a
#     sandbox change that would fail the restart is caught here too)
#   DNAT state not readable          -> nothing, warning (no blind restart)
#   another engine is in the path    -> plain restart (cfm-edge takes no traffic)
#   cfm-edge is in the path, DNAT on -> cfm edge off (checked OFF), restart,
#                                       wait until it serves, cfm edge on with
#                                       the priority and ports that were live
#   DNAT off                         -> plain restart
#   restart failed / never serves    -> the DNAT STAYS off (the origin serves,
#                                       no WAF), loud warning
#
# Everything goes to stdout (yum shows it) and the journal
# (journalctl -t cfm-edge-upgrade).
#
# Appended, not prepended: a minimal scriptlet PATH still finds them, and a
# caller's PATH (the test's stubs) wins.
PATH="${PATH:+$PATH:}/usr/sbin:/usr/bin:/sbin:/bin"
BIN="${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}"
CFM="${CFM_BIN:-cfm}"
OPTOUT="${CFM_EDGE_OPTOUT:-/etc/cfm-edge/no-upgrade-restart}"
WAIT="${CFM_EDGE_UPGRADE_WAIT:-30}"   # seconds to wait for the new edge to serve
# Waits between tries of a failed `cfm edge on/off` (seconds). The same yum
# transaction often upgrades cfm too, and its post-install restarts the cfm daemon:
# on EL8 the daemon's firewall setup then holds nft for 30-55 s, and a
# one-shot `cfm edge on` in that window fails (earth, 2026-11-22: one try,
# the web DNAT stayed off for 53 minutes). 10+20+30+60 s covers it.
RETRY_DELAYS="${CFM_EDGE_RETRY_DELAYS:-10 20 30 60}"
# The cfm daemon must have run this long before the DNAT is touched: a daemon
# that just started is still setting up the firewall (EnsureBase, the ports
# policy: 10-20 s on EL8).
SETTLE="${CFM_EDGE_CFM_SETTLE:-30}"
DEFER_MAX="${CFM_EDGE_DEFER_MAX:-600}"   # longest wait for cfm's restart / start
LOCK="${CFM_EDGE_LOCK:-/run/cfm-edge-upgrade.lock}"
RUNDIR="${CFM_EDGE_RUNDIR:-/run/cfm-edge}"   # the compiled pid dir (tmpfiles.d)
UNIT=cfm-edge.service
PIDF="$RUNDIR/cfm-edge.pid"                  # the compiled --pid-path = PIDFile=
# The unit the running edge was started with (`--record-unit`, from the
# unit's ExecStartPost): kept in the RuntimeDirectory, which outlives a stop.
DIGEST="$RUNDIR/unit.digest"
NOHOT="${CFM_EDGE_NOHOT:-/etc/cfm-edge/no-hot-upgrade}"
KILL="${CFM_EDGE_KILL:-kill}"                # the test's stub; the shell's own kill otherwise
HOT_WAIT="${CFM_EDGE_HOT_WAIT:-10}"          # seconds for the new master to come up / a master to exit
# Config a reload after the hot upgrade must not miss (CFM's Lua, the edge confs).
CONF_DIRS="${CFM_EDGE_CONF_DIRS:-/var/lib/cfm/lua /etc/cfm-edge}"

say() {
    echo "cfm-edge upgrade: $*"
    logger -t cfm-edge-upgrade -- "$*" 2>/dev/null || :
}
# A hung CLI (an nft lock) must not hang the yum transaction.
cfm_run() {
    if command -v timeout >/dev/null 2>&1; then timeout 60 "$CFM" "$@"; else "$CFM" "$@"; fi
}
# why OUTPUT RC: the CLI's error lines, else its last two (an nft failure
# prints the refused script after the error: its tail is `} } );`, virgo
# 2026-11-23). Not CFM's structured log lines that carry an empty error
# (`[firewall] ... status=ok error=""`): "error" matched them, and two of
# them hid the real `dnat cpanel off failed: ...` line (virgo, 2026-11-23).
# RC 124 is cfm_run's timeout, which leaves no error line of its own.
why() {
    e="$(printf '%s\n' "$1" | grep -v 'error=""')"
    w="$(printf '%s\n' "$e" | grep -iE 'error|fail|refus|timed out|denied|busy' | head -2 | tr '\n' ' ')"
    if [ "${2:-}" = 124 ]; then
        # What it printed before the hang is the clue to why it hung.
        printf 'no answer within 60s, stopped by the timeout%s' "${w:+ (before it: $w)}"
        return
    fi
    [ -n "$w" ] || w="$(printf '%s\n' "$e" | tail -2 | tr '\n' ' ')"
    printf '%s' "$w"
}
# cfm_retry ARGS...: `cfm ARGS`, tried again after each of RETRY_DELAYS while
# it fails. Every failure is logged with the CLI's own error: it used to go
# to /dev/null, so a failed `cfm edge on` said nothing about why.
cfm_retry() {
    out="$(cfm_run "$@" 2>&1)" && return 0
    rc=$?
    for d in $RETRY_DELAYS; do
        say "cfm $* failed ($(why "$out" "$rc")); retrying in ${d}s (the cfm daemon may still be starting)"
        sleep "$d"
        out="$(cfm_run "$@" 2>&1)" && return 0
        rc=$?
    done
    say "WARNING: cfm $* still failing after retries: $(why "$out" "$rc")"
    return 1
}

# The cfm daemon restarting in the same yum transaction. cfm's rpm restarts
# it in its %post (before any %posttrans, so before this script, whatever
# order rpm installs the two in), and its old package's %postun asks again:
#   - EL8 (systemd 239): `systemctl try-restart`, right there, also before us;
#   - EL9/EL10: systemd-update-helper marks the unit (Markers=needs-restart)
#     and systemd restarts it at the END of the transaction, after every
#     %posttrans, so after (or during) this script.
# rigel, 2026-11-23 (EL9): that second restart came while `cfm edge panel
# off` ran; the daemon put the panel DNAT back as it started, the off never
# read OFF, and the edge was not restarted.
cfm_pid() { systemctl show cfm.service -p MainPID --value 2>/dev/null; }
# cfm_pending: a restart of the cfm daemon is still to come after this
# transaction (EL9+: the unit carries the needs-restart marker).
cfm_pending() {
    systemctl show cfm.service -p Markers --value 2>/dev/null | grep -qw needs-restart
}
# cfm_age: seconds the cfm daemon has run (a large number when it does not).
cfm_age() {
    pid="$(cfm_pid)"
    case "$pid" in "" | 0) echo 999999; return ;; esac
    a="$(ps -o etimes= -p "$pid" 2>/dev/null | tr -d ' ')"
    echo "${a:-999999}"
}
# settle: wait while the cfm daemon is starting, stopping, or has run less
# than SETTLE seconds (it is setting up the firewall: EnsureBase, the ports
# policy), at most DEFER_MAX. A daemon that is not running (and not about to)
# is not waited for.
settle() {
    i=0
    said=""
    while [ "$i" -lt "$DEFER_MAX" ]; do
        case "$(systemctl is-active cfm.service 2>/dev/null)" in
            activating | deactivating | reloading) w=2 ;;
            active)
                a="$(cfm_age)"
                [ "$a" -lt "$SETTLE" ] 2>/dev/null || return 0
                w=$((SETTLE - a)) ;;
            *) return 0 ;;
        esac
        [ -n "$said" ] || say "the cfm daemon is starting (or started less than ${SETTLE}s ago): waiting for its firewall setup"
        said=1
        sleep "$w"
        i=$((i + w))
    done
    say "WARNING: the cfm daemon did not settle within ${DEFER_MAX}s; going on"
}

# small_read FILE: the start of a regular file, never a symlink, a FIFO or a
# device (the sandboxed master can write /run/cfm-edge, and these reads run
# as root outside the sandbox, in yum's transaction or the unit's start).
# The timeout closes the gap between the check and the open (a FIFO renamed
# in between).
small_read() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    if command -v timeout >/dev/null 2>&1; then timeout 5 head -c 128 -- "$1" 2>/dev/null; else head -c 128 -- "$1" 2>/dev/null; fi
}

# unit_digest: what decides the sandbox of a start now: the unit's file and
# every drop-in, whether systemd has loaded them (a file edited without a
# daemon-reload reads as a change), and systemd's version (one that newly
# honours a directive builds another sandbox from the same text). Nothing on
# any failure, never the digest of an empty answer.
unit_digest() {
    c="$(systemctl cat "$UNIT" 2>/dev/null)"
    r="$(systemctl show "$UNIT" -p NeedDaemonReload --value 2>/dev/null)"
    # The running manager's version, without the distro release: an errata
    # build of the same systemd must not cost every node a restart.
    # Read 2026-12-13: Debian 13 "257.13-1~deb13u1", EL9 "252-79.el9_9.1.alma.1",
    # EL8 "239 (239-82.el8_10.21)": the leading number is the version.
    v="$(systemctl show -p Version --value 2>/dev/null)"
    v="${v%%[!0-9]*}"
    [ -n "$c" ] && [ -n "$r" ] && [ -n "$v" ] || return 1
    printf '%s\n%s\n%s\n' "$v" "$r" "$c" | sha256sum | cut -c1-64
}
# write_record PID DIGEST: "<master pid> <digest>". /run/cfm-edge is writable
# by the sandboxed root master, and this runs as root outside the sandbox:
# a new file (mktemp, O_EXCL) renamed over the record, never a write through
# a path the master could have made a symlink.
write_record() {
    t="$(mktemp "$RUNDIR/.unit.digest.XXXXXX" 2>/dev/null)" || { rm -f "$DIGEST" 2>/dev/null; return 1; }
    if printf '%s %s\n' "$1" "$2" >"$t" && mv -fT "$t" "$DIGEST"; then return 0; fi
    rm -f "$t" "$DIGEST" 2>/dev/null
    return 1
}

# --record-unit: the unit's ExecStartPost (as root, outside the sandbox, its
# failure ignored), on every start. A hot upgrade keeps the old master's
# sandbox, so it is safe only while the unit is the one the edge started
# with; the rpm and the .deb reload systemd before this script runs, so
# NeedDaemonReload alone cannot tell. No record (an edge started by an older
# package, or the record failed): a full restart.
# The record names the master it describes ($MAINPID, which systemd sets for
# ExecStartPost once it has read the pid file), so no clock is compared. A
# start begins with an empty cgroup: no old master, so a .oldbin left by one
# that was killed while it drained (a stop during the drain) is stale.
if [ "${1:-}" = --record-unit ]; then
    [ -d "$RUNDIR" ] || exit 0
    rm -f "$PIDF.oldbin" 2>/dev/null
    mp="${MAINPID:-$(small_read "$PIDF")}"
    case "$mp" in "" | *[!0-9]*) rm -f "$DIGEST" 2>/dev/null; exit 0 ;; esac
    if d="$(unit_digest)"; then write_record "$mp" "$d" || :; else rm -f "$DIGEST" 2>/dev/null; fi
    exit 0
fi

# --stop: the unit's ExecStop (in the sandbox; $MAINPID is systemd's). QUIT
# the master and wait until it has exited; TimeoutStopSec bounds the wait.
# Without it a stop after a hot upgrade kills the edge at once: the new
# master is adopted from the pid file while the old master is still its
# parent, so systemd marks it "not our child" (main_pid_alien) and keeps
# that mark until the next daemon-reload. For an alien main pid systemd
# sends KillSignal and does not wait (systemd 239 to 257, unit_kill_context;
# KillMode=mixed signals the cgroup only at the SIGKILL step), so it goes to
# SIGKILL the same instant and every open request is cut, with no 90 s
# drain (fleet, 2026-12-19: alien on all 8 nodes for 1.5 h after the hot
# upgrade, until the cfm package's daemon-reload). With the wait here the
# master has drained (nginx's master exits after its workers) before
# systemd's own signals, which then find nothing to kill. A master that is
# not ours to signal (no MAINPID, or kill fails) is left to systemd.
# The wait is bounded at STOP_DRAIN_SEC (85 s, wall clock), then TERM
# (nginx's fast stop): systemd gives ExecStop and its own KillSignal step
# TimeoutStopSec EACH, so an unbounded wait would let one long-lived
# connection hold a stop for 180 s instead of the unit's 90 s backstop.
# A pid is signalled only while it is a cfm-edge (/proc/PID/comm, which
# nginx's title rewrite leaves alone): an alien master that died unseen
# leaves a stale $MAINPID, and a pid can be reused (systemd 257 signals
# through a pidfd; a bare pid here must not bring that risk back). A stop
# while the last hot upgrade's old master still drains waits for it too, or
# systemd's SIGKILL would cut its long connections. Both pid files are read
# again each second: the old master is in $PIDF.oldbin while the new one
# runs, and back in $PIDF once the new one has exited (nginx renames it
# back; virgo canary, 2026-12-20: the new master drained first, .oldbin
# vanished, and the old master's long connection was SIGKILLed). Every
# cfm-edge they name gets a QUIT once (a second QUIT to a draining master
# changes nothing) and is waited for.
if [ "${1:-}" = --stop ]; then
    p="${MAINPID:-}"
    case "$p" in "" | 0 | *[!0-9]*) exit 0 ;; esac
    PROC="${CFM_EDGE_PROC:-/proc}"
    NOW="${CFM_EDGE_NOW:-date}"
    ours() { [ "$(cat "$PROC/$1/comm" 2>/dev/null)" = cfm-edge ] && $KILL -0 "$1" 2>/dev/null; }
    # A $MAINPID already gone still reads the pid files: the old master of
    # a hot upgrade may drain on while the new one died on its own.
    w=""
    ours "$p" && $KILL -QUIT "$p" 2>/dev/null && w="$p"
    end=$(( $($NOW +%s) + ${STOP_DRAIN_SEC:-85} ))
    while :; do
        for f in "$PIDF" "$PIDF.oldbin"; do
            # small_read: a FIFO or a symlink planted in the pid dir must not
            # hang the stop past TimeoutStopSec (then SIGKILL, no drain)
            q="$(small_read "$f")"
            case "$q" in "" | *[!0-9]*) continue ;; esac
            case " $w " in *" $q "*) continue ;; esac
            ours "$q" && $KILL -QUIT "$q" 2>/dev/null && w="$w $q"
        done
        n=""
        for q in $w; do ours "$q" && n="$n $q"; done
        w="${n# }"
        [ -n "$w" ] || exit 0
        if [ "$($NOW +%s)" -ge "$end" ]; then
            for q in $w; do $KILL -TERM "$q" 2>/dev/null; done
            exit 0
        fi
        sleep 1
    done
fi

systemctl is-active --quiet "$UNIT" 2>/dev/null || exit 0

if [ -e "$OPTOUT" ]; then
    say "$OPTOUT exists: not restarting; restart cfm-edge yourself (cfm edge off first if it is in the path)"
    exit 0
fi

# cfm's restart is still to come, after this transaction: waiting here would
# wait for something that runs after us. Hand the restart to a transient
# unit, which runs after the transaction, once the daemon has restarted.
if [ "${1:-}" != --deferred ] && cfm_pending; then
    say "the cfm daemon is to be restarted at the end of this yum run: cfm-edge will be restarted after it, in the background (journalctl -t cfm-edge-upgrade)"
    if command -v systemd-run >/dev/null 2>&1 \
        && systemd-run --no-block --quiet --collect --unit "cfm-edge-upgrade-restart-$$" "$0" --deferred >/dev/null 2>&1; then
        exit 0
    fi
    setsid nohup "$0" --deferred >/dev/null 2>&1 </dev/null &
    exit 0
fi

# One run at a time (a deferred run and a second transaction, or a run by
# hand): two would turn the DNAT off and on across each other's restart.
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK"
    if ! flock -w "$DEFER_MAX" 9; then
        say "WARNING: another cfm-edge upgrade restart still holds $LOCK; NOT restarting. Restart cfm-edge out of the path yourself."
        exit 0
    fi
fi
if [ "${1:-}" = --deferred ]; then
    i=0
    while cfm_pending && [ "$i" -lt "$DEFER_MAX" ]; do sleep 5; i=$((i + 5)); done
    if cfm_pending; then
        say "WARNING: the cfm daemon was not restarted within ${DEFER_MAX}s; going on with it as it is"
    fi
fi
settle

systemctl daemon-reload 2>/dev/null || :

# The pid path is the package's (its compiled default, in the unit's
# RuntimeDirectory; /run itself is read-only in the sandbox). A live config
# that still sets its own pid (a cfm without PR #1755, or a hand-written
# one) fails the start with "Read-only file system". Checked before the
# config test, which would fail on it with a less useful message. The regex
# wants a value after "pid", never "=": inline Lua says `pid = ...`.
# -T (like -t) opens the pid file, so its dir must exist. The rpm's %post
# makes it (tmpfiles.d, as every boot does); this covers a run by hand, or a
# %post whose systemd-tmpfiles failed (its errors are not fatal there).
[ -d "$RUNDIR" ] || mkdir -m 0755 "$RUNDIR" 2>/dev/null || :
if "$BIN" -T 2>/dev/null | grep -qE '^[[:space:]]*pid[[:space:]]+[^=[:space:]]'; then
    say "WARNING: the live config sets its own pid; this cfm-edge owns that path (/run/cfm-edge/), and the start would fail. NOT restarting, the running edge keeps serving. Update cfm (its config sets no pid since PR #1755) or drop the pid line, then restart cfm-edge out of the path."
    exit 0
fi

# The config test, inside the new unit's sandbox where systemd-run can apply
# its properties (each one is tried alone first: EL8's systemd refuses some
# transiently that its unit files accept).
config_test() {
    # systemd-run usable at all (a bus, a running systemd)? Then any failure
    # of the sandboxed -t is the config's, never systemd-run's.
    if command -v systemd-run >/dev/null 2>&1 && systemd-run --wait --collect --quiet --pipe /bin/true >/dev/null 2>&1; then
        props="$(mktemp)"
        systemctl cat "$UNIT" 2>/dev/null | grep -E '^(Protect[A-Za-z]*|Private[A-Za-z]*|ReadWritePaths|ReadOnlyPaths|InaccessiblePaths|NoNewPrivileges|CapabilityBoundingSet|RestrictAddressFamilies|RestrictNamespaces|RestrictRealtime|RestrictSUIDSGID|LockPersonality|SystemCall[A-Za-z]*|MemoryDenyWriteExecute|UMask|LimitNOFILE)=' >"$props"
        set --
        while IFS= read -r kv; do
            if systemd-run --wait --collect --quiet --pipe -p "$kv" /bin/true >/dev/null 2>&1; then
                set -- "$@" -p "$kv"
            fi
        done <"$props"
        rm -f "$props"
        # -t opens the pid file (create-or-open): in the unit, RuntimeDirectory
        # makes its dir writable; this transient run has no RuntimeDirectory
        # (one of its own would remove the live pid dir at exit), so it gets
        # the dir as a write path instead.
        if [ -d "$RUNDIR" ]; then set -- "$@" -p "ReadWritePaths=$RUNDIR"; fi
        if out="$(systemd-run --wait --collect --quiet --pipe "$@" "$BIN" -t -q 2>&1)"; then
            # Does the sandbox still keep /run read-only? systemd 252/257 left
            # it rw under ProtectSystem=strict with ProtectKernelTunables= /
            # ProtectControlGroups= until the unit listed ReadOnlyPaths=/run;
            # a later systemd or directive could undo it without failing
            # anything. A missing hardening, not a broken config: warn, and
            # restart all the same.
            # --collect on every run here: a probe is meant to fail, and
            # without it each failed transient unit stays loaded and listed
            # by systemctl --failed until the next boot.
            probe="/run/.cfm-edge-ro-probe-$$"
            if systemd-run --wait --collect --quiet --pipe "$@" /bin/sh -c "touch '$probe'" >/dev/null 2>&1; then
                rm -f "$probe"
                say "WARNING: /run is writable inside cfm-edge's sandbox on this systemd (ReadOnlyPaths=/run does not hold): its master could write a unit into /run/systemd/system. Restarting anyway; report it."
            fi
            return 0
        fi
        printf '%s\n' "$out" | tail -5 | sed 's/^/  /'
        return 1
    fi
    "$BIN" -t -q >/dev/null 2>&1 && return 0
    "$BIN" -t 2>&1 | tail -5 | sed 's/^/  /'
    return 1
}
if ! config_test; then
    say "WARNING: the new cfm-edge refuses the live config (cfm-edge -t, in the unit's sandbox); NOT restarting, the running edge keeps serving. Fix it, then restart it out of the path."
    exit 0
fi

# The edge serves: the unit is active, it listens on $port as cfm-edge, and
# https://127.0.0.1:$port/ answers.
port=9043
healthy() {
    systemctl is-active --quiet "$UNIT" || return 1
    ss -ltnp 2>/dev/null | grep -E ":$port\\b" | grep -q cfm-edge || return 1
    command -v curl >/dev/null 2>&1 || return 0   # no curl: the listen check is all we have
    code="$(curl --noproxy '*' -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://127.0.0.1:$port/" 2>/dev/null)"
    [ -n "$code" ] && [ "$code" != 000 ]
}
wait_healthy() {
    i=0
    while [ "$i" -lt "$WAIT" ]; do
        healthy && return 0
        sleep 1
        i=$((i + 1))
    done
    return 1
}

# --- The hot binary upgrade ------------------------------------------------
# nginx's own: USR2 makes the master rename its pid file to .oldbin and exec
# the new binary, which inherits the listening sockets and writes the pid
# file; QUIT then makes the old master close its sockets at once and drain.
# The DNAT never moves, nothing is refused, and the old workers finish their
# long requests (an account transfer) in the background, outside any stop
# timeout. Measured on ngm-debian (systemd 257), 2026-12-13: 4 upgrades under
# load, 0 of 7057 requests failed, every 200 MB download went through.
#
#   - No WINCH: QUIT right after the new workers run. A HUP that reaches the
#     quitting old master is ignored; one that reaches it before QUIT would
#     start old workers with the new config.
#   - systemd keeps the old master as MainPID until it exits, and HUPs it on
#     `systemctl reload` (lost: it is quitting). A reload right after the QUIT
#     makes systemd read the pid file again (measured: it does, after every
#     successful reload), so the reloads CFM sends during the drain reach the
#     new master. A config written between the USR2 and that point may be
#     missing from the new master: one more reload then. systemd adopts
#     the new master while the old one is its parent, logs "Supervising
#     process ... which is not our child" and keeps it alien until the next
#     daemon-reload; a stop meanwhile drains only thanks to --stop below.
#   - Rollback before the QUIT: QUIT the new master; nginx gives the old one
#     its pid file back. After the QUIT there is none: a new edge that does
#     not serve is restarted out of the path like any other.
#   - The new master keeps the old one's sandbox, limits and environment:
#     only while the unit is the one the edge started with (unit.digest).
new=""
quit_old=""
mark=""
hot_broken=""
# hot_wait_gone PID: wait (at most HOT_WAIT s) until PID has exited.
hot_wait_gone() {
    j=0
    while [ "$j" -lt "$HOT_WAIT" ] && $KILL -0 "$1" 2>/dev/null; do sleep 1; j=$((j + 1)); done
}
# hot_child PID: the pid in the pid file is a new master (a child of PID)
# other than PID itself. Never signals anything else.
hot_child() {
    p="$(small_read "$PIDF")"
    case "$p" in "" | *[!0-9]*) return 1 ;; esac
    [ "$p" != "$1" ] || return 1
    [ "$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')" = "$1" ] || return 1
    echo "$p"
}
# hot_starting PID: a new master that has not written the pid file yet (it
# does once its config, init_by_lua included, has loaded): PID's root child
# while .oldbin exists (nginx renames it back when the new binary exits).
# PID's workers run as the config's user, but a worker just forked is root
# until it drops privileges: the same root child a second later is the new
# master.
hot_starting() {
    [ -e "$PIDF.oldbin" ] || return 1
    p="$(pgrep -u root -P "$1" 2>/dev/null | head -n 1)"
    case "$p" in "" | *[!0-9]*) return 1 ;; esac
    sleep 1
    [ "$(pgrep -u root -P "$1" 2>/dev/null | head -n 1)" = "$p" ] || return 1
    echo "$p"
}
# hot_stop_new PID: stop the new master of PID, whether it wrote the pid file
# or not yet, and wait for it to exit. While .oldbin exists a new binary may
# still be about to fork: look again, at most HOT_WAIT s.
hot_stop_new() {
    k=0
    while :; do
        if n="$(hot_child "$1")" || n="$(hot_starting "$1")"; then
            $KILL -QUIT "$n" 2>/dev/null
            hot_wait_gone "$n"
            return 0
        fi
        [ -e "$PIDF.oldbin" ] && [ "$k" -lt "$HOT_WAIT" ] || return 0
        sleep 1
        k=$((k + 1))
    done
}
hot_interrupted() {
    trap '' TERM INT HUP
    rm -f "$mark"
    if [ -z "$quit_old" ]; then
        say "interrupted during the hot upgrade: stopping the new master, the old one ($old) keeps serving"
        hot_stop_new "$old"
        exit 0
    fi
    # The old master is quitting: the new one serves. Point systemd at it.
    say "interrupted during the hot upgrade, after the old master's QUIT: the new master serves"
    systemctl reload "$UNIT" >/dev/null 2>&1 || :
    exit 0
}
hot_upgrade() {
    if [ -e "$NOHOT" ]; then
        say "$NOHOT exists: no hot upgrade, restarting"
        return 1
    fi
    old="$(small_read "$PIDF")"
    case "$old" in "" | *[!0-9]*) say "no pid in $PIDF: restarting instead of a hot upgrade"; return 1 ;; esac
    main="$(systemctl show "$UNIT" -p MainPID --value 2>/dev/null)"
    if [ "$old" != "$main" ] || ! $KILL -0 "$old" 2>/dev/null; then
        say "the pid file ($old) is not the master systemd follows (${main:-none}): restarting instead of a hot upgrade"
        return 1
    fi
    # A .oldbin whose master is alive: the last upgrade's old workers still
    # drain, and nginx ignores a USR2 meanwhile. A dead one is stale.
    if [ -e "$PIDF.oldbin" ] || [ -L "$PIDF.oldbin" ]; then
        ob="$(small_read "$PIDF.oldbin")"
        case "$ob" in "" | *[!0-9]*) ob="" ;; esac
        if [ -n "$ob" ] && $KILL -0 "$ob" 2>/dev/null; then
            say "the last upgrade's old master ($ob) still drains: restarting instead of a hot upgrade"
            return 1
        fi
        rm -f "$PIDF.oldbin"
        say "removed a stale $PIDF.oldbin (its master is gone)"
    fi
    if [ ! -s "$DIGEST" ]; then
        say "no record of the unit the running cfm-edge started with (it started before this package recorded it): restarting instead of a hot upgrade"
        return 1
    fi
    rec="$(small_read "$DIGEST")"
    if [ "${rec%% *}" != "$old" ]; then
        say "the unit record is not the running master's (${rec%% *}, not $old): restarting instead of a hot upgrade"
        return 1
    fi
    cur="$(unit_digest)" || cur=""
    if [ -z "$cur" ] || [ "$cur" != "${rec#* }" ]; then
        say "the unit changed since cfm-edge started (a new sandbox needs a new process): restarting"
        return 1
    fi
    # The check after the QUIT must mean something: the edge answers it now.
    if ! healthy; then
        say "the running cfm-edge does not answer on 127.0.0.1:$port: restarting instead of a hot upgrade"
        return 1
    fi

    # A second back: file times come from a coarse clock, so a config written
    # in the same tick as the marker would read as not newer.
    mark="$(mktemp)" || return 1
    touch -d "@$(($(date +%s) - 1))" "$mark" 2>/dev/null || :
    trap hot_interrupted TERM INT HUP
    say "hot binary upgrade: the new cfm-edge takes over the listening sockets from master $old; the DNAT stays as it is"
    if ! $KILL -USR2 "$old" 2>/dev/null; then
        trap - TERM INT HUP
        rm -f "$mark"
        say "WARNING: could not signal the master ($old): restarting instead"
        return 1
    fi
    i=0
    while [ "$i" -lt "$HOT_WAIT" ]; do
        if new="$(hot_child "$old")" && [ -e "$PIDF.oldbin" ] && $KILL -0 "$new" 2>/dev/null; then break; fi
        new=""
        sleep 1
        i=$((i + 1))
    done
    if [ -z "$new" ]; then
        # nginx renames .oldbin back when the new binary exits; one still
        # starting (with or without its pid file) is stopped.
        hot_stop_new "$old"
        trap - TERM INT HUP
        rm -f "$mark"
        say "WARNING: the new cfm-edge did not come up within ${HOT_WAIT}s (/var/log/cfm-edge/error.log); the old master still serves. Restarting instead."
        return 1
    fi
    # Its workers must start and stay up (not the cache manager / loader). One
    # takes that title only once it has loaded its certificates and its country
    # and ASN table (ngx_cfm's cold starts, seconds where the disk is slow).
    sleep 2
    i=0
    while :; do
        nw="$(pgrep -c -P "$new" -f 'worker process' 2>/dev/null)"
        case "$nw" in "" | *[!0-9]*) nw=0 ;; esac
        if [ "$nw" -ge 1 ] || [ "$i" -ge 10 ] || ! $KILL -0 "$new" 2>/dev/null; then break; fi
        sleep 1
        i=$((i + 1))
    done
    if [ "$i" -gt 0 ] && [ "$nw" -ge 1 ]; then
        # Just started: one of them must live on, not a next one in its place.
        first="$(pgrep -P "$new" -f 'worker process' 2>/dev/null)"
        sleep 2
        nw=0
        for p in $(pgrep -P "$new" -f 'worker process' 2>/dev/null); do
            case " $(echo $first) " in *" $p "*) nw=$((nw + 1)) ;; esac
        done
    fi
    if ! $KILL -0 "$new" 2>/dev/null || [ "$nw" -lt 1 ]; then
        $KILL -QUIT "$new" 2>/dev/null
        hot_wait_gone "$new"
        trap - TERM INT HUP
        rm -f "$mark"
        say "WARNING: the new cfm-edge master ($new) did not start its workers; stopped it, the old master still serves. Restarting instead."
        return 1
    fi
    # Set first: a signal right after the QUIT must not stop the new master too.
    quit_old=1
    $KILL -QUIT "$old" 2>/dev/null
    systemctl reload "$UNIT" >/dev/null 2>&1 || :
    main="$(systemctl show "$UNIT" -p MainPID --value 2>/dev/null)"
    # Twice the usual wait: the edge answered before the USR2, and a busy one
    # can be slow right after the swap; a restart on a false "does not serve"
    # would cost more than the wait. The price: a new edge that really serves
    # nothing stays in the path up to 2 x WAIT (60 s) before its restart.
    if ! wait_healthy && ! wait_healthy; then
        trap - TERM INT HUP
        rm -f "$mark"
        hot_broken=1
        say "ERROR: the new cfm-edge (master $new) does not serve after the hot upgrade: restarting it"
        return 1
    fi
    if [ "$main" = "$new" ]; then
        # shellcheck disable=SC2086  # CONF_DIRS is a list of directories
        if find $CONF_DIRS -type f -newer "$mark" 2>/dev/null | grep -q .; then
            say "the edge config changed during the upgrade: reloading"
            systemctl reload "$UNIT" >/dev/null 2>&1 || say "WARNING: systemctl reload cfm-edge failed; reload it by hand"
        fi
    else
        say "WARNING: systemd still follows the old master (${main:-none}, not $new): until it exits, a reload of cfm-edge is lost (it reaches the quitting master); reload cfm-edge once the old workers are gone"
    fi
    rm -f "$mark"
    # The new master writes its pid file under the old one's umask(0) (nginx
    # clears it when it daemonizes): 0644 where a start leaves 0640 (UMask=).
    # Never through a symlink: the sandboxed master can write that dir.
    if [ -f "$PIDF" ] && [ ! -L "$PIDF" ]; then chmod o-rwx "$PIDF" 2>/dev/null || :; fi
    # The new master runs the sandbox the record describes: it is now its record.
    write_record "$new" "$cur" || say "WARNING: could not update $DIGEST: the next upgrade restarts instead"
    trap - TERM INT HUP
    say "hot upgrade done: master $new serves; the old workers drain in the background (master $old)"
    return 0
}
if hot_upgrade; then exit 0; fi

# From here on, a refusal to restart leaves the edge as it is. After a hot
# upgrade whose new edge does not serve, that is an edge in the path that
# serves nothing: restart it in place instead (it cannot get worse).
give_up() {
    if [ -n "$hot_broken" ]; then
        say "the hot-upgraded cfm-edge does not serve: restarting it in place"
        systemctl restart "$UNIT" >/dev/null 2>&1 || say "ERROR: systemctl restart cfm-edge failed: see journalctl -u cfm-edge"
    fi
    exit 0
}

# Is cfm-edge in the path? Only CFM knows (cfm edge, cfm >= 2026.11.20).
if ! command -v "$CFM" >/dev/null 2>&1; then
    say "WARNING: no cfm on this node: cannot tell whether the edge is in the path; NOT restarting. Restart cfm-edge yourself."
    give_up
fi
st="$(cfm_run edge 2>&1)"
if printf '%s\n' "$st" | grep -q 'unknown command: edge'; then
    say "WARNING: this cfm has no \`cfm edge\` (older than 2026.11.20): NOT restarting. Restart cfm-edge out of the path yourself (cfm dnat off, restart, cfm dnat on)."
    give_up
fi
web_line="$(printf '%s\n' "$st" | grep -m1 'Web DNAT:')"
panel_line="$(printf '%s\n' "$st" | grep -m1 'Panel DNAT:')"
engine_line="$(printf '%s\n' "$st" | grep -m1 'Engine:')"
# The state word is followed by a space, the end of the line, or ";" when a
# bypass note follows it directly ("Panel DNAT:  OFF; 1 bypass source(s)":
# read as unknown, it stopped orion's upgrade on 2026-11-21, safely).
state_of() { # ON -> 1, OFF -> 0, anything else (UNKNOWN, missing) -> x
    if printf '%s\n' "$1" | grep -qE "^ *$2: +ON( |;|\$)"; then echo 1
    elif printf '%s\n' "$1" | grep -qE "^ *$2: +OFF( |;|\$)"; then echo 0
    else echo x; fi
}
web_on="$(state_of "$web_line" 'Web DNAT')"
panel_on="$(state_of "$panel_line" 'Panel DNAT')"
if [ "$web_on" = x ] || [ "$panel_on" = x ]; then
    say "WARNING: cannot read the DNAT state from \`cfm edge\` (${web_line:-no web line}; ${panel_line:-no panel line}); NOT restarting. Restart cfm-edge out of the path yourself."
    give_up
fi

if [ "$web_on" = 0 ] && [ "$panel_on" = 0 ]; then
    say "DNAT is off (the edge is not in the path): restarting cfm-edge"
    systemctl restart "$UNIT" || say "WARNING: systemctl restart cfm-edge failed (the DNAT is off: the origin serves)"
    exit 0
fi

case "$engine_line" in
    *"Engine:"*" cfm-edge (running)"*) ;;
    *"Engine:"*" (running)"*)
        # The DNAT is another engine's: cfm-edge takes no traffic here. No
        # list of names: CFM dropped Angie and OpenResty (2026-12-13), but an
        # older CFM can still report either, and any other running engine
        # means the same.
        say "the edge in the path is another engine (${engine_line#*Engine: }); restarting cfm-edge without touching the DNAT"
        systemctl restart "$UNIT" || say "WARNING: systemctl restart cfm-edge failed (it is not the edge in the path)"
        exit 0 ;;
    *)
        say "WARNING: cannot tell which engine is in the path (${engine_line:-no engine line}); NOT restarting. Restart cfm-edge out of the path yourself."
        give_up ;;
esac

# What was live, to put it back exactly (the priority matters: an Imunify
# node runs -101, ahead of WebShield, and may not have it in cfm.conf).
web_args=""
if [ "$web_on" = 1 ]; then
    prio="$(printf '%s\n' "$web_line" | sed -n 's/.*priority \(-\{0,1\}[0-9][0-9]*\).*/\1/p')"
    hport="$(printf '%s\n' "$web_line" | sed -n 's/.*tcp\/80 -> :\([0-9][0-9]*\).*/\1/p')"
    sport="$(printf '%s\n' "$web_line" | sed -n 's/.*443 -> :\([0-9][0-9]*\).*/\1/p')"
    if [ -z "$prio" ] || [ -z "$hport" ] || [ -z "$sport" ]; then
        say "WARNING: cannot read the live web DNAT priority/ports ($web_line); NOT restarting. Restart cfm-edge out of the path yourself."
        give_up
    fi
    web_args="--priority $prio --http-port $hport --https-port $sport"
fi
port="${sport:-9043}"

back_in() {
    brc=0
    if [ "$web_on" = 1 ]; then
        # shellcheck disable=SC2086  # web_args is numbers and flags only
        cfm_retry edge on $web_args || { say "WARNING: cfm edge on $web_args failed; run it by hand"; brc=1; }
    fi
    if [ "$panel_on" = 1 ]; then
        cfm_retry edge panel on || { say "WARNING: cfm edge panel on failed; run it by hand"; brc=1; }
    fi
    return "$brc"
}

say "cfm-edge is in the path (web DNAT $web_on, panel DNAT $panel_on): taking it out, restarting, putting it back"
# Off, then read back OFF for both. An off that succeeded but does not read
# OFF (the daemon putting the DNAT back as it starts) is tried again; an off
# that keeps failing was already retried by cfm_retry.
reads_off() {
    [ "$(state_of "$(printf '%s\n' "$st" | grep -m1 'Web DNAT:')" 'Web DNAT')" = 0 ] \
        && [ "$(state_of "$(printf '%s\n' "$st" | grep -m1 'Panel DNAT:')" 'Panel DNAT')" = 0 ]
}
take_out() {
    off_rc=0
    if [ "$web_on" = 1 ]; then cfm_retry edge off || off_rc=1; fi
    if [ "$panel_on" = 1 ]; then cfm_retry edge panel off || off_rc=1; fi
    st="$(cfm_run edge 2>&1)"
}
# From the first off on, a signal (the transient unit stopped, a reboot after
# yum returned) must not leave the edge out of the path: `cfm edge off`
# persists OFF, so nothing else would put it back.
interrupted() {
    trap '' TERM INT HUP
    # Past the restart, an edge that does not serve must not be put back in
    # the path (that would take the sites down): the DNAT stays off, as below.
    if [ -n "${restarting:-}" ] && ! healthy; then
        say "ERROR: interrupted after the restart, and cfm-edge does not serve: the DNAT STAYS OFF (the origin serves, without WAF). Fix the edge, then: cfm edge on${web_args:+ $web_args}"
        exit 0
    fi
    say "interrupted with the DNAT taken out: putting it back"
    back_in
    exit 0
}
trap interrupted TERM INT HUP
take_out
if [ "$off_rc" = 0 ] && ! reads_off; then
    for d in $RETRY_DELAYS; do
        say "the off succeeded but the DNAT does not read OFF ($(printf '%s\n' "$st" | grep -E 'Web DNAT|Panel DNAT' | sed 's/  */ /g' | tr '\n' ';')); again in ${d}s"
        sleep "$d"
        take_out
        { [ "$off_rc" = 0 ] && ! reads_off; } || break
    done
fi
# Restart only on a positive OFF for both: never while it may take traffic.
if [ "$off_rc" != 0 ] || ! reads_off; then
    if back_in; then put="put back as it was"; else put="putting it back FAILED (warnings above)"; fi
    trap - TERM INT HUP
    say "WARNING: the DNAT did not turn off ($(printf '%s\n' "$st" | grep -E 'Web DNAT|Panel DNAT' | sed 's/  */ /g' | tr '\n' ';')); NOT restarting, $put. Restart cfm-edge out of the path yourself."
    give_up
fi

restarting=1
systemctl restart "$UNIT" >/dev/null 2>&1 || :
if ! wait_healthy; then
    if ! systemctl is-active --quiet "$UNIT"; then
        say "WARNING: cfm-edge did not come up after the restart; one more start"
        systemctl start "$UNIT" >/dev/null 2>&1 || :
    fi
    if ! wait_healthy; then
        trap - TERM INT HUP
        say "ERROR: cfm-edge does not serve after the upgrade. The DNAT STAYS OFF: the sites are served by the origin directly, without WAF/challenge. See journalctl -u cfm-edge and /var/log/cfm-edge/error.log, then: systemctl restart cfm-edge && cfm edge on${web_args:+ $web_args}$( [ "$panel_on" = 1 ] && echo ' && cfm edge panel on')"
        exit 0
    fi
fi

back_in
trap - TERM INT HUP
# Put back means read back ON: a DNAT that was on and reads anything else now
# is an edge out of the path (no WAF), which must not end in "restarted".
st="$(cfm_run edge 2>&1)"
now="$(printf '%s\n' "$st" | grep -E 'Web DNAT|Panel DNAT' | sed 's/  */ /g' | tr '\n' ';')"
lost=""
if [ "$web_on" = 1 ] && [ "$(state_of "$(printf '%s\n' "$st" | grep -m1 'Web DNAT:')" 'Web DNAT')" != 1 ]; then
    lost="cfm edge on${web_args:+ $web_args}"
fi
if [ "$panel_on" = 1 ] && [ "$(state_of "$(printf '%s\n' "$st" | grep -m1 'Panel DNAT:')" 'Panel DNAT')" != 1 ]; then
    lost="${lost:+$lost && }cfm edge panel on"
fi
if [ -n "$lost" ]; then
    say "ERROR: cfm-edge restarted, but the DNAT is not back ($now): the sites are served by the origin directly, without WAF/challenge. Run: $lost"
    exit 0
fi
say "restarted; $now"
exit 0
