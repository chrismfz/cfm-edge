#!/bin/bash
# test-images.sh — smoke + cfm-conf of the built packages on every image, and
# the Test::Nginx suite, side by side (make test-all).
#
#   tools/test-images.sh <8|deb|test-nginx>=<image>...
#
# 8=<image>: the rpm of dist/el8 (built once, on the oldest EL, and tested on
# each); deb=<image>: its .deb; test-nginx=<image>: the suite (tests/t) on the
# .deb there, given last (it waits for the others on a host with less than 16
# CPUs). TEST_IMAGES_JOBS= images at a time. Each run's
# output goes to build/test-logs/<image>.log: a pass prints one line and what
# the tests said they did not try (their notes), a failure its whole log at
# the end.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ $# -gt 0 ] || { echo "usage: $0 <8|deb|test-nginx>=<image>..." >&2; exit 2; }
# 2 per CPU: 4 images at once are a load of about 2, most of it waiting
JOBS="${TEST_IMAGES_JOBS:-$(( $(nproc) * 2 ))}"
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL  TEST_IMAGES_JOBS=$JOBS is not a number from 1" >&2; exit 1; }
LOGS=build/test-logs
rm -rf "$LOGS"
mkdir -p "$LOGS"

run_image() {   # run_image <8|deb|test-nginx> <image> <log, without .log>: its exit code goes to <log>.rc
    local rc=0 t0=$SECONDS pid ok what="smoke + cfm-conf" of=checks
    local run=("$1" smoke cfm-conf) said=("SMOKE OK" "CFM CONF OK" "PANEL CONF OK")
    if [ "$1" = test-nginx ]; then what="Test::Nginx"; of=cases; run=(deb test-nginx); said=("TEST NGINX OK"); fi
    IMAGE="$2" tools/container-build.sh "${run[@]}" >"$3.log" 2>&1 </dev/null &
    pid=$!
    # shellcheck disable=SC2064  # this run's pid, now
    trap "kill $pid 2>/dev/null; wait $pid; exit 130" TERM
    wait "$pid" || rc=$?
    # each test said so itself, or it is no pass
    for ok in "${said[@]}"; do grep -q "^$ok" "$3.log" || rc=1; done
    echo "$rc" >"$3.rc"
    if [ "$rc" = 0 ]; then
        echo "  ok    $2: $what, $(grep -c '^  ok ' "$3.log") $of ($((SECONDS - t0)) s)"
        grep -iE '^ *(note|skip)' "$3.log" | sed 's/^ */          /' || true
    else
        echo "  FAIL  $2: $what ($((SECONDS - t0)) s), printed below"
    fi
}

# Interrupted: end the runs, which take their containers with them.
# shellcheck disable=SC2046  # one word per job
trap 'kill $(jobs -rp) 2>/dev/null; wait; exit 130' INT TERM

logs=()
for a in "$@"; do
    image="${a#*=}"
    log="$LOGS/$(tr -c 'A-Za-z0-9.\n' - <<<"${image##*/}")"
    [ "${a%%=*}" != test-nginx ] || log="$LOGS/test-nginx"
    # Test::Nginx beside the images only where there is CPU to spare: on 4 CPUs
    # a case that needs 1 s of it did not get it in 15 (2027-01-01).
    [ "${a%%=*}" != test-nginx ] || [ "$(nproc)" -ge 16 ] || wait
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
    run_image "${a%%=*}" "$image" "$log" &
    logs+=("$log")
done
wait

rc=0
for log in "${logs[@]}"; do
    [ "$(cat "$log.rc" 2>/dev/null)" = 0 ] && continue
    rc=1
    echo "---- $log.log" >&2
    cat "$log.log" >&2 || true
done
[ "$rc" = 0 ] && echo "TEST IMAGES OK: ${#logs[@]} runs in $SECONDS s ($JOBS at a time; logs in $LOGS)"
exit "$rc"
