# shellcheck shell=bash
# asan.sh: the ASan build's report net, shared by tests/test-nginx.sh and
# tests/cfm-conf.sh (sourced, bash). CFM_EDGE_ASAN=1 builds nginx without its
# pool (patches/nginx/0005-no-pool.patch, "(no pool)" in -V) under
# AddressSanitizer; any report fails the run, as a crash does.
#
#   asan_setup <binary> <work dir>   before the first start: exits on a
#                                    binary that does not match CFM_EDGE_ASAN
#   asan_check                       after the last stop: prints the reports
#                                    and returns 1 if there is any
#
# Reports go to files, one per process (workers inherit the options: fork, no
# exec). Leaks are not checked: nginx frees its cycle at exit only in part, on
# purpose. Commas: Test::Nginx rewrites log_path per case and splits on them.
ASAN_DIR=""
asan_setup() {
    # not `-V | grep -q`: grep leaves at the first line, -V dies of SIGPIPE, and
    # pipefail then says "no" (1 run in 3, measured 2026-12-22)
    if grep -q '(no pool)' <<<"$("$1" -V 2>&1)"; then
        [ "${CFM_EDGE_ASAN:-0}" = 1 ] || { echo "FAIL  a no-pool binary without CFM_EDGE_ASAN=1" >&2; exit 1; }
        ASAN_DIR="$2/asan"
        mkdir -m 1777 "$ASAN_DIR"
        export ASAN_OPTIONS="abort_on_error=1,detect_leaks=0,log_path=$ASAN_DIR/asan"
    elif [ "${CFM_EDGE_ASAN:-0}" = 1 ]; then
        echo "FAIL  CFM_EDGE_ASAN=1 but the binary is not the no-pool ASan build" >&2; exit 1
    fi
}
asan_check() {
    [ -n "$ASAN_DIR" ] || return 0
    if compgen -G "$ASAN_DIR/asan*" >/dev/null; then
        local f
        for f in "$ASAN_DIR"/asan*; do echo "FAIL  ASan report $(basename "$f"):" >&2; cat "$f" >&2; done
        return 1
    fi
    echo "  ok    ASan: no report"
}
