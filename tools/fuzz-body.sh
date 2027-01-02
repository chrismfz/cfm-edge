#!/usr/bin/env bash
# fuzz-body.sh: libFuzzer + ASan on the cfm_body parser (modules/cfm_body/fuzz).
#
# Built by the pinned, verified Rust toolchain in SOURCES/ (make sources), the
# same one the module ships with, with libfuzzer-sys from fuzz/Cargo.lock
# (--locked: cargo checks every crate's sha256). Nothing here reaches a
# package: the rpm's modules tarball excludes modules/cfm_body/fuzz.
#
#   FUZZ_SECONDS  per target (default 300)
#   FUZZ_JOBS     parallel workers per target (default: nproc, at most 8)
#   FUZZ_TARGETS  default "scan ffi"
#   FUZZ_DIR      another crate's fuzz/ (make fuzz-certs: modules/cfm_certs/fuzz,
#                 FUZZ_TARGETS="dump blob manifest"); the same toolchain and flags
#
# The corpus grows under build/fuzz/corpus (kept between runs, seeded from
# fuzz/seeds); every input in fuzz/regressions runs first. A crash leaves its
# input in build/fuzz/artifacts/<target> and fails the run: reproduce it with
#   build/fuzz/bin/<target> <file>
# and, once fixed, copy the file into fuzz/regressions/ with a test in
# tests/behaviour.rs.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$REPO_DIR/versions.env"
FUZZ_DIR="${FUZZ_DIR:-$REPO_DIR/modules/cfm_body/fuzz}"
OUT="$REPO_DIR/build/fuzz"
SECONDS_PER="${FUZZ_SECONDS:-300}"
n="$(nproc)"; [ "$n" -gt 8 ] && n=8
JOBS="${FUZZ_JOBS:-$n}"
TARGETS="${FUZZ_TARGETS:-scan ffi}"
case "$SECONDS_PER$JOBS" in *[!0-9]*) false ;; esac && [ "$SECONDS_PER" -gt 0 ] && [ "$JOBS" -gt 0 ] \
    || { echo "fuzz-body: FUZZ_SECONDS and FUZZ_JOBS must be positive integers" >&2; exit 2; }
TRIPLE=x86_64-unknown-linux-gnu
TB="$REPO_DIR/SOURCES/rust-${RUST_VERSION}-${TRIPLE}.tar.xz"

die() { echo "fuzz-body: $*" >&2; exit 1; }
[ -f "$TB" ] || die "no $TB: run make sources first (it verifies the toolchain)"
command -v c++ >/dev/null || die "no C++ compiler: libfuzzer-sys builds libFuzzer (g++ / gcc-c++)"

# The toolchain, installed once per version (the spec's own install.sh call).
RUST="$OUT/rust-$RUST_VERSION"
if [ ! -x "$RUST/bin/cargo" ]; then
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    tar -xJf "$TB" -C "$tmp"
    "$tmp/rust-${RUST_VERSION}-${TRIPLE}/install.sh" --prefix="$RUST" \
        --disable-ldconfig --components=rustc,cargo,rust-std-$TRIPLE >/dev/null
fi
export PATH="$RUST/bin:$PATH" CARGO_HOME="$OUT/cargo-home" CARGO_TARGET_DIR="$OUT/target"

# The flags cargo-fuzz passes (sanitizer coverage for libFuzzer, ASan, debug
# assertions on). RUSTC_BOOTSTRAP: -Zsanitizer on the pinned stable rustc.
export RUSTC_BOOTSTRAP=1
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares -Cllvm-args=-sanitizer-coverage-stack-depth \
--cfg fuzzing -Zsanitizer=address -Cdebug-assertions -Ccodegen-units=1"
export ASAN_OPTIONS="detect_odr_violation=0:abort_on_error=1"
cargo build --locked --release --target "$TRIPLE" --manifest-path "$FUZZ_DIR/Cargo.toml" --bins
mkdir -p "$OUT/bin"
for t in $TARGETS; do cp -f "$OUT/target/$TRIPLE/release/$t" "$OUT/bin/$t"; done

fail=0
for t in $TARGETS; do
    corpus="$OUT/corpus/$t" art="$OUT/artifacts/$t"
    mkdir -p "$corpus" "$art"
    # the corpus is what carries over; an old run's findings and logs do not
    rm -f "$art"/crash-* "$art"/leak-* "$art"/timeout-* "$art"/oom-* "$art"/slow-unit-* "$art"/fuzz-*.log
    cp -n "$FUZZ_DIR/seeds/"* "$corpus/" 2>/dev/null || true
    mkdir -p "$FUZZ_DIR/regressions" # (git keeps no empty one: no input ever failed there)
    echo "==> $t: the regressions"
    "$OUT/bin/$t" -runs=0 -artifact_prefix="$art/" "$FUZZ_DIR/regressions" >"$OUT/$t.regressions.log" 2>&1 \
        || { echo "FAIL  $t: a regression input fails again (log: $OUT/$t.regressions.log)" >&2; fail=1; continue; }
    echo "==> $t: ${SECONDS_PER}s x $JOBS workers"
    (cd "$art" && "$OUT/bin/$t" "$corpus" -max_total_time="$SECONDS_PER" -max_len=24576 \
        -jobs="$JOBS" -workers="$JOBS" -artifact_prefix="$art/" >"$OUT/$t.log" 2>&1) || true
    found="$(find "$art" -maxdepth 1 -type f \( -name 'crash-*' -o -name 'leak-*' \
        -o -name 'timeout-*' -o -name 'oom-*' \) -printf '%f ' | head -c 300)"
    # never fails (set -e, pipefail): a worker that crashed has no Done line
    runs="$(find "$art" -maxdepth 1 -name 'fuzz-*.log' -exec cat {} + \
        | awk '/^Done [0-9]+ runs/ {s += $2} END {print s + 0}')"
    if [ -n "$found" ]; then
        echo "FAIL  $t: $found(log: $OUT/$t.log, fuzz-*.log in $art)" >&2
        fail=1
    elif [ "$runs" -eq 0 ]; then
        # a fuzzer that never ran found nothing: that is not a pass
        echo "FAIL  $t: no worker ran (log: $OUT/$t.log, fuzz-*.log in $art)" >&2
        fail=1
    else
        echo "ok    $t: $runs inputs, corpus $(find "$corpus" -type f | wc -l)"
    fi
done
exit "$fail"
