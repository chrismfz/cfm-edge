#!/bin/bash
# container-build_test.sh: what tools/container-build.sh asks of the container
# engine (make lint), with a stand-in for it: when the builder image is made
# again and when not, which images it removes, and that a test that fails,
# side by side with others or alone, fails the run.
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
rc=0
is() { if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1: '$2', not '$3'"; rc=1; fi; }

mkdir -p "$W/repo/tools" "$W/repo/packaging" "$W/repo/dist/el8" "$W/repo/dist/deb" "$W/bin" "$W/images" "$W/cfm/configs"
cp "$SRC/tools/container-build.sh" "$W/repo/tools/"
cp -r "$SRC/packaging/rpm" "$W/repo/packaging/"
cp "$SRC/versions.env" "$W/repo/"
: >"$W/cfm/configs/cfm-edge.conf"

# The engine: an image is a file in $W/images; every `run` is a line in $W/runs.
cat >"$W/bin/engine" <<'F'
#!/bin/bash
f() { tr '/:' '__' <<<"$1"; }
case "$1 $2" in
"image inspect")
    img="${*: -1}"
    [ -f "$W/images/$(f "$img")" ] || [ -e "$W/meanwhile" ] || exit 1
    case "$*" in *--format*) cat "$W/images/$(f "$img")" ;; esac ;;
"images --format") cat "$W"/images/localhost* 2>/dev/null ;;
*)  case "$1" in
    run) echo "$*" | tr '\n' ' ' >>"$W/runs"; echo >>"$W/runs"
         case "$*" in
         *"${FAIL:-nothing}"*) exit 1 ;;
         *"${HANG:-nothing}"*) echo "  ok    the check before"; : >"$W/hangs"; exec sleep 30 ;;
         *install-rust.sh*) [ -z "${MEANWHILE:-}" ] || : >"$W/meanwhile" ;;
         *"make rpm"*) for a; do case "$a" in *:/out*) : >"${a%%:*}/cfm-edge-1-1.x86_64.rpm" ;; esac; done ;;
         *tests/*) echo "ran ${*: -2:1} ${*: -1}" ;;
         esac ;;
    commit) [ -z "${3:-}" ] && echo sha256:installed || echo "$3" >"$W/images/$(f "$3")" ;;
    rmi) rm -f "$W/images/$(f "${*: -1}")" ;;
    rm|kill) ;;
    *) echo "the stand-in knows no $*" >&2; exit 9 ;;
    esac ;;
esac
F
cat >"$W/bin/date" <<'F'
#!/bin/bash
[ "$*" = "-u +%Gw%V" ] && echo "$WEEK" || exec /bin/date "$@"
F
chmod +x "$W/bin/"*
export W WEEK=2027w01 ENGINE="$W/bin/engine" PATH="$W/bin:$PATH" CFM_DIR="$W/cfm"
unset EDGE_CA EDGE_BUILDER EDGE_NOFILE CFM_EDGE_ASAN IMAGE
base="$W/images/quay.io_almalinuxorg_almalinux_8"
echo sha256:base1 >"$base"

build() { : >"$W/runs"; "$W/repo/tools/container-build.sh" 8 build >"$W/log" 2>&1 || echo failed; }
made() { grep -c install-rust.sh "$W/runs" || true; }      # builder images made by the last build
used() { grep -c 'localhost/cfm-edge-builder:el8.*make rpm' "$W/runs" || true; }
images() { find "$W/images" -name 'localhost*' | wc -l; }

export BUILD_STAMP=20270101.000000
is "the first build: no failure"              "$(build)" ""
is "the first build makes the image"          "$(made) $(used) $(images)" "1 1 1"
is "the image does not keep the build's stamp" "$(grep install-rust.sh "$W/runs" | grep -c BUILD_STAMP)" 0
is "the toolchain's sha256 is checked first"   "$(tr '\n' ' ' <"$W/runs" | grep -c 'sha256sum -c.*install-rust.sh')" 1
is "the build itself has its stamp"           "$(grep 'make rpm' "$W/runs" | grep -c BUILD_STAMP)" 1
build; is "the second one uses it"            "$(made) $(used)" "0 1"
CFM_EDGE_ASAN=1 build; is "ASan: another image" "$(made) $(used) $(images)" "1 1 2"
sed -i 's/^BuildRequires:  xz$/&\nBuildRequires:  cmake/' "$W/repo/packaging/rpm/cfm-edge.spec"
build; is "another BuildRequires: made again"  "$(made) $(used)" "1 1"
echo '# another' >>"$W/repo/packaging/rpm/install-rust.sh"
build; is "another install-rust.sh: made again" "$(made) $(used)" "1 1"
sed -i 's/^RUST_SHA256=.*/RUST_SHA256=00/' "$W/repo/versions.env"
build; is "another toolchain: made again"      "$(made) $(used)" "1 1"
echo sha256:base2 >"$base"
build; is "another base image: made again"     "$(made) $(used)" "1 1"
echo localhost/ngm-php-builder:el9 >"$W/images/localhost_ngm-php-builder_el9"
WEEK=2027w02 build; is "another week: made again, the earlier weeks' are gone, nobody else's" \
    "$(made) $(used) $(images)" "1 1 2"
rm -f "$W/images/localhost_cfm"*
MEANWHILE=1 build; is "another build made it meanwhile: not a second one" "$(made) $(used) $(images)" "1 1 1"
rm -f "$W/meanwhile"
EDGE_BUILDER=0 build; is "EDGE_BUILDER=0: no image" "$(made) $(used) $(grep -c 'rpmspec.*make rpm' "$W/runs")" "0 0 1"
rm -f "$W/images/localhost_cfm"*
is "the image could not be made: the build fails" "$(FAIL=install-rust.sh build)" failed
is "  and leaves neither an image nor an older rpm" "$(images) $(find "$W/repo/dist/el8" -name '*.rpm' | wc -l)" "1 0"

: >"$W/repo/dist/el8/cfm-edge-1-1.x86_64.rpm"
run() { "$W/repo/tools/container-build.sh" 8 smoke cfm-conf 2>/dev/null; echo "rc=$?"; }
is "the three tests run, and are told in order" "$(run | tr '\n' ' ')" \
    "ran bash /src/tests/smoke.sh ran /src/tests/cfm-conf.sh /cfm ran /src/tests/panel-conf.sh /cfm rc=0 "
is "a test asked for twice runs once" \
    "$("$W/repo/tools/container-build.sh" 8 cfm-conf panel-conf 2>/dev/null | grep -c panel-conf)" 1
for t in smoke cfm-conf panel-conf; do
    is "$t fails: so does the run"             "$(FAIL="tests/$t.sh" run | tail -1)" rc=1
done
is "a name for each container"                 "$(: >"$W/runs"; run >/dev/null; grep -o -- '--name [^ ]*' "$W/runs" | sort -u | wc -l)" 4
is "no network for a test"                     "$(grep 'tests/' "$W/runs" | grep -vc -- '--network none')" 0

: >"$W/repo/dist/deb/cfm-edge_1_amd64.deb"
echo sha256:deb13 >"$W/images/mirror.gcr.io_library_debian_13"
alone() { "$W/repo/tools/container-build.sh" deb test-nginx 2>/dev/null; echo "rc=$?"; }
is "a test alone runs"                         "$(alone | tr '\n' ' ')" "ran bash /src/tests/test-nginx.sh rc=0 "
is "a test alone fails: so does the run"       "$(FAIL=tests/test-nginx.sh alone | tail -1)" rc=1

# Ended while a test hangs: the log says what there was of it.
HANG=tests/cfm-conf.sh "$W/repo/tools/container-build.sh" 8 smoke cfm-conf >"$W/log" 2>&1 &
pid=$!
for _ in $(seq 100); do [ -e "$W/hangs" ] && break; sleep 0.1; done
kill -TERM "$pid"
wait "$pid" && end=0 || end=$?
is "ended in a hanging test: its output is not lost" "$end $(grep -c 'the check before' "$W/log")" "130 1"
[ "$rc" = 0 ] && echo "container-build: OK"
exit "$rc"
