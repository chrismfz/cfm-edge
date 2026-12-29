#!/bin/bash
# waf-tolerance_test.sh — tests/waf-tolerance.sh on lines a real engine 1
# printed and on files that must not be misread (make lint). cfm-conf.sh asks
# the same of the binary itself.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=tests/waf-tolerance.sh
. ./waf-tolerance.sh
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0; n=0
bad() { echo "FAIL: $*" >&2; fail=1; }

rules() { printf '{"version": 1, "engine_min": 1, "window": 32768, "rules": [\n%s\n]}\n' "$1" >"$T/f"; }
r416='{"id": 416, "name": "a", "rev": 2, "engine_min": 1, "where": [{"t": "raw_head"}], "match": [{"op": "check", "v": "php_file_start"}]}'
r402='{"id": 402, "description": "\"id\": 7, }] \\", "engine_min": 2, "legs": [{"tag": "X", "id": 9, "engine_min": 1, "where": [{"t": "raw"}]}]}'
head1='engine=1 sha256=ab set=ab window=32768'
unknown='rule%3A%20unknown%20field%20legs'

ok() {   # ok <what> <line>
    local out; n=$((n + 1)); out="$(waf_tolerance "$T/f" "$2")" || bad "$1: refused: $out"
    [ -z "$out" ] || bad "$1: said: $out"
}
no() {   # no <what> <line> <what it must say>
    local out; n=$((n + 1))
    if out="$(waf_tolerance "$T/f" "$2")"; then bad "$1: accepted"; elif [[ "$out" != *"$3"* ]]; then bad "$1: said: $out"; fi
}
list() { # list <what> <expected, or - for unreadable>
    local out; n=$((n + 1)); out="$(waf_rules_list "$T/f")" || out=-
    [ "$out" = "$2" ] || bad "$1: read as: $out"
}

rules "$r416,
$r402"
list "two rules, a leg's keys and a string's quotes ignored" $'416 1\n402 2'
ok "a newer rule left out, whatever the reason said" "$head1 loaded=1 not_loaded=402:$unknown"
ok "... or not said (the line was cut)" "$head1 loaded=1 not_loaded="
ok "... by a later engine that says why" "$head1 loaded=1 not_loaded=402:engine_min%202%3A%20this%20engine%20is%201"
no "a newer rule counted as loaded" "$head1 loaded=2" "loaded=2, the file has 1"
no "416 wrongly left out" "$head1 loaded=0 not_loaded=416:x,402:$unknown" "rule 416 left out"
no "416 left out, its entry cut away" "$head1 loaded=0 not_loaded=402:$unknown" "loaded=0, the file has 1"
no "416 listed, the count right by chance" "$head1 loaded=1 not_loaded=416:x" "rule 416 left out"
no "engine 2 must load both" "engine=2 sha256=ab loaded=1 not_loaded=402:$unknown" "rule 402 left out"
ok "engine 2 loads both" "engine=2 sha256=ab loaded=2"
ok "engine 10 is above 2" "engine=10 sha256=ab loaded=2"
no "the whole file refused" "$head1 loaded=0 error=not%20JSON" "error=not%20JSON"
no "no load line" "" "no engine="
no "a line without a count" "$head1" "no loaded="

rules "$r402"
no "no rule for this engine at all" "$head1 loaded=0 not_loaded=402:$unknown" "loaded no rule"

# a cut list: the id at the cut has no colon, and 41 is not 416
rules "$r416,
{\"id\": 41, \"engine_min\": 2, \"legs\": []}"
ok "an id at the cut is not read" "$head1 loaded=1 not_loaded=41:$unknown,416"
rules '{"id": 416}'
list "no engine_min: every engine runs it" "416 1"
rules '{"engine_min": 2, "id": 416 },{"legs":[],"id":3,"engine_min":2}'
list "keys in any order" $'416 2\n3 2'

rules '{"name": "no id"}'; list "a rule without an id" -
rules '{"id": "416"}'; n1="$(waf_rules_list "$T/f" || echo -)"; [ "$n1" = - ] || bad "an id in quotes: read as: $n1"
rules "$r416,$r416"; list "an id twice" -
rules '{"id": 0, "engine_min": 2}'; list "id 0" -
rules ''; list "no rules" -
printf '{"version": 1}' >"$T/f"; list "no rules key" -
printf '{"rules": [{"id": 1}' >"$T/f"; list "a file cut short" -
: >"$T/f"; list "an empty file" -
rm "$T/f"; no "no file" "$head1 loaded=1" "not read"

# what the workers say they do not run (waf_not_run)
rules '{"id": 416}, {"id": 501, "engine_min": 2}, {"id": 614, "engine_min": 3}'
runs() { # <what> <engine> <a worker's not_run=> <the ids that are wrong>
    n=$((n + 1)); local got; got="$(waf_not_run "$T/f" "x engine=$2 sha256=ab loaded=2" "kind=waf_request_native rules=1 not_run=$3" || true)"
    [ "$got" = "${4:+ $4}" ] || bad "$1: '$got'"
}
runs "all of them run" 2 - ""
runs "one for a later engine" 2 614 ""
runs "one for this engine" 2 501,614 501
runs "one the file does not have" 2 7,614 7
runs "engine 10 is above 3" 10 614 614
runs "two workers" 1 "501
kind=waf_request_native rules=1 not_run=416" 416
n=$((n + 1)); waf_not_run "$T/f" "" "not_run=-" >/dev/null && bad "no load line: accepted"

[ "$fail" = 0 ] || exit 1
echo "waf-tolerance: OK ($n cases)"
