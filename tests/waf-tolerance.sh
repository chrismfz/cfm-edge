# shellcheck shell=bash
# waf-tolerance.sh — may this engine leave out the rules it left out?
# Sourced by cfm-conf.sh; tests/waf-tolerance_test.sh (make lint) pins it.
#
# NATIVE-WAF.md "Compatibility": a rule of CFM's file may be left out only
# when its engine_min is above the engine the load line says. That is decided
# from CFM's file, never from the reason the engine gives: engine 1 names a
# field it does not know before it reads engine_min.

# waf_rules_list <rules file>: "id engine_min" for each rule, and nothing (with
# a non-zero status) for a file that is not read to its end, or whose ids are
# not all there and different. A rule without an engine_min runs on every
# engine: 1. The test images have no python and no jq, so this is a JSON walk
# in awk: strings and nesting are followed, and only the rule objects' own keys
# are read, never a leg's.
waf_rules_list() {
    LC_ALL=C awk '
    { s = s $0 "\n" }
    END {
        n = length(s); d = 0; rules = 0; out = ""; key = ""; want = 0
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "\"") {
                t = ""
                for (i++; i <= n; i++) {
                    c = substr(s, i, 1)
                    if (c == "\\") { t = t c substr(s, ++i, 1); continue }
                    if (c == "\"") break
                    t = t c
                }
                if (i > n) exit 1
                # a string is a key when a colon follows
                j = i + 1
                while (substr(s, j, 1) ~ /[ \t\r\n]/) j++
                if (substr(s, j, 1) == ":") { key = t; i = j; val = 1 } else val = 0
                continue
            }
            if (c == "{" || c == "[") {
                d++; open[d] = c
                if (d == 2 && c == "[" && key == "rules") rules = 1
                if (d == 3 && c == "{" && rules) { id = ""; em = 1 }
                key = ""; continue
            }
            if (c == "}" || c == "]") {
                if (d == 0 || open[d] != (c == "}" ? "{" : "[")) exit 1
                if (d == 3 && c == "}" && rules) {
                    if (id + 0 == 0 || (id + 0) in ids) exit 1
                    ids[id + 0] = 1
                    out = out id " " em "\n"; seen++
                }
                if (d == 2 && rules) rules = 0
                d--; key = ""; continue
            }
            if (d == 3 && rules && (key == "id" || key == "engine_min") && c ~ /[^ \t\r\n,]/) {
                v = ""
                while (i <= n && substr(s, i, 1) ~ /[^] \t\r\n,}]/) v = v substr(s, i++, 1)
                i--
                if (v !~ /^[0-9]+$/) exit 1
                if (key == "id") id = v; else em = v
                key = ""
            }
        }
        if (d != 0 || !seen) exit 1
        printf "%s", out
    }' "$1"
}

# waf_tolerance <rules file> <load line>: says nothing and succeeds when the
# line (what `-t` printed after "cfm_waf_rules <file>:") is right for the file:
# loaded= is the number of its rules with engine_min <= engine= (at least one,
# as in CFM's edgewaf), and none of those is listed as left out. Else it says
# what is wrong and fails. nginx cuts a long line: loaded= stands before the
# list, and an id at the cut (no colon after it) is not read.
waf_tolerance() {
    local file="$1" line="$2" list engine loaded id em want=0 left bad=""
    [ -r "$file" ] || { echo "$file: not read"; return 1; }
    list="$(waf_rules_list "$file")" && [ -n "$list" ] || { echo "$file: not read"; return 1; }
    [[ "$line" =~ (^|\ )engine=([0-9]+)(\ |$) ]] || { echo "no engine= in the load line"; return 1; }
    engine="${BASH_REMATCH[2]}"
    [[ "$line" =~ \ loaded=([0-9]+)(\ |$) ]] || { echo "no loaded= in the load line"; return 1; }
    loaded="${BASH_REMATCH[1]}"
    [[ "$line" =~ \ (error=[^\ ]*) ]] && { echo "${BASH_REMATCH[1]}"; return 1; }
    left=""
    [[ "$line" =~ \ not_loaded=([^\ ]*) ]] && left=",${BASH_REMATCH[1]}"
    while read -r id em; do
        [ "$em" -le "$engine" ] || continue
        want=$((want + 1))
        [[ "$left" != *",$id:"* ]] || bad="$bad rule $id left out (engine_min $em, engine $engine);"
    done <<<"$list"
    [ "$loaded" -gt 0 ] || bad="$bad the engine loaded no rule;"
    [ "$loaded" -eq "$want" ] || bad="$bad loaded=$loaded, the file has $want rules for engine $engine;"
    [ -z "$bad" ] || { echo "${bad# }"; return 1; }
}

# waf_not_run <rules file> <load line> <the workers' kind=waf_request_native lines>: 0 when each
# rule they name behind not_run= is for a later engine than the load line's; else those that are
# not, and 1.
waf_not_run() {
    local engine list id
    engine="$(sed -n 's/.* engine=\([0-9]*\) .*/\1/p' <<<"$2")"
    list="$(waf_rules_list "$1")" && [ -n "$engine" ] || { echo "the rules file or the load line cannot be read"; return 1; }
    local wrong=""
    for id in $(grep -o 'not_run=[0-9,]*' <<<"$3" | cut -d= -f2 | tr ',' '\n' | sort -un); do
        awk -v id="$id" -v e="$engine" '$1 == id && $2 > e { f = 1 } END { exit !f }' <<<"$list" || wrong="$wrong $id"
    done
    [ -z "$wrong" ] || { echo "$wrong"; return 1; }
}
