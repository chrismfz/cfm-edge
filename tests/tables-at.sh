# shellcheck shell=bash
# Sourced by cfm-conf.sh and panel-conf.sh: edge tables that were written just now, as a node's are (an old file says nothing of addresses).

# tab_at SECONDS FILE: $tab_file, as if written then. The 8 bytes at 32, and the checksum at 40 over the file with its own 32 bytes zero
tab_at() {
    local le
    le="$(printf '%016x' "$1" | sed -E 's/(..)(..)(..)(..)(..)(..)(..)(..)/\\x\8\\x\7\\x\6\\x\5\\x\4\\x\3\\x\2\\x\1/')"
    # shellcheck disable=SC2059,SC2154  # the escapes are the point; tab_file is the caller's
    { head -c 32 "$tab_file"; printf "$le"; head -c 32 /dev/zero; tail -c +73 "$tab_file"; } >"$2.new"
    { head -c 40 "$2.new"; openssl dgst -sha256 -binary "$2.new"; tail -c +73 "$2.new"; } >"$2.tmp"
    rm -f "$2.new"; chmod 0644 "$2.tmp"; mv "$2.tmp" "$2"
}
