#!/bin/sh
# The C files of tcpdump's printing path (its libnetdissect), one per line: every C file of upstream/ but tcpdump's
# main and its tools. « sources.sh <root> [<C file to leave out>] »: a unit's build leaves out its dissector's file.
set -eu
root="$1" leave="${2:-}"
for f in "$root"/upstream/*.c; do
    name=$(basename "$f")
    case "$name" in
        tcpdump.c|bpf_dump.c|fptype.c|instrument-functions.c) continue ;;
    esac
    [ "$name" != "$leave" ] || continue
    printf '%s\n' "$f"
done
