#!/bin/sh
# Searches packets that reach what no packet of the judge reaches in upstream's C (bee/search/search.c), for the units
# given, or for all, and writes them, those of harness/corpus/found.bin among them: one file a unit in <out>/found/, and
# <out>/found.bin, every unit's together (a unit not given keeps what <out>/found/ holds of it: give all before you copy
# it to harness/corpus/). In a container of the judge's image, without network, the project mounted read-only:
#   docker run --rm --init --network none --cpus 6 --memory 5g --user "$(id -u):$(id -g)" -v "$PWD:/src:ro" \
#     -v <out>:/out --entrypoint sh <the judge's image> /src/bee/search/make.sh /src /out <seconds a unit> [unit...]
# The pools (<out>/pool/) are kept: a second run goes on from them. A unit's packets are written again whole. What is
# built is kept too, until a file it is built from changes.
set -eu
LC_ALL=C
export LC_ALL
src="$1" out="$2" seconds="$3"
shift 3
[ $# -gt 0 ] || set -- $(grep -v '^#' "$src/harness/units.txt" | awk 'NF == 4 { print $1 }')
jobs=$(nproc)
[ "$jobs" -le 6 ] || jobs=6
work="$out/work"
mkdir -p "$work/obj" "$out/pool" "$out/found" "$out/bin" "$out/ref"
include="-DHAVE_CONFIG_H -I$src/harness/c -I$src/upstream -I$src/libpcap"
built=$(cd "$src" && find upstream libpcap harness bee/reference bee/search -type f -print0 | sort -z | xargs -0 cksum | cksum)
if [ "$built" != "$(cat "$out/ref/built" 2> /dev/null)" ]; then
    rm -f "$out/ref/built" "$work"/obj/*.o
    mkdir -p "$work/reference"
    BEE_SRC="$src" BEE_OUT="$work/reference" sh "$src/bee/reference/build-reference"
    "$work/reference/generate" --reach-table > "$work/reach.txt"
    sh "$src/bee/reference/sources.sh" "$src" > "$work/list"
    echo "$src/harness/c/pcap_stubs.c" >> "$work/list"
    export include work
    # shellcheck disable=SC2016
    xargs -P "$jobs" -n 1 sh -c 'cc -O1 -g -std=gnu99 -w $include -c "$1" -o "$work/obj/$(basename "$1" .c).o"' sh < "$work/list"
    cc -O1 -g -std=gnu99 -w -U_FORTIFY_SOURCE $include -Dprintf=search_reached -c "$src/harness/c/reach.c" -o "$work/obj/reach.o"
    cc -O2 -g -std=gnu99 -Wall -Wno-unused-function $include -DBEE_REFERENCE -c "$src/bee/search/search.c" -o "$work/search.o"
    cat > "$work/data.S" <<X
	.section .rodata
	.balign 16
	.globl bee_corpus, bee_corpus_end, bee_reach, bee_reach_end, bee_found, bee_found_end
bee_corpus:
	.incbin "$src/harness/corpus/tests.bin"
bee_corpus_end:
bee_found:
	.incbin "$src/harness/corpus/found.bin"
bee_found_end:
bee_reach:
	.incbin "$work/reach.txt"
bee_reach_end:
	.byte 0
	.section .note.GNU-stack,"",@progbits
X
    cc -c "$work/data.S" -o "$work/data.o"
    mv "$work/reference/reference" "$out/ref/reference"
    echo "$built" > "$out/ref/built"
fi
wraps=$(grep -v '^#' "$src/harness/units.txt" | awk 'NF == 4 { printf " -Wl,--wrap=%s", $3 }')
for name in tok2str bittok2str bittok2str_nosep tok2strary_internal uint2tokary_internal; do wraps="$wraps -Wl,--wrap=$name"; done
export src out seconds include wraps work
# shellcheck disable=SC2016
printf '%s\n' "$@" | xargs -P "$jobs" -n 1 sh -c '
    set -eu
    file=$(awk -v u="$1" "\$1 == u { print \$2 }" "$src/harness/units.txt")
    base=$(basename "$file" .c)
    # Part of what the unit prints is in another file of upstream, which the unit writes again: covered too
    # (txtproto_print; p_ntp_time; fqdn_print; decode_prefix4 and 6, bgp_vpn_rd_print).
    case "$1" in
        whois|http) more=util-print ;;
        ntp) more=ntp ;;
        dhcp6) more=print-domain ;;
        hncp) more="print-domain print-bgp" ;;
        ldp) more=print-bgp ;;
        lspping) more="ntp print-bgp" ;;
        *) more= ;;
    esac
    covered="" objects=$(ls "$work"/obj/*.o)
    for c in $base $more; do
        cc -O0 -g -std=gnu99 -w $include -fsanitize-coverage=trace-pc,trace-cmp -c "$src/upstream/$c.c" -o "$work/$1.$c.cov.o"
        covered="$covered $work/$1.$c.cov.o"
        objects=$(printf "%s\n" "$objects" | grep -v "/$c\.o$")
    done
    cc -no-pie -o "$out/bin/$1" "$work/search.o" "$work/data.o" $covered $objects $wraps
    [ "$seconds" -eq 0 ] || "$out/bin/$1" "$1" "$seconds" "$out/pool/$1" > "$out/pool/$1.log" 2>&1 || cat "$out/pool/$1.log"
    BEE_ROOT="$out" "$out/bin/$1" --pick "$1" "$out/pool/$1" "$out/found/$1"
' sh
# Every unit's together, in units.txt's order.
last="$1"
set --
for unit in $(grep -v '^#' "$src/harness/units.txt" | awk 'NF == 4 { print $1 }'); do
    [ ! -f "$out/found/$unit" ] || set -- "$@" "$out/found/$unit"
done
"$out/bin/$last" --join "$out/found.bin" "$@"
