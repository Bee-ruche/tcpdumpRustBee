#!/bin/sh
# Writes, from harness/units.txt, each unit's glue (harness/glue/<unit>.rs), its blank (harness/blank/<unit>.rs) and
# the reference's reach wrappers (harness/c/reach.c). Run from the clone's root, inside the sandbox; the files it
# writes are committed, and the check on each pull request writes them again and compares.
#   sh bee/units/make-glue.sh [<root>]
set -eu
root="${1:-.}"
units="$root/harness/units.txt"
mkdir -p "$root/harness/glue" "$root/harness/blank"
reach="$root/harness/c/reach.c"
cat > "$reach" <<'EOF'
/*
 * The reference's reach (written by bee/units/make-glue.sh from harness/units.txt: do not edit). In the reference's
 * build alone, each unit's C function is linked through a wrapper (ld's --wrap): under « driver --reach » it prints
 * which packet of the case reached which unit, where in the packet the unit's bytes start, and the length argument
 * the unit was given (-1 for a function that takes none). The generator of
 * cases (harness/c/generate.c) takes, for a unit, the upstream tests whose packets reach it, and mutates the bytes
 * from there on. The wrapper then calls the C function itself: the reference prints exactly what tcpdump prints.
 */
#include <config.h>

#include <stdio.h>

#include "netdissect-stdinc.h"
#include "netdissect.h"

int bee_reach_packet, bee_reach_report;

static void reached(const char *unit, const netdissect_options *ndo, const u_char *bp, long length)
{
    long offset = -1;
    if (ndo->ndo_packetp != NULL && bp >= ndo->ndo_packetp && bp <= ndo->ndo_snapend)
        offset = (long)(bp - ndo->ndo_packetp);
    if (bee_reach_report)
        printf("%d %s %ld %ld\n", bee_reach_packet, unit, offset, length);
}
EOF
grep -v '^#' "$units" | while read -r unit file symbol kind; do
    [ -n "$unit" ] || continue
    case "$kind" in
        bp) cparams="netdissect_options *ndo, const u_char *bp"; cargs="ndo, bp"
            rparams="ndo: *mut nd::Options, bp: *const u8"; rargs=""; clen="-1"
            rsig="pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()>"; blankuse="(nd, p)" ;;
        bp_len) cparams="netdissect_options *ndo, const u_char *bp, u_int length"; cargs="ndo, bp, length"
            rparams="ndo: *mut nd::Options, bp: *const u8, length: u32"; rargs=", length"; clen="(long)length"
            rsig="pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()>"; blankuse="(nd, p, length)" ;;
        bp_len_ttl) cparams="netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl"; cargs="ndo, bp, length, ttl"
            rparams="ndo: *mut nd::Options, bp: *const u8, length: u32, ttl: u32"; rargs=", length, ttl"; clen="(long)length"
            rsig="pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32, ttl: u32) -> R<()>"; blankuse="(nd, p, length, ttl)" ;;
        *) echo "make-glue: unknown kind $kind for $unit" >&2; exit 1 ;;
    esac
    cat >> "$reach" <<EOF

void __real_$symbol($cparams);
void __wrap_$symbol($cparams)
{
    reached("$unit", ndo, bp, $clen);
    __real_$symbol($cargs);
}
EOF
    cat > "$root/harness/glue/$unit.rs" <<EOF
// The glue of the unit $unit (written by bee/units/make-glue.sh from harness/units.txt: do not edit). tcpdump's C
// calls $symbol(), the one external function of upstream/$file; here the unit's Rust answers that call. The
// protocol's name is set as the C function sets it on entry; a Trunc from the unit goes back to tcpdump only once
// the unit's Rust has returned.
#[no_mangle]
pub unsafe extern "C" fn $symbol($rparams) {
    let (mut nd, p) = nd::enter(ndo, bp, b"$unit\\0");
    if unit::print(&mut nd, &p$rargs).is_err() {
        nd::truncated(ndo)
    }
}
EOF
    cat > "$root/harness/blank/$unit.rs" <<EOF
//! The blank of the unit $unit (written by bee/units/make-glue.sh from harness/units.txt: do not edit): what stands
//! in port/$unit.rs's place when the judge tries the project's own build and driver (its control). It builds, and
//! panics if it is ever called.
use nd::{Nd, Packet, R};

$rsig {
    let _ = $blankuse;
    panic!("the blank unit prints nothing")
}
EOF
done
