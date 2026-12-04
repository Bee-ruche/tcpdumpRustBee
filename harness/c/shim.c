/*
 * What the Rust side (harness/rust/nd.rs) reaches of tcpdump's C, through functions rather than through the layout
 * of struct netdissect_options, which Rust never sees. Built into every unit's driver; nothing here prints except
 * through the driver's own buffer (bee_out_write, harness/c/driver.c), where ND_PRINT's output goes too.
 */
#include <config.h>

#include <stddef.h>

#include "netdissect-stdinc.h"
#include "netdissect.h"

void bee_out_write(const void *bytes, size_t n);

int bee_nd_flag(const netdissect_options *ndo, int which)
{
    switch (which) {
    case 'b': return ndo->ndo_bflag;
    case 'e': return ndo->ndo_eflag;
    case 'g': return ndo->ndo_gflag;
    case 'H': return ndo->ndo_Hflag;
    case 'K': return ndo->ndo_Kflag;
    case 'n': return ndo->ndo_nflag;
    case 'q': return ndo->ndo_qflag;
    case 'S': return ndo->ndo_Sflag;
    case 'u': return ndo->ndo_uflag;
    case 'v': return ndo->ndo_vflag;
    case 'x': return ndo->ndo_xflag;
    case 'X': return ndo->ndo_Xflag;
    case 'A': return ndo->ndo_Aflag;
    default: return 0;
    }
}

const u_char *bee_nd_snapend(const netdissect_options *ndo)
{
    return ndo->ndo_snapend;
}

void bee_nd_write(netdissect_options *ndo, const u_char *bytes, size_t n)
{
    (void)ndo;
    bee_out_write(bytes, n);
}

void bee_nd_set_protocol(netdissect_options *ndo, const char *name)
{
    ndo->ndo_protocol = name;
}

const char *bee_nd_protocol(const netdissect_options *ndo)
{
    return ndo->ndo_protocol;
}

/* What a C dissector's GET_* macros do when a read passes the bytes captured: back to pretty_print_packet(), which
 * prints " [|<protocol>]". Called by a unit's glue (harness/glue/) only after the unit's Rust code has returned. */
NORETURN void bee_nd_trunc(netdissect_options *ndo)
{
    nd_trunc_longjmp(ndo);
}

uint16_t bee_in_cksum(const uint8_t *bytes, size_t n)
{
    struct cksum_vec vec[1];
    vec[0].ptr = bytes;
    vec[0].len = (int)n;
    return in_cksum(vec, 1);
}
