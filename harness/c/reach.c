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

void __real_msnlb_print(netdissect_options *ndo, const u_char *bp);
void __wrap_msnlb_print(netdissect_options *ndo, const u_char *bp)
{
    reached("msnlb", ndo, bp, -1);
    __real_msnlb_print(ndo, bp);
}

void __real_timed_print(netdissect_options *ndo, const u_char *bp);
void __wrap_timed_print(netdissect_options *ndo, const u_char *bp)
{
    reached("timed", ndo, bp, -1);
    __real_timed_print(ndo, bp);
}

void __real_dtp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_dtp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("dtp", ndo, bp, (long)length);
    __real_dtp_print(ndo, bp, length);
}

void __real_hsrp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_hsrp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("hsrp", ndo, bp, (long)length);
    __real_hsrp_print(ndo, bp, length);
}

void __real_loopback_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_loopback_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("loopback", ndo, bp, (long)length);
    __real_loopback_print(ndo, bp, length);
}

void __real_someip_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_someip_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("someip", ndo, bp, (long)length);
    __real_someip_print(ndo, bp, length);
}

void __real_syslog_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_syslog_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("syslog", ndo, bp, (long)length);
    __real_syslog_print(ndo, bp, length);
}

void __real_udld_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_udld_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("udld", ndo, bp, (long)length);
    __real_udld_print(ndo, bp, length);
}

void __real_vqp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_vqp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("vqp", ndo, bp, (long)length);
    __real_vqp_print(ndo, bp, length);
}

void __real_ripng_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_ripng_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("ripng", ndo, bp, (long)length);
    __real_ripng_print(ndo, bp, length);
}

void __real_ssh_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_ssh_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("ssh", ndo, bp, (long)length);
    __real_ssh_print(ndo, bp, length);
}

void __real_igrp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_igrp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("igrp", ndo, bp, (long)length);
    __real_igrp_print(ndo, bp, length);
}
