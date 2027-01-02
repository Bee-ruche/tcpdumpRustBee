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

void __real_ipcomp_print(netdissect_options *ndo, const u_char *bp);
void __wrap_ipcomp_print(netdissect_options *ndo, const u_char *bp)
{
    reached("ipcomp", ndo, bp, -1);
    __real_ipcomp_print(ndo, bp);
}

void __real_tftp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_tftp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("tftp", ndo, bp, (long)length);
    __real_tftp_print(ndo, bp, length);
}

void __real_krb_print(netdissect_options *ndo, const u_char *bp);
void __wrap_krb_print(netdissect_options *ndo, const u_char *bp)
{
    reached("kerberos", ndo, bp, -1);
    __real_krb_print(ndo, bp);
}

void __real_dvmrp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_dvmrp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("dvmrp", ndo, bp, (long)length);
    __real_dvmrp_print(ndo, bp, length);
}

void __real_m3ua_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_m3ua_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("m3ua", ndo, bp, (long)length);
    __real_m3ua_print(ndo, bp, length);
}

void __real_rpki_rtr_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_rpki_rtr_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("rpki_rtr", ndo, bp, (long)length);
    __real_rpki_rtr_print(ndo, bp, length);
}

void __real_vtp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_vtp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("vtp", ndo, bp, (long)length);
    __real_vtp_print(ndo, bp, length);
}

void __real_aoe_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_aoe_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("aoe", ndo, bp, (long)length);
    __real_aoe_print(ndo, bp, length);
}

void __real_rip_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_rip_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("rip", ndo, bp, (long)length);
    __real_rip_print(ndo, bp, length);
}

void __real_wb_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_wb_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("wb", ndo, bp, (long)length);
    __real_wb_print(ndo, bp, length);
}

void __real_cdp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_cdp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("cdp", ndo, bp, (long)length);
    __real_cdp_print(ndo, bp, length);
}

void __real_stp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_stp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("stp", ndo, bp, (long)length);
    __real_stp_print(ndo, bp, length);
}

void __real_eigrp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_eigrp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("eigrp", ndo, bp, (long)length);
    __real_eigrp_print(ndo, bp, length);
}

void __real_lwres_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_lwres_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("lwres", ndo, bp, (long)length);
    __real_lwres_print(ndo, bp, length);
}

void __real_ptp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_ptp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("ptp", ndo, bp, (long)length);
    __real_ptp_print(ndo, bp, length);
}

void __real_slow_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_slow_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("slow", ndo, bp, (long)length);
    __real_slow_print(ndo, bp, length);
}

void __real_babel_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_babel_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("babel", ndo, bp, (long)length);
    __real_babel_print(ndo, bp, length);
}

void __real_sflow_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_sflow_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("sflow", ndo, bp, (long)length);
    __real_sflow_print(ndo, bp, length);
}

void __real_lmp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_lmp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("lmp", ndo, bp, (long)length);
    __real_lmp_print(ndo, bp, length);
}

void __real_pptp_print(netdissect_options *ndo, const u_char *bp);
void __wrap_pptp_print(netdissect_options *ndo, const u_char *bp)
{
    reached("pptp", ndo, bp, -1);
    __real_pptp_print(ndo, bp);
}

void __real_tipc_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl);
void __wrap_tipc_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl)
{
    reached("tipc", ndo, bp, (long)length);
    __real_tipc_print(ndo, bp, length, ttl);
}

void __real_resp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_resp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("resp", ndo, bp, (long)length);
    __real_resp_print(ndo, bp, length);
}

void __real_bootp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_bootp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("bootp", ndo, bp, (long)length);
    __real_bootp_print(ndo, bp, length);
}

void __real_lldp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_lldp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("lldp", ndo, bp, (long)length);
    __real_lldp_print(ndo, bp, length);
}

void __real_arp_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl);
void __wrap_arp_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl)
{
    reached("arp", ndo, bp, (long)length);
    __real_arp_print(ndo, bp, length, ttl);
}

void __real_whois_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_whois_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("whois", ndo, bp, (long)length);
    __real_whois_print(ndo, bp, length);
}

void __real_http_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_http_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("http", ndo, bp, (long)length);
    __real_http_print(ndo, bp, length);
}

void __real_bfd_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl);
void __wrap_bfd_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl)
{
    reached("bfd", ndo, bp, (long)length);
    __real_bfd_print(ndo, bp, length, ttl);
}

void __real_snmp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_snmp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("snmp", ndo, bp, (long)length);
    __real_snmp_print(ndo, bp, length);
}

void __real_ahcp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_ahcp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("ahcp", ndo, bp, (long)length);
    __real_ahcp_print(ndo, bp, length);
}

void __real_aodv_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl);
void __wrap_aodv_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl)
{
    reached("aodv", ndo, bp, (long)length);
    __real_aodv_print(ndo, bp, length, ttl);
}

void __real_cfm_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_cfm_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("cfm", ndo, bp, (long)length);
    __real_cfm_print(ndo, bp, length);
}

void __real_dhcp6_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_dhcp6_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("dhcp6", ndo, bp, (long)length);
    __real_dhcp6_print(ndo, bp, length);
}

void __real_forces_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_forces_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("forces", ndo, bp, (long)length);
    __real_forces_print(ndo, bp, length);
}

void __real_hncp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_hncp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("hncp", ndo, bp, (long)length);
    __real_hncp_print(ndo, bp, length);
}

void __real_ldp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_ldp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("ldp", ndo, bp, (long)length);
    __real_ldp_print(ndo, bp, length);
}

void __real_lisp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_lisp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("lisp", ndo, bp, (long)length);
    __real_lisp_print(ndo, bp, length);
}

void __real_lspping_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_lspping_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("lspping", ndo, bp, (long)length);
    __real_lspping_print(ndo, bp, length);
}

void __real_ntp_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_ntp_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("ntp", ndo, bp, (long)length);
    __real_ntp_print(ndo, bp, length);
}

void __real_olsr_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl);
void __wrap_olsr_print(netdissect_options *ndo, const u_char *bp, u_int length, u_int ttl)
{
    reached("olsr", ndo, bp, (long)length);
    __real_olsr_print(ndo, bp, length, ttl);
}

void __real_zephyr_print(netdissect_options *ndo, const u_char *bp, u_int length);
void __wrap_zephyr_print(netdissect_options *ndo, const u_char *bp, u_int length)
{
    reached("zephyr", ndo, bp, (long)length);
    __real_zephyr_print(ndo, bp, length);
}
