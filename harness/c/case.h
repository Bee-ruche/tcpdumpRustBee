/*
 * The project's case: what one judgement's case holds, inside the hive's own framing (docs/reference-judge.md of
 * Bee-ruche/hive: the judge frames each case as <u32 length><bytes>). One case is one run of tcpdump over a short
 * capture: the command line's flags, then the packets as libpcap would hand them to tcpdump. Its answer is what
 * tcpdump prints on its standard output for that capture, byte for byte, with the options every upstream test
 * runs with (-# -n, and -tttt unless the case says otherwise).
 *
 * All numbers are little-endian. The header is CASE_HEADER bytes:
 *   0  'T' 'D' CASE_VERSION
 *   3  the flags, one byte each, in this order: v e q x X A H g b K S t nano
 *      (v: -v given that many times, 0 to 4; e: -e; q: -q; x: -x, -xx (1, 2); X: -X, -XX; A: -A, -AA; H: -H;
 *       g: -g; b: -b; K: -K; S: -S; t: tcpdump's ndo_tflag, 0 to 5 (4 is -tttt, the tests' default);
 *       nano: --nano, the time stamps' fractions are nanoseconds)
 *   16 packettype: -T's value, 0 for none (tcpdump's PT_* numbers, netdissect.h)
 *   17 three zero bytes
 *   20 count: -c's value, 0 for none
 * Then each packet, CASE_PACKET bytes and its captured bytes:
 *   0  u32 the link-layer type (a DLT_ value, as libpcap gives it to tcpdump)
 *   4  u64 the time stamp's seconds
 *   12 u32 the time stamp's fraction (micro- or nanoseconds, as the header's nano says)
 *   16 u32 len, the packet's length on the wire
 *   20 u32 caplen, the bytes captured, which follow
 */
#ifndef BEE_CASE_H
#define BEE_CASE_H

#include <stdint.h>
#include <string.h>

#define CASE_VERSION 1
#define CASE_HEADER 24
#define CASE_PACKET 24
#define CASE_MAX 32768          /* the manifest's case_bytes */
#define ANSWER_MAX 32768        /* the manifest's answer_bytes: a longer output is cut there, on both sides */
#define PIECE_MAX 8192          /* the packets of a fixed case, at most (one larger packet goes alone) */

enum { F_V, F_E, F_Q, F_HEX, F_HEXASCII, F_ASCII, F_H, F_G, F_B, F_K, F_S, F_T, F_NANO, F_COUNT };

static inline uint32_t get32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint64_t get64(const uint8_t *p) { return get32(p) | (uint64_t)get32(p + 4) << 32; }
static inline void put32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static inline void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

/* The flags' upper bounds, as tcpdump takes them (each is a count of the option's letter). */
static const uint8_t flag_most[F_COUNT] = {4, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 5, 1};

/* 0 when a case is well formed: its header, its flags within their bounds and not one tcpdump refuses together
 * (-A with -x or -X, -x with -X), and packets that end exactly where the case ends. */
static inline int case_check(const uint8_t *c, size_t n)
{
    size_t at = CASE_HEADER;
    if (n < CASE_HEADER || c[0] != 'T' || c[1] != 'D' || c[2] != CASE_VERSION || c[17] || c[18] || c[19])
        return 1;
    for (int f = 0; f < F_COUNT; f++)
        if (c[3 + f] > flag_most[f])
            return 1;
    if (c[16] > 20)
        return 1;
    if ((c[3 + F_ASCII] && (c[3 + F_HEX] || c[3 + F_HEXASCII])) || (c[3 + F_HEX] && c[3 + F_HEXASCII]))
        return 1;
    while (at < n) {
        if (n - at < CASE_PACKET)
            return 1;
        uint32_t caplen = get32(c + at + 20);
        if (caplen > n - at - CASE_PACKET)
            return 1;
        at += CASE_PACKET + caplen;
    }
    return 0;
}

#endif
