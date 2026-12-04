/*
 * The corpus: upstream's offline tests (upstream/tests/TESTLIST), each turned into one case of harness/c/case.h,
 * with the packets exactly as libpcap hands them to tcpdump (its own reader, of the system's libpcap: pcap and
 * pcapng files, byte orders, time stamp precisions, link-layer types mapped as tcpdump sees them).
 *
 *   mkcorpus <upstream/tests> <harness/corpus/tests.bin> <harness/corpus/TESTS.md>
 *
 * Run by bee/corpus/make.sh, in a container of bee/corpus/Dockerfile (the judge's images hold no libpcap), without
 * network. The judge never runs it: it reads the corpus it wrote, which the project commits, and the check on each
 * pull request (.github/workflows/judge-check.yml) writes it again and compares, byte for byte.
 *
 * tests.bin: "BEEC", u32 count, then for each test: u16 name length, name, u16 length, the expected output's file
 * name (in upstream/tests), u32 length, the case. All numbers little-endian.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <pcap/pcap.h>

#include "../../harness/c/case.h"

struct buffer {
    uint8_t *data;
    size_t len, cap;
};

static void add(struct buffer *b, const void *bytes, size_t n)
{
    if (b->len + n > b->cap) {
        b->cap = (b->len + n) * 2 + 4096;
        b->data = realloc(b->data, b->cap);
        if (b->data == NULL) {
            perror("mkcorpus");
            exit(2);
        }
    }
    memcpy(b->data + b->len, bytes, n);
    b->len += n;
}

static void add16(struct buffer *b, uint16_t v)
{
    uint8_t p[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    add(b, p, 2);
}

static void add32(struct buffer *b, uint32_t v)
{
    uint8_t p[4];
    put32(p, v);
    add(b, p, 4);
}

/* tcpdump's -T names and its PT_* numbers (netdissect.h of tcpdump 4.99.7, tcpdump.c's option -T). */
static const struct { const char *name; int value; } packettypes[] = {
    {"vat", 1}, {"wb", 2}, {"rpc", 3}, {"rtp", 4}, {"rtcp", 5}, {"snmp", 6}, {"cnfp", 7}, {"tftp", 8},
    {"aodv", 9}, {"carp", 10}, {"radius", 11}, {"zmtp1", 12}, {"vxlan", 13}, {"pgm", 14}, {"pgm_zmtp1", 15},
    {"lmp", 16}, {"resp", 17}, {"ptp", 18}, {"someip", 19}, {"domain", 20}, {NULL, 0},
};

/* The flags of one TESTLIST line, or a reason it is not taken. */
static const char *parse_options(char **words, int count, uint8_t *header)
{
    int special_t = 0, t = 0;
    memset(header, 0, CASE_HEADER);
    header[0] = 'T';
    header[1] = 'D';
    header[2] = CASE_VERSION;
    for (int i = 0; i < count; i++) {
        const char *w = words[i];
        if (strcmp(w, "SPECIAL_t") == 0) {
            special_t = 1;
        } else if (strcmp(w, "--nano") == 0) {
            header[3 + F_NANO] = 1;
        } else if (strcmp(w, "-T") == 0) {
            if (++i == count)
                return "-T without its type";
            int found = 0;
            for (int k = 0; packettypes[k].name; k++)
                if (strcmp(words[i], packettypes[k].name) == 0) {
                    header[16] = (uint8_t)packettypes[k].value;
                    found = 1;
                }
            if (!found)
                return "-T with a type this corpus does not know";
        } else if (strncmp(w, "-c", 2) == 0) {
            const char *n = w[2] ? w + 2 : (++i < count ? words[i] : NULL);
            if (n == NULL || atoi(n) <= 0)
                return "-c without a count";
            put32(header + 20, (uint32_t)atoi(n));
        } else if (w[0] == '-' && w[1] != '-' && w[1]) {
            for (const char *f = w + 1; *f; f++) {
                switch (*f) {
                case 'v': header[3 + F_V]++; break;
                case 'e': header[3 + F_E]++; break;
                case 'q': header[3 + F_Q]++; break;
                case 'x': header[3 + F_HEX]++; break;
                case 'X': header[3 + F_HEXASCII]++; break;
                case 'A': header[3 + F_ASCII]++; break;
                case 'H': header[3 + F_H]++; break;
                case 'g': header[3 + F_G]++; break;
                case 'b': header[3 + F_B]++; break;
                case 'K': header[3 + F_K]++; break;
                case 'S': header[3 + F_S]++; break;
                case 't': t++; break;
                case 'n': case '#': break;      /* TESTrun gives both already */
                case 'E': case 'M': return "a secret for libcrypto (-E or -M): the judge's image has no libcrypto";
                case 'm': return "a MIB module (-m): the judge's image has no libsmi";
                default: return "an option the project's driver does not take";
                }
            }
        } else {
            return "an option the project's driver does not take";
        }
    }
    /* TESTrun prepends -tttt unless the line says SPECIAL_t (then the line's own -t's count). */
    header[3 + F_T] = (uint8_t)(special_t ? t : 4 + t);
    for (int f = 0; f < F_COUNT; f++)
        if (header[3 + f] > flag_most[f])
            return "a flag given more times than tcpdump takes it";
    if (case_check(header, CASE_HEADER) != 0)
        return "flags tcpdump refuses together";
    return NULL;
}

/* The packets of a capture file, as libpcap gives them, appended to the case; NULL or a reason. */
static const char *read_capture(const char *path, int nano, struct buffer *c)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *p = pcap_open_offline_with_tstamp_precision(path, nano ? PCAP_TSTAMP_PRECISION_NANO : PCAP_TSTAMP_PRECISION_MICRO, errbuf);
    struct pcap_pkthdr *h;
    const u_char *bytes;
    int r;
    if (p == NULL)
        return "libpcap does not open the file (the test is of tcpdump's error message)";
    int dlt = pcap_datalink(p);
    while ((r = pcap_next_ex(p, &h, &bytes)) == 1) {
        uint8_t packet[CASE_PACKET];
        put32(packet, (uint32_t)dlt);
        put64(packet + 4, (uint64_t)h->ts.tv_sec);
        put32(packet + 12, (uint32_t)h->ts.tv_usec);
        put32(packet + 16, h->len);
        put32(packet + 20, h->caplen);
        add(c, packet, CASE_PACKET);
        add(c, bytes, h->caplen);
    }
    /* r == -1: a read error after some packets, which tcpdump reports on its standard error; what was read stays. */
    pcap_close(p);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: mkcorpus <upstream/tests> <tests.bin> <TESTS.md>\n");
        return 2;
    }
    char path[4096], line[8192];
    snprintf(path, sizeof path, "%s/TESTLIST", argv[1]);
    FILE *list = fopen(path, "r");
    FILE *md = fopen(argv[3], "w");
    if (list == NULL || md == NULL) {
        perror("mkcorpus");
        return 2;
    }
    struct buffer all = {0}, body = {0};
    uint32_t taken = 0, lines = 0;
    fprintf(md, "# The corpus: upstream's offline tests, as the judge takes them\n\n"
                "Written by `bee/corpus/make.sh` (do not edit): each line of `upstream/tests/TESTLIST`, and whether it\n"
                "is a case of `tests.bin`. A test taken is run by the project's driver exactly as `tests/TESTrun` runs\n"
                "tcpdump (`-# -n -r <file>`, `-tttt` unless the line says `SPECIAL_t`), and its output is compared with\n"
                "upstream's expected file. Upstream's `*.tests` files (tests that need libcrypto, SMB, or a\n"
                "particular build) are not read.\n\n| Test | Taken | Why not |\n| --- | --- | --- |\n");
    while (fgets(line, sizeof line, list)) {
        char *words[64];
        int count = 0;
        char *save, *w;
        if (line[0] == '#')
            continue;
        for (w = strtok_r(line, " \t\r\n", &save); w && count < 64; w = strtok_r(NULL, " \t\r\n", &save))
            words[count++] = w;
        if (count < 3)
            continue;
        lines++;
        uint8_t header[CASE_HEADER];
        const char *why = NULL;
        for (int i = 3; i < count && !why; i++)
            if (strchr(words[i], '"') || strchr(words[i], '\''))
                why = "a quoted argument";
        if (!why)
            why = parse_options(words + 3, count - 3, header);
        struct buffer c = {0};
        if (!why) {
            add(&c, header, CASE_HEADER);
            snprintf(path, sizeof path, "%s/%s", argv[1], words[1]);
            why = read_capture(path, header[3 + F_NANO], &c);
        }
        if (!why && case_check(c.data, c.len) != 0)
            why = "a capture the case format cannot hold";
        if (why) {
            fprintf(md, "| %s | no | %s |\n", words[0], why);
        } else {
            fprintf(md, "| %s | yes | |\n", words[0]);
            add16(&body, (uint16_t)strlen(words[0]));
            add(&body, words[0], strlen(words[0]));
            add16(&body, (uint16_t)strlen(words[2]));
            add(&body, words[2], strlen(words[2]));
            add32(&body, (uint32_t)c.len);
            add(&body, c.data, c.len);
            taken++;
        }
        free(c.data);
    }
    fprintf(md, "\n%u of the %u tests of TESTLIST are taken.\n", taken, lines);
    add(&all, "BEEC", 4);
    add32(&all, taken);
    add(&all, body.data, body.len);
    FILE *out = fopen(argv[2], "wb");
    if (out == NULL || fwrite(all.data, 1, all.len, out) != all.len || fclose(out) != 0 || fclose(md) != 0) {
        perror("mkcorpus");
        return 2;
    }
    fprintf(stderr, "mkcorpus: %u of %u tests taken, %zu bytes\n", taken, lines, all.len);
    return 0;
}
