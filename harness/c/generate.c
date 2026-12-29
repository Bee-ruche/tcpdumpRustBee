/*
 * The generator of cases: « generate <unit> <count> », the seed (64 hexadecimal digits) on its input, the cases
 * framed as the hive's judge reads them (<u32 length><case>…) in /cases/cases.
 *
 * What it draws for a unit, from the corpus of upstream's own tests (harness/corpus/tests.bin), from the packets found
 * to reach what these do not (harness/corpus/found.bin, written by bee/search/make.sh: each a test of one packet), and
 * from the table the reference's build wrote of which tests reach which unit (bee/reference/build-reference,
 * harness/c/reach.c):
 *  1. fixed cases, in every draw: each test whose packets reach the unit, whole, or cut into pieces of
 *     consecutive packets that fit a case (only the pieces that reach the unit: the others print through C alone);
 *  2. cases at the edges, in every draw, as far as the count leaves room (swept_case): a packet that reaches the unit,
 *     drawn, that ends 0 bytes after the unit's first one, then 1, up to EDGES - 1: the packet, the length the unit is
 *     given, or the capture alone (edge_case); then such a packet with each of the unit's first bytes given a small
 *     value, 0 to SMALL - 1, written again, or left out (small_case); the lengths and the bytes nearest to the unit's
 *     start are asked several times, each time of another packet; and such a packet whose capture misses its last byte,
 *     its last two, up to TAILS (tail_case);
 *  3. drawn cases, to the manifest's count: a packet that reaches the unit, mutated from the unit's first byte on
 *     (bits flipped, bytes and 16-bit fields overwritten, the capture or the packet itself cut short, bytes added,
 *     written again or left out), alone or after the packets before it in its test, with tcpdump's flags drawn; a
 *     packet that reaches it unmutated, with flags drawn; and a packet of any test (the rest of tcpdump,
 *     around the unit, must print as before).
 *  4. for a unit that has a shape (harness/c/shapes.h), half of the drawn cases: one to three packets built from
 *     nothing for the unit's protocol, their types drawn and their lengths agreeing, some then mutated as above.
 * A packet larger than any case is not left out: its capture is cut to what a case holds, its length on the wire
 * kept, as a smaller snapshot length would have captured it.
 * Each drawn case is first run by the reference (/ref/reference --serve, built with AddressSanitizer): a case on
 * which upstream's C itself fails (a crash, a sanitizer's report, no end within two seconds) is drawn again (one of
 * the second kind is left out). The fixed and the drawn cases are shuffled together.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

#include "case.h"

extern const uint8_t bee_corpus[], bee_corpus_end[], bee_found[], bee_found_end[], bee_reach[], bee_reach_end[];

#define CASES bee_path("/cases/cases")
#define REFERENCE bee_path("/ref/reference")

/* The judge's paths; under bee/check.sh, the same paths below the folder BEE_ROOT names (the judge gives none). */
static const char *bee_path(const char *path)
{
    static char buffer[2][4096];
    static int which;
    const char *root = getenv("BEE_ROOT");
    if (root == NULL || !*root)
        return path;
    which ^= 1;
    snprintf(buffer[which], sizeof buffer[which], "%s%s", root, path);
    return buffer[which];
}

static void fail(const char *why)
{
    fprintf(stderr, "generate: %s\n", why);
    exit(2);
}

/* ------------------------------------------------------------------ the draws: splitmix64 from the seed */

static uint64_t state;

static uint64_t next64(void)
{
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static uint32_t below(uint32_t n) { return n ? (uint32_t)(next64() % n) : 0; }
static int chance(int percent) { return (int)below(100) < percent; }

/* ------------------------------------------------------------------ the corpus and the reach table */

struct packet { const uint8_t *at; uint32_t size; };          /* CASE_PACKET bytes and the bytes captured */
struct test { const uint8_t *header; struct packet *packets; uint32_t count; };
struct point { uint32_t test, packet; long offset, length; };  /* length: the unit's length argument, or -1 */

static struct test *tests;                              /* upstream's, then the ones found */
static uint32_t test_count, upstream_count;
static struct point *points;
static uint32_t point_count, upstream_points;           /* (those of upstream's tests come first) */

static void holds(const uint8_t *p, const uint8_t *end, uint32_t n)
{
    if ((size_t)(end - p) < n)
        fail("the corpus ends inside a test");
}

static void load_tests(const uint8_t *p, const uint8_t *end)
{
    if (end - p < 8 || memcmp(p, "BEEC", 4) != 0)
        fail("the corpus is not one");
    uint32_t t = test_count;
    test_count += get32(p + 4);
    p += 8;
    tests = realloc(tests, (test_count + 1) * sizeof *tests);
    memset(tests + t, 0, (test_count - t) * sizeof *tests);
    for (; t < test_count; t++) {
        for (int field = 0; field < 2; field++) {        /* its name, then its expected output's */
            holds(p, end, 2);
            uint32_t n = p[0] | p[1] << 8;
            p += 2;
            holds(p, end, n);
            p += n;
        }
        holds(p, end, 4);
        uint32_t size = get32(p);
        const uint8_t *c = p + 4;
        holds(c, end, size);
        p = c + size;
        if (case_check(c, size) != 0)
            fail("a test of the corpus is not a case");
        tests[t].header = c;
        for (uint32_t at = CASE_HEADER; at < size; at += CASE_PACKET + get32(c + at + 20))
            tests[t].count++;
        tests[t].packets = calloc(tests[t].count ? tests[t].count : 1, sizeof(struct packet));
        uint32_t k = 0;
        for (uint32_t at = CASE_HEADER; at < size; at += CASE_PACKET + get32(c + at + 20), k++) {
            tests[t].packets[k].at = c + at;
            tests[t].packets[k].size = CASE_PACKET + get32(c + at + 20);
        }
    }
}

static void load_corpus(void)
{
    load_tests(bee_corpus, bee_corpus_end);
    upstream_count = test_count;
    load_tests(bee_found, bee_found_end);
}

/* The reach table: lines « test packet unit offset length » (test from 0, packet from 1, as the driver counts them;
 * length is the length argument the unit's C function was given, -1 for a function that takes none). */
static void load_reach(const char *unit)
{
    size_t n = (size_t)(bee_reach_end - bee_reach);
    char *text = malloc(n + 1), *save, *line;
    memcpy(text, bee_reach, n);
    text[n] = 0;
    points = calloc(n / 8 + 1, sizeof *points);
    for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        unsigned t, pk;
        long off, len;
        char name[64];
        if (sscanf(line, "%u %u %63s %ld %ld", &t, &pk, name, &off, &len) != 5)
            fail("the reach table has a line that is not one");
        if (strcmp(name, unit) != 0)
            continue;
        if (t >= test_count || pk < 1 || pk > tests[t].count)
            fail("the reach table names a packet the corpus does not hold");
        points[point_count++] = (struct point){t, pk - 1, off, len};
        if (t < upstream_count && ++upstream_points != point_count)
            fail("the reach table is not in the order of the tests");
    }
}

#include "shapes.h"

static const struct shape *shape;                   /* the unit's, or NULL */

/* ------------------------------------------------------------------ cases */

struct buffer { uint8_t *data; size_t len, cap; };

static void add(struct buffer *b, const void *bytes, size_t n)
{
    if (b->len + n > b->cap) {
        b->cap = (b->len + n) * 2 + 4096;
        b->data = realloc(b->data, b->cap);
        if (b->data == NULL)
            fail("out of memory");
    }
    memcpy(b->data + b->len, bytes, n);
    b->len += n;
}

struct one { uint8_t *data; uint32_t len; };
static struct one *made;
static uint32_t made_count;

static uint32_t made_most;

static void keep(const uint8_t *c, size_t n)
{
    if (made_count >= made_most)
        fail("the unit's tests, upstream's and those found, make more cases than the manifest's count");
    made[made_count].data = malloc(n);
    memcpy(made[made_count].data, c, n);
    made[made_count].len = (uint32_t)n;
    made_count++;
}

static void tell(int fd, const uint8_t *bytes, size_t n)
{
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, bytes + done, n - done);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            fail("the reference could not be run, or stopped");
        done += (size_t)w;
    }
}

/* Whether the reference prints the case and ends well within two seconds (1), or not (0). It is started once, at the
 * first question (AddressSanitizer makes it slow to start), and prints each case in a child of its own (driver --serve). */
static int reference_takes(const uint8_t *c, size_t n)
{
    static int ask = -1, heard = -1;
    if (ask < 0) {
        int in[2], out[2];
        if (pipe(in) != 0 || pipe(out) != 0)
            fail("no pipe");
        pid_t child = fork();
        if (child < 0)
            fail("no fork");
        if (child == 0) {
            dup2(in[0], 0);
            dup2(out[1], 1);
            close(in[0]); close(in[1]); close(out[0]); close(out[1]);
            execl(REFERENCE, REFERENCE, "--serve", (char *)NULL);
            _exit(127);
        }
        close(in[0]);
        close(out[1]);
        signal(SIGPIPE, SIG_IGN);
        ask = in[1];
        heard = out[0];
    }
    uint8_t length[4], said;
    ssize_t got;
    put32(length, (uint32_t)n);
    tell(ask, length, 4);
    tell(ask, c, n);
    do
        got = read(heard, &said, 1);
    while (got < 0 && errno == EINTR);
    if (got != 1 || (said != 'y' && said != 'n'))
        fail("the reference could not be run, or stopped");
    return said == 'y';
}

/* A fixed case is a test's, on which the reference ends well; one with a cut packet is asked first. */
static void keep_fixed(const uint8_t *c, size_t n, int cut)
{
    if (cut && !reference_takes(c, n)) {
        fprintf(stderr, "generate: a fixed case with a cut packet is left out: upstream's C fails on it\n");
        return;
    }
    keep(c, n);
}

/* The fixed cases: every test that reaches the unit, in pieces of consecutive packets that fit a case. */
static void fixed_cases(void)
{
    uint8_t *reaches = NULL;
    for (uint32_t t = 0; t < test_count; t++) {
        int any = 0;
        for (uint32_t i = 0; i < point_count; i++)
            any |= points[i].test == t;
        if (!any)
            continue;
        free(reaches);
        reaches = calloc(tests[t].count + 1, 1);
        for (uint32_t i = 0; i < point_count; i++)
            if (points[i].test == t)
                reaches[points[i].packet] = 1;
        struct buffer piece = {0};
        int reached = 0, cut = 0;
        add(&piece, tests[t].header, CASE_HEADER);
        for (uint32_t k = 0; k < tests[t].count; k++) {
            struct packet *pk = &tests[t].packets[k];
            uint32_t size = pk->size;
            if (CASE_HEADER + size > CASE_MAX)      /* a packet larger than any case: its capture cut */
                size = CASE_MAX - CASE_HEADER;
            if (piece.len > CASE_HEADER && piece.len + size > CASE_HEADER + PIECE_MAX) {
                if (reached)
                    keep_fixed(piece.data, piece.len, cut);
                piece.len = CASE_HEADER;
                reached = cut = 0;
            }
            add(&piece, pk->at, size);
            if (size < pk->size) {
                put32(piece.data + piece.len - size + 20, size - CASE_PACKET);
                cut = 1;
            }
            reached |= reaches[k];
        }
        if (reached)
            keep_fixed(piece.data, piece.len, cut);
        free(piece.data);
    }
    free(reaches);
}

static void draw_flags(uint8_t *h)
{
    h[3 + F_V] = (uint8_t)(chance(5) ? 4 : below(4));
    h[3 + F_E] = (uint8_t)chance(30);
    h[3 + F_Q] = (uint8_t)chance(10);
    h[3 + F_HEX] = h[3 + F_HEXASCII] = h[3 + F_ASCII] = 0;
    if (chance(15))
        h[3 + F_HEX + below(3)] = (uint8_t)(1 + below(2));
    h[3 + F_H] = (uint8_t)chance(5);
    h[3 + F_G] = (uint8_t)chance(10);
    h[3 + F_B] = (uint8_t)chance(5);
    h[3 + F_K] = (uint8_t)chance(10);
    h[3 + F_S] = (uint8_t)chance(10);
    h[3 + F_T] = (uint8_t)(chance(60) ? 4 : below(6));
    h[3 + F_NANO] = (uint8_t)chance(10);
    put32(h + 20, 0);
}

/* A position in [from, to): most often among the first bytes after `from`, where a dissector's header is. */
static uint32_t position(uint32_t from, uint32_t to)
{
    uint32_t span = to - from;
    if (chance(70) && span > 48)
        span = 48;
    return from + below(span);
}

/* The outer 16-bit fields that carry the length the unit is given (equal to it, or to it plus the size of the headers
 * between: UDP's, TCP's with or without options, IP's before them), as IP's and UDP's do: where they are, how many. */
static uint32_t length_fields(const uint8_t *packet, uint32_t from, long length, uint32_t found[64])
{
    static const uint32_t headers[] = {0, 4, 8, 12, 16, 20, 24, 28, 32, 40, 44, 48, 52, 60};
    uint32_t n = 0;
    for (uint32_t at = 0; length >= 0 && at + 1 < from && n < 64; at++) {
        uint32_t v = (uint32_t)packet[at] << 8 | packet[at + 1];
        for (size_t k = 0; k < sizeof headers / sizeof headers[0]; k++)
            if (v == (uint32_t)length + headers[k]) {
                found[n++] = at;
                break;
            }
    }
    return n;
}

/* The bytes before the unit's own: a 16-bit field that carries the length the unit is given (equal to it, or to it
 * and a header: UDP's, IP's, …) set to a value at an edge, so that the unit's length argument varies apart from the
 * bytes captured (0, a few, one less or one more than the original, anything below it); or bits flipped anywhere. */
static void mutate_outer(uint8_t *packet, uint32_t caplen, uint32_t from, long length)
{
    uint32_t found[64], n;
    if (from > caplen)
        from = caplen;
    n = length_fields(packet, from, length, found);
    if (n == 0 || chance(20)) {
        for (int i = 1 + (int)below(3); i > 0 && caplen > 0; i--) {
            uint32_t at = below(caplen);                 /* (one draw a statement: C sets no order within one) */
            packet[at] ^= (uint8_t)(1u << below(8));
        }
        return;
    }
    uint32_t at = found[below(n)];
    uint32_t delta = ((uint32_t)packet[at] << 8 | packet[at + 1]) - (uint32_t)length, target;
    switch (below(6)) {
    case 0: target = 0; break;
    case 1: target = below(9); break;
    case 2: target = length > 0 ? (uint32_t)length - 1 : 0; break;
    case 3: target = (uint32_t)length + 1; break;
    case 4: target = below((uint32_t)length + 1); break;
    default: target = below(64); break;
    }
    uint32_t v = (target + delta) & 0xffff;
    packet[at] = (uint8_t)(v >> 8);
    packet[at + 1] = (uint8_t)v;
}

/* A small change of the byte `at`: given the value `way` (0 to SMALL - 1), written `times` times more, or left out. */
#define SMALL 9
enum { AGAIN = SMALL, LEFT_OUT, SMALL_WAYS };
static void small_change(uint8_t *packet, uint32_t *caplen, uint32_t *len, uint32_t at, int way, uint32_t times, uint32_t room)
{
    uint32_t after = *caplen - at - 1;                   /* the bytes past this one */
    if (way < SMALL) {
        packet[at] = (uint8_t)way;
    } else if (way == LEFT_OUT) {
        memmove(packet + at, packet + at + 1, after);
        (*caplen)--;
        (*len)--;
    } else {
        for (; times > 0 && *caplen < room; times--, after++) {
            memmove(packet + at + 1, packet + at, after + 1);
            (*caplen)++;
            (*len)++;
        }
    }
}

static void mutate(uint8_t *packet, uint32_t *caplen, uint32_t *len, uint32_t from, uint32_t room)
{
    static const uint16_t fields[] = {0, 1, 2, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xfffe, 0xffff};
    int kind = (int)below(7), rounds = 1 + (int)below(3);
    if (from > *caplen)
        from = 0;
    for (int r = 0; r < rounds; r++) {
        uint32_t c = *caplen;
        switch (kind) {
        case 0:                                          /* bits flipped */
            if (c > from)
                for (int i = 1 + (int)below(4); i > 0; i--) {
                    uint32_t at = position(from, c);
                    packet[at] ^= (uint8_t)(1u << below(8));
                }
            break;
        case 1:                                          /* bytes overwritten */
            if (c > from)
                for (int i = 1 + (int)below(8); i > 0; i--) {
                    uint32_t at = position(from, c);
                    packet[at] = (uint8_t)next64();
                }
            break;
        case 2:                                          /* a 16-bit field set to a value at an edge */
            if (c > from + 1) {
                uint32_t at = position(from, c - 1);
                uint16_t v = fields[below(sizeof fields / sizeof fields[0])];
                packet[at] = (uint8_t)(v >> 8);
                packet[at + 1] = (uint8_t)v;
            }
            break;
        case 3:                                          /* cut short: the capture alone, or the packet itself */
            if (c > from) {
                /* (half of the cuts within the first bytes, where a unit tests what is left of its length) */
                *caplen = from + below(chance(50) && c - from > 24 ? 24 : c - from);
                if (chance(50))
                    *len = *caplen;
            }
            break;
        case 4:                                          /* bytes added */
            for (uint32_t i = 1 + below(64); i > 0 && *caplen < room; i--) {
                packet[(*caplen)++] = (uint8_t)next64();
                (*len)++;
            }
            break;
        case 5:                                          /* a byte given a small value, written again, or left out */
            if (c > from) {
                uint32_t at = position(from, c);
                int way = (int)below(SMALL_WAYS);
                small_change(packet, caplen, len, at, way, 1 + below(3), room);
            }
            break;
        default:                                         /* overwritten, then cut short */
            if (c > from) {
                uint32_t at = position(from, c);
                packet[at] = (uint8_t)next64();
                *caplen = from + below(c - from + 1);
            }
            break;
        }
    }
    if (*len < *caplen)
        *len = *caplen;
    if (chance(10))
        *len = *caplen + below(1500);
}

/* The capture of a packet that ends `less` bytes before the packet does, never before the unit's first byte. A test that
 * the bytes a packet counts were captured (« ND_TCHECK_LEN(cp, len) »), one byte too early or too short, answers another
 * thing when the last byte alone is missing. */
#define TAILS 8
static uint32_t short_capture(uint32_t caplen, uint32_t from, uint32_t less)
{
    return caplen < from + less ? (caplen < from ? caplen : from) : caplen - less;
}

/* A point drawn: at least half of the time one of upstream's tests. Theirs are whole messages, as programs send them, and
 * a change in one goes deep into the unit; the packets found are the smallest that reach a line, and for some units many
 * times as many. */
static struct point draw_point(void)
{
    return points[below(chance(50) ? upstream_points : point_count)];
}

/* One drawn case of made packets into `out`: a test's header with flags drawn, then the unit's shape, one packet or a
 * few; some mutated from the unit's first byte on. */
static void draw_made(struct buffer *out)
{
    static struct made_packet m;
    uint8_t header[CASE_HEADER];
    memcpy(header, tests[draw_point().test].header, CASE_HEADER);
    draw_flags(header);
    header[16] = 0;                                      /* no -T: the port and the type say the protocol */
    out->len = 0;
    add(out, header, CASE_HEADER);
    for (int i = chance(85) ? 1 : 2 + (int)below(2); i > 0; i--) {
        shape->make(&m);
        uint32_t caplen = m.n, len = m.n;
        if (chance(20))
            mutate(m.b, &caplen, &len, m.from, sizeof m.b);
        else if (chance(20))
            caplen = short_capture(caplen, m.from, chance(50) ? 1 : 1 + below(TAILS));
        uint8_t head[CASE_PACKET];
        put32(head, m.linktype);
        put32(head + 4, below(2000000000u));
        put32(head + 8, 0);
        put32(head + 12, below(1000000));
        put32(head + 16, len);
        put32(head + 20, caplen);
        add(out, head, CASE_PACKET);
        add(out, m.b, caplen);
    }
}

/* One drawn case into `out`. */
static void draw_case(struct buffer *out)
{
    if (shape != NULL && chance(50)) {
        draw_made(out);
        return;
    }
    static uint8_t packet[CASE_MAX];
    int what = (int)below(100);
    struct point pt;
    if (what < 85) {
        pt = draw_point();
    } else {
        pt.test = below(upstream_count);
        if (tests[pt.test].count == 0)
            pt = draw_point();
        else
            pt.packet = below(tests[pt.test].count), pt.offset = -1, pt.length = -1;
    }
    const struct test *t = &tests[pt.test];
    const struct packet *pk = &t->packets[pt.packet];
    uint8_t header[CASE_HEADER];
    memcpy(header, t->header, CASE_HEADER);
    if (what >= 70 || chance(50))
        draw_flags(header);
    out->len = 0;
    add(out, header, CASE_HEADER);
    if (what < 70 && chance(20)) {                       /* the packets before it in its test, first */
        uint32_t before = 1 + below(3);
        uint32_t first = pt.packet > before ? pt.packet - before : 0;
        for (uint32_t k = first; k < pt.packet; k++)
            if (out->len + t->packets[k].size < CASE_MAX / 2)
                add(out, t->packets[k].at, t->packets[k].size);
    }
    uint32_t caplen = get32(pk->at + 20), len = get32(pk->at + 16);
    uint32_t room = CASE_MAX - (uint32_t)out->len - CASE_PACKET;
    if (caplen > room)
        caplen = room;
    if (len < caplen)
        len = caplen;
    memcpy(packet, pk->at + CASE_PACKET, caplen);
    if (what < 70) {
        uint32_t from = pt.offset < 0 ? 0 : (uint32_t)pt.offset;
        int outer = chance(30);
        if (outer)
            mutate_outer(packet, caplen, from, pt.length);
        if (!outer || chance(30))
            mutate(packet, &caplen, &len, from, room);
    }
    uint8_t head[CASE_PACKET];
    memcpy(head, pk->at, CASE_PACKET);
    put32(head + 16, len);
    put32(head + 20, caplen);
    add(out, head, CASE_PACKET);
    add(out, packet, caplen);
}

/* A case at an edge: a packet that reaches the unit, drawn, which ends `n` bytes after the unit's first one (after the
 * packet's own first byte, where the unit's is not known). A test of what is left (« len < 2 ») moved by one answers
 * another thing at one length alone, which a drawn cut rarely meets: each n from 0 to EDGES - 1 is asked in the three
 * ways at every draw. PACKET: the packet ends there, and the outer fields that carry the unit's length say so.
 * LENGTH: these fields alone say so, the capture goes on (a packet that has none is cut as PACKET). CAPTURE: the
 * capture alone ends there. A packet too short for n has bytes added, drawn. */
#define EDGES 48
#define PACKET_MOST (CASE_MAX - CASE_HEADER - CASE_PACKET)
enum { PACKET, LENGTH, CAPTURE, EDGE_WAYS };
struct one_packet {
    uint8_t header[CASE_HEADER], head[CASE_PACKET], bytes[CASE_MAX];
    uint32_t caplen, len, from;
    long length;                                         /* the length the unit is given, -1 when it takes none */
};

static void draw_packet(struct one_packet *p)
{
    struct point pt = draw_point();
    const struct packet *pk = &tests[pt.test].packets[pt.packet];
    p->caplen = get32(pk->at + 20);
    p->len = get32(pk->at + 16);
    p->from = pt.offset < 0 ? 0 : (uint32_t)pt.offset;
    p->length = pt.length;
    memcpy(p->header, tests[pt.test].header, CASE_HEADER);
    if (chance(50))
        draw_flags(p->header);
    if (p->caplen > PACKET_MOST)
        p->caplen = PACKET_MOST;
    if (p->len < p->caplen)
        p->len = p->caplen;
    if (p->from > p->caplen)
        p->from = p->caplen;
    memcpy(p->head, pk->at, CASE_PACKET);
    memcpy(p->bytes, pk->at + CASE_PACKET, p->caplen);
}

/* Bytes added, drawn, to a packet that ends less than `n` bytes after the unit's first one. */
static void pad_packet(struct one_packet *p, uint32_t n)
{
    while (p->caplen - p->from < n && p->caplen < PACKET_MOST)
        p->bytes[p->caplen++] = (uint8_t)below(256);
    if (p->len < p->caplen)
        p->len = p->caplen;
}

static void write_packet(struct buffer *out, struct one_packet *p)
{
    put32(p->head + 16, p->len);
    put32(p->head + 20, p->caplen);
    out->len = 0;
    add(out, p->header, CASE_HEADER);
    add(out, p->head, CASE_PACKET);
    add(out, p->bytes, p->caplen);
}

static void edge_case(struct buffer *out, uint32_t n, int way)
{
    static struct one_packet p;
    uint32_t found[64];
    draw_packet(&p);
    pad_packet(&p, n);
    if (way != CAPTURE) {
        uint32_t fields = 0;
        for (uint32_t i = length_fields(p.bytes, p.from, p.length, found); i > 0; i--) {
            uint8_t *field = p.bytes + found[i - 1];
            uint32_t v = (uint32_t)field[0] << 8 | field[1];
            if (v == 0)                                  /* (zeros, where the unit is given no byte: not a length) */
                continue;
            v = v - (uint32_t)p.length + n;
            field[0] = (uint8_t)(v >> 8);
            field[1] = (uint8_t)v;
            fields++;
        }
        if (fields == 0)
            way = PACKET;
    }
    if (way != LENGTH && p.caplen - p.from > n)
        p.caplen = p.from + n;
    if (way == PACKET)
        p.len = p.caplen;
    write_packet(out, &p);
}

/* A case at a small value: a packet that reaches the unit, drawn, whose byte `at` after the unit's first one is given
 * the value `way` (0 to SMALL - 1), written `times` times more, or left out. The fields a unit counts with (a number of
 * entries, the length of one) lie in its first bytes, and a test of theirs moved by one (« size < 4 ») answers another
 * thing at one small value alone, which a byte drawn meets once in 256; a number in text gets longer or shorter. */
#define SMALL_BYTES 40
static void small_case(struct buffer *out, uint32_t at, int way, uint32_t times)
{
    static struct one_packet p;
    draw_packet(&p);
    pad_packet(&p, at + 1);
    if (p.from + at < p.caplen)                          /* (not so for a packet as large as a case) */
        small_change(p.bytes, &p.caplen, &p.len, p.from + at, way, times, PACKET_MOST);
    write_packet(out, &p);
}

/* A case at the other end: a packet that reaches the unit, drawn, whose capture ends `less` bytes before it did. */
static void tail_case(struct buffer *out, uint32_t less)
{
    static struct one_packet p;
    draw_packet(&p);
    p.caplen = short_capture(p.caplen, p.from, less);
    write_packet(out, &p);
}

/* The `i`-th of the cases every draw holds; 0 when there is none left. */
#define EDGES_NEAR 16                                    /* the lengths asked ROUNDS times */
#define SMALL_NEAR 12                                    /* the bytes changed ROUNDS times */
#define ROUNDS 3
#define TAIL_ROUNDS 5
static int swept_case(struct buffer *out, uint32_t i)
{
    if (i < TAILS * TAIL_ROUNDS) {
        tail_case(out, 1 + i % TAILS);
        return 1;
    }
    i -= TAILS * TAIL_ROUNDS;
    for (uint32_t round = 0; round < ROUNDS; round++) {
        uint32_t lengths = round == 0 ? EDGES : EDGES_NEAR, bytes = round == 0 ? SMALL_BYTES : SMALL_NEAR;
        if (i < lengths * EDGE_WAYS) {
            edge_case(out, i / EDGE_WAYS, (int)(i % EDGE_WAYS));
            return 1;
        }
        i -= lengths * EDGE_WAYS;
        if (i < bytes * SMALL_WAYS) {
            small_case(out, i / SMALL_WAYS, (int)(i % SMALL_WAYS), round + 1);
            return 1;
        }
        i -= bytes * SMALL_WAYS;
    }
    return 0;
}

static uint8_t *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    struct buffer b = {0};
    char block[65536];
    size_t r;
    if (f == NULL)
        fail("cannot read a file given");
    while ((r = fread(block, 1, sizeof block, f)) > 0)
        add(&b, block, r);
    fclose(f);
    *n = b.len;
    return b.data;
}

/* « generate --first-difference <cases> <expected> <answers> »: for bee/check.sh, the first case whose answers
 * differ, said for a person: its flags, its packets (their first bytes), what upstream's C printed, what the unit's
 * driver printed. */
static int first_difference(const char *cases, const char *expected, const char *answers)
{
    size_t nc, ne, na, c = 0, e = 0, a = 0;
    uint8_t *C = slurp(cases, &nc), *E = slurp(expected, &ne), *A = slurp(answers, &na);
    static const char *names[F_COUNT] = {"v", "e", "q", "x", "X", "A", "H", "g", "b", "K", "S", "t", "nano"};
    for (uint32_t index = 0; c + 4 <= nc; index++) {
        uint32_t size = get32(C + c);
        const uint8_t *k = C + c + 4;
        c += 4 + size;
        if (e + 9 > ne)
            break;
        uint32_t elen = get32(E + e + 5), alen = a + 9 <= na ? get32(A + a + 5) : 0;
        int same = a + 9 <= na && alen == elen && a + 9 + alen <= na && memcmp(E + e, A + a, 9 + elen) == 0;
        if (!same) {
            printf("case %u, flags:", index);
            for (int f = 0; f < F_COUNT; f++)
                if (k[3 + f])
                    printf(" %s=%u", names[f], k[3 + f]);
            printf(" packettype=%u count=%u\n", k[16], get32(k + 20));
            for (uint32_t at = CASE_HEADER, p = 1; at + CASE_PACKET <= size; p++) {
                uint32_t cap = get32(k + at + 20);
                printf("packet %u: link type %u, len %u, caplen %u, bytes:", p, get32(k + at), get32(k + at + 16), cap);
                for (uint32_t i = 0; i < cap && i < 96; i++)
                    printf(" %02x", k[at + CASE_PACKET + i]);
                printf("%s\n", cap > 96 ? " ..." : "");
                at += CASE_PACKET + cap;
            }
            printf("--- upstream's C printed:\n%.*s\n--- the unit's driver printed:\n", (int)elen, (const char *)E + e + 9);
            if (a + 9 <= na)
                printf("%.*s\n", (int)(alen <= na - a - 9 ? alen : na - a - 9), (const char *)A + a + 9);
            else
                printf("(nothing: its answers end before this case)\n");
            return 0;
        }
        e += 9 + elen;
        a += 9 + alen;
    }
    printf("no case differs in what both files hold\n");
    return 0;
}

/* « generate --tests »: a line « number name expected-output » for each test of upstream's; « generate --test N »:
 * test N's whole case on the standard output (bee/upstream-tests.sh). */
static int list_tests(int which)
{
    const uint8_t *p = bee_corpus + 8;
    load_corpus();
    for (uint32_t t = 0; t < upstream_count; t++) {
        uint32_t name = p[0] | p[1] << 8;
        const uint8_t *n = p + 2;
        uint32_t out = p[2 + name] | p[3 + name] << 8;
        const uint8_t *o = p + 4 + name;
        uint32_t size = get32(p + 4 + name + out);
        const uint8_t *c = p + 8 + name + out;
        if (which < 0)
            printf("%u %.*s %.*s\n", t, (int)name, (const char *)n, (int)out, (const char *)o);
        else if ((uint32_t)which == t)
            return fwrite(c, 1, size, stdout) == size && fflush(stdout) == 0 ? 0 : 2;
        p = c + size;
    }
    return which < 0 && fflush(stdout) == 0 ? 0 : 2;
}

/* « generate --reach-all <reference> »: the reach table of the whole corpus, for the reference's build. Each test is
 * run by the reference under « --reach »; its lines are written with the test's number in front. */
static int reach_all(const char *reference)
{
    load_corpus();
    for (uint32_t t = 0; t < test_count; t++) {
        const uint8_t *c = tests[t].header;
        size_t n = CASE_HEADER;
        for (uint32_t k = 0; k < tests[t].count; k++)
            n += tests[t].packets[k].size;
        int in[2], out[2];
        if (pipe(in) != 0 || pipe(out) != 0)
            fail("no pipe");
        pid_t child = fork();
        if (child < 0)
            fail("no fork");
        if (child == 0) {
            dup2(in[0], 0);
            dup2(out[1], 1);
            close(in[0]); close(in[1]); close(out[0]); close(out[1]);
            alarm(120);
            execl(reference, reference, "--reach", (char *)NULL);
            _exit(127);
        }
        close(in[0]);
        close(out[1]);
        pid_t writer = fork();                          /* the case in, while the lines come out */
        if (writer == 0) {
            close(out[0]);
            size_t done = 0;
            while (done < n) {
                ssize_t w = write(in[1], c + done, n - done);
                if (w <= 0)
                    _exit(1);
                done += (size_t)w;
            }
            _exit(0);
        }
        close(in[1]);
        FILE *lines = fdopen(out[0], "r");
        char line[256];
        while (fgets(line, sizeof line, lines))
            printf("%u %s", t, line);
        fclose(lines);
        int status;
        waitpid(writer, &status, 0);
        while (waitpid(child, &status, 0) < 0)
            if (errno != EINTR)
                fail("no wait");
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            if (t < upstream_count)
                fprintf(stderr, "generate: the reference failed on upstream test number %u (status %d)\n", t, status);
            else
                fprintf(stderr, "generate: the reference failed on packet %u of harness/corpus/found.bin (status %d)\n",
                        t - upstream_count, status);
            return 2;
        }
    }
    return fflush(stdout) == 0 ? 0 : 2;
}

int main(int argc, char **argv)
{
    char seed[80];
    if (argc == 3 && strcmp(argv[1], "--reach-all") == 0)
        return reach_all(argv[2]);
    if (argc == 2 && strcmp(argv[1], "--reach-table") == 0)
        return fwrite(bee_reach, 1, (size_t)(bee_reach_end - bee_reach), stdout) == (size_t)(bee_reach_end - bee_reach) ? 0 : 2;
    if (argc == 5 && strcmp(argv[1], "--first-difference") == 0)
        return first_difference(argv[2], argv[3], argv[4]);
    if (argc == 2 && strcmp(argv[1], "--tests") == 0)
        return list_tests(-1);
    if (argc == 3 && strcmp(argv[1], "--test") == 0)
        return list_tests(atoi(argv[2]));
    if (argc != 3)
        fail("usage: generate <unit> <count>, the seed on the input");
    long count = strtol(argv[2], NULL, 10);
    if (count < 1 || count > 100000)
        fail("a count from 1 to 100000");
    if (fgets(seed, sizeof seed, stdin) == NULL || strlen(seed) < 64)
        fail("no seed on the input");
    for (int i = 0; i < 64; i++) {
        char h = seed[i];
        int v = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : -1;
        if (v < 0)
            fail("a seed of 64 hexadecimal digits");
        state = (state ^ (uint64_t)v) * 0x100000001b3ULL + (uint64_t)i;  /* FNV-style: every digit counts */
    }
    load_corpus();
    load_reach(argv[1]);
    for (size_t i = 0; i < sizeof shapes / sizeof shapes[0]; i++)
        if (strcmp(shapes[i].unit, argv[1]) == 0)
            shape = &shapes[i];
    if (upstream_points == 0)
        fail("no upstream test reaches this unit");
    made = calloc((size_t)count, sizeof *made);
    made_most = (uint32_t)count;
    fixed_cases();
    struct buffer c = {0};
    uint32_t tries = 0;
    time_t start = time(NULL);
    uint32_t swept = 0;
    while (made_count < (uint32_t)count) {
        if (++tries > 20u * (uint32_t)count + 100)
            fail("the reference failed on too many drawn cases");
        if (time(NULL) - start > 150)
            fail("drawing the cases took more than 150 s: upstream's C is too slow on this unit's drawn cases, or the count too high");
        if (!swept_case(&c, swept++))                    /* (one that upstream's C fails on is left out) */
            draw_case(&c);
        if (case_check(c.data, c.len) != 0)
            fail("a drawn case is not one (the generator's own error)");
        if (reference_takes(c.data, c.len))
            keep(c.data, c.len);
    }
    for (uint32_t i = made_count - 1; i > 0; i--) {     /* the fixed cases among the drawn ones */
        uint32_t j = below(i + 1);
        struct one tmp = made[i];
        made[i] = made[j];
        made[j] = tmp;
    }
    FILE *out = fopen(CASES, "wb");
    if (out == NULL)
        fail("cannot write the cases");
    for (uint32_t i = 0; i < made_count; i++) {
        uint8_t length[4];
        put32(length, made[i].len);
        if (fwrite(length, 1, 4, out) != 4 || fwrite(made[i].data, 1, made[i].len, out) != made[i].len)
            fail("cannot write the cases");
    }
    if (fclose(out) != 0)
        fail("cannot write the cases");
    return 0;
}
