/*
 * The search for packets that reach the parts of upstream's C no packet of the judge reaches: a printer written again
 * in Rust is compared with the C only where a packet leads, so a line of the C no packet runs is a line nobody checks.
 *
 *   search <unit> <seconds> <pool>      searches, and adds each packet that reaches something new to the file <pool>
 *   search --pick <unit> <pool> <out>   chooses among them, and those harness/corpus/found.bin holds already, few that
 *                                       reach all that was found, as a corpus (« BEEC », as tests.bin)
 *   search --join <out> <corpus>...     one corpus of several
 *
 * Built by bee/search/make.sh, one program a unit: upstream's C as the reference builds it (no sanitizer: speed), the
 * unit's own C file with gcc's coverage calls (-fsanitize-coverage=trace-pc,trace-cmp). « Something new » is a pair of
 * the unit's blocks run one after the other, how many times it was (1, 2, 3, 4 to 7, … in the pool only), and a row of
 * a table of names (tok2str and the like) looked up from the unit. The packets are changed as the generator changes
 * them (harness/c/generate.c is included), and by what the unit compared: a value it read is written again as the value
 * it was compared with, a length as the number of bytes left. Each run is in the same process: one that ends it (a
 * crash, no end) loses that packet alone, the parent starts again from the pool.
 */
#define main driver_main
#define bee_path driver_path
#include "driver.c"
#undef main
#undef bee_path
#undef CASES
#define main generate_main
#include "generate.c"
#undef main

#include <sys/mman.h>
#include <sys/time.h>

/* ------------------------------------------------------------------ what one run reached */

#define EDGES_MAP 65536
#define ROWS_MAP 65536
#define MAP (EDGES_MAP + ROWS_MAP)
static uint8_t map[MAP], seen[MAP];
static uint32_t touched[MAP], touched_count;          /* the map's entries this run set */
static uintptr_t previous;
static int inside;                                     /* the unit was entered, in this packet */
static long unit_from, unit_length;
static const char *unit_name;

struct pair { uint64_t read, wanted; };
static struct pair pairs[512];
static uint32_t pair_count;
static int pairs_on;

static uint64_t mixed(uint64_t x)
{
    x = (x ^ (x >> 31)) * 0x7fb5d329728ea185ULL;
    x = (x ^ (x >> 27)) * 0x81dadef4bc2dd44dULL;
    return x ^ (x >> 33);
}

static void touch(uint32_t at)
{
    if (map[at] == 0)
        touched[touched_count++] = at;
    if (map[at] < 255)
        map[at]++;
}

void __sanitizer_cov_trace_pc(void)
{
    uintptr_t here = (uintptr_t)__builtin_return_address(0);
    if (!inside)
        return;
    touch((uint32_t)(mixed(here ^ previous << 20) % EDGES_MAP));
    previous = here;
}

static void compared(uint64_t read, uint64_t wanted)
{
    if (!inside || !pairs_on || read == wanted)
        return;
    if (pair_count < sizeof pairs / sizeof pairs[0])
        pairs[pair_count++] = (struct pair){read, wanted};
    else
        pairs[next64() % pair_count] = (struct pair){read, wanted};
}
void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { compared(a, b); compared(b, a); }
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { compared(a, b); compared(b, a); }
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { compared(a, b); compared(b, a); }
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { compared(a, b); compared(b, a); }
void __sanitizer_cov_trace_const_cmp1(uint8_t c, uint8_t v) { compared(v, c); }
void __sanitizer_cov_trace_const_cmp2(uint16_t c, uint16_t v) { compared(v, c); }
void __sanitizer_cov_trace_const_cmp4(uint32_t c, uint32_t v) { compared(v, c); }
void __sanitizer_cov_trace_const_cmp8(uint64_t c, uint64_t v) { compared(v, c); }
void __sanitizer_cov_trace_cmpf(float a, float b) { (void)a; (void)b; }
void __sanitizer_cov_trace_cmpd(double a, double b) { (void)a; (void)b; }
void __sanitizer_cov_trace_switch(uint64_t v, void *given)
{
    const uint64_t *cases = given;                       /* how many, their size, then each */
    for (uint64_t i = 0; i < cases[0]; i++)
        compared(v, cases[2 + i]);
}

/* The tables of names: which row was found; every row's value is one worth writing where this one was read. */
static void row(const void *at) { touch(EDGES_MAP + (uint32_t)(mixed((uintptr_t)at) % ROWS_MAP)); }

const char *__real_tok2str(const struct tok *lp, const char *fmt, const u_int v);
const char *__wrap_tok2str(const struct tok *lp, const char *fmt, const u_int v)
{
    if (inside)
        for (const struct tok *r = lp; r != NULL && r->s != NULL; r++) {
            if (r->v == v) {
                row(r);
                break;
            }
        }
    if (inside && pairs_on)
        for (const struct tok *r = lp; r != NULL && r->s != NULL; r++)
            compared(v, r->v);
    return __real_tok2str(lp, fmt, v);
}
static void bits(const struct tok *lp, u_int v)
{
    if (inside)
        for (const struct tok *r = lp; r != NULL && r->s != NULL; r++) {
            if (r->v && (v & r->v) == r->v)
                row(r);
            else
                compared(v, v | r->v);
        }
}
char *__real_bittok2str(const struct tok *lp, const char *fmt, const u_int v);
char *__wrap_bittok2str(const struct tok *lp, const char *fmt, const u_int v) { bits(lp, v); return __real_bittok2str(lp, fmt, v); }
char *__real_bittok2str_nosep(const struct tok *lp, const char *fmt, const u_int v);
char *__wrap_bittok2str_nosep(const struct tok *lp, const char *fmt, const u_int v) { bits(lp, v); return __real_bittok2str_nosep(lp, fmt, v); }
const char *__real_tok2strary_internal(const char **lp, int n, const char *fmt, const int v);
const char *__wrap_tok2strary_internal(const char **lp, int n, const char *fmt, const int v)
{
    if (inside && v >= 0 && v < n)
        row(lp + v);
    if (inside && n > 0)
        compared((uint64_t)(uint32_t)v, next64() % (uint64_t)n);
    return __real_tok2strary_internal(lp, n, fmt, v);
}
const struct tok *__real_uint2tokary_internal(const struct uint_tokary dict[], const size_t size, const u_int v);
const struct tok *__wrap_uint2tokary_internal(const struct uint_tokary dict[], const size_t size, const u_int v)
{
    for (size_t i = 0; inside && i < size; i++) {
        if (dict[i].uintval == v)
            row(&dict[i]);
        else
            compared(v, dict[i].uintval);
    }
    return __real_uint2tokary_internal(dict, size, v);
}

/* harness/c/reach.c, built with this name for its printf: the unit is entered. */
int search_reached(const char *format, int packet, const char *unit, long from, long length)
{
    (void)format;
    (void)packet;
    if (!inside && strcmp(unit, unit_name) == 0) {
        inside = 1;
        unit_from = from;
        unit_length = length;
        previous = 0;
    }
    return 0;
}
extern int bee_reach_report;

/* ------------------------------------------------------------------ one run */

struct entry { uint8_t header[CASE_HEADER], head[CASE_PACKET]; uint32_t caplen, len, from; long length; uint8_t *bytes; };

static netdissect_options options;
static volatile unsigned long runs;

static void start_printing(void)
{
    netdissect_options *ndo = &options;
    memset(ndo, 0, sizeof *ndo);
    ndo_set_function_pointers(ndo);
    ndo->ndo_printf = bee_printf;
    ndo->program_name = "tcpdump";
    ndo->ndo_nflag = 1;
    ndo->ndo_packet_number = 1;
    ndo->ndo_snaplen = MAXIMUM_SNAPLEN;
    init_print(ndo, 0, 0);
    bee_reach_report = 1;
}

/* The packet printed as the driver's print_case prints it; 1 when it reached the unit. What it reached is in `map`. */
static int run(const struct entry *e)
{
    netdissect_options *ndo = &options;
    const uint8_t *c = e->header;
    struct pcap_pkthdr h;
    for (uint32_t i = 0; i < touched_count; i++)
        map[touched[i]] = 0;
    touched_count = pair_count = 0;
    inside = 0;
    answer_len = 0;
    ndo->ndo_vflag = c[3 + F_V];
    ndo->ndo_eflag = c[3 + F_E];
    ndo->ndo_qflag = c[3 + F_Q];
    ndo->ndo_xflag = c[3 + F_HEX];
    ndo->ndo_Xflag = c[3 + F_HEXASCII];
    ndo->ndo_Aflag = c[3 + F_ASCII];
    ndo->ndo_suppress_default_print = c[3 + F_Q] + c[3 + F_HEX] + c[3 + F_HEXASCII];
    ndo->ndo_Hflag = c[3 + F_H];
    ndo->ndo_gflag = c[3 + F_G];
    ndo->ndo_bflag = c[3 + F_B];
    ndo->ndo_Kflag = c[3 + F_K];
    ndo->ndo_Sflag = c[3 + F_S];
    ndo->ndo_tflag = c[3 + F_T];
    ndo->ndo_tstamp_precision = c[3 + F_NANO] ? PCAP_TSTAMP_PRECISION_NANO : PCAP_TSTAMP_PRECISION_MICRO;
    ndo->ndo_packettype = c[16];
    memset(&h, 0, sizeof h);
    h.ts.tv_sec = (time_t)get64(e->head + 4);
    h.ts.tv_usec = (suseconds_t)get32(e->head + 12);
    h.len = e->len;
    h.caplen = e->caplen;
    ndo->ndo_if_printer = get_if_printer((int)get32(e->head));
    uint8_t *exact = malloc(e->caplen ? e->caplen : 1);
    memcpy(exact, e->bytes, e->caplen);
    bee_reach_packet = 1;
    pretty_print_packet(ndo, &h, exact, 1);
    free(exact);
    runs++;
    return inside;
}

static uint8_t bucket(uint8_t n)
{
    return n == 0 ? 0 : n < 4 ? (uint8_t)(1u << (n - 1)) : n < 8 ? 8 : n < 16 ? 16 : n < 32 ? 32 : n < 128 ? 64 : 128;
}

static int something_new(int counts)
{
    int any = 0;
    for (uint32_t i = 0; i < touched_count; i++) {
        uint32_t at = touched[i];
        uint8_t b = counts && at < EDGES_MAP ? bucket(map[at]) : 1;
        if (b & ~seen[at]) {
            seen[at] |= b;
            any = 1;
        }
    }
    return any;
}

/* ------------------------------------------------------------------ the pool */

#define POOL_MOST 60000
static struct entry *pool;
static uint32_t pool_count;

static void pool_add(const struct entry *e)
{
    if (pool_count >= POOL_MOST)
        return;
    pool[pool_count] = *e;
    pool[pool_count].bytes = malloc(e->caplen + 1);
    memcpy(pool[pool_count].bytes, e->bytes, e->caplen);
    pool[pool_count].from = unit_from < 0 ? 0 : (uint32_t)unit_from;
    pool[pool_count].length = unit_length;
    pool_count++;
}

static void entry_case(struct buffer *out, struct entry *e)
{
    put32(e->head + 16, e->len);
    put32(e->head + 20, e->caplen);
    out->len = 0;
    add(out, e->header, CASE_HEADER);
    add(out, e->head, CASE_PACKET);
    add(out, e->bytes, e->caplen);
}

static void entry_of(struct entry *e, const uint8_t *header, const uint8_t *packet, uint8_t *bytes)
{
    memcpy(e->header, header, CASE_HEADER);
    memcpy(e->head, packet, CASE_PACKET);
    e->len = get32(packet + 16);
    e->caplen = get32(packet + 20);
    if (e->caplen > PACKET_MOST)
        e->caplen = PACKET_MOST;
    memcpy(bytes, packet + CASE_PACKET, e->caplen);
    e->bytes = bytes;
}

/* The pool's file: the cases, one after the other, each after its size. */
static void pool_load(const char *path, void (*take)(struct entry *))
{
    FILE *f = fopen(path, "rb");
    static uint8_t c[CASE_MAX], bytes[CASE_MAX];
    uint8_t size[4];
    if (f == NULL)
        return;
    while (fread(size, 1, 4, f) == 4 && get32(size) <= CASE_MAX && fread(c, 1, get32(size), f) == get32(size)) {
        struct entry e;
        if (case_check(c, get32(size)) != 0)
            break;
        entry_of(&e, c, c + CASE_HEADER, bytes);
        take(&e);
    }
    fclose(f);
}

static void take_known(struct entry *e)
{
    if (run(e) && something_new(1))
        pool_add(e);
}

/* ------------------------------------------------------------------ the changes */

/* A value the unit read, written again as the one it was compared with (or one beside it), where the packet holds it. */
static void as_wanted(struct entry *e)
{
    uint32_t places[64], widths[64], n = 0;
    if (pair_count == 0 || e->caplen <= e->from)
        return;
    struct pair p = pairs[below(pair_count)];
    if (chance(15))
        p.wanted += below(3) - 1u;
    for (uint32_t w = 1; w <= 4; w = w == 2 ? 3 : w == 3 ? 4 : w + 1) {
        uint64_t most = 1ULL << (8 * w);
        if (p.read >= most || p.wanted >= most)
            continue;
        for (uint32_t at = e->from; at + w <= e->caplen; at++) {
            uint64_t v = 0;
            for (uint32_t i = 0; i < w; i++)
                v = v << 8 | e->bytes[at + i];
            if (v == p.read) {
                uint32_t k = n < 64 ? n : below(n + 1);
                if (k < 64) {
                    places[k] = at;
                    widths[k] = w;
                }
                n++;
            }
        }
    }
    if (n == 0)
        return;
    uint32_t k = below(n < 64 ? n : 64);
    int little = chance(10);
    for (uint32_t i = 0; i < widths[k]; i++)
        e->bytes[places[k] + i] = (uint8_t)(p.wanted >> (8 * (little ? i : widths[k] - 1 - i)));
}

/* A byte or a 16-bit field given the number of bytes that follow it, or a few more or less, whole or in fours. */
static void as_length(struct entry *e)
{
    if (e->caplen < e->from + 3)
        return;
    uint32_t at = position(e->from, e->caplen - 1), wide = 1 + below(2);
    uint32_t left = e->caplen - at - wide, v = left + below(9) - 4;
    if (chance(40))
        v = below(left + 4);
    if (chance(15))
        v /= 4;
    if (wide == 2) {
        e->bytes[at] = (uint8_t)(v >> 8);
        e->bytes[at + 1] = (uint8_t)v;
    } else {
        e->bytes[at] = (uint8_t)v;
    }
}

/* Bytes of another packet of the pool, over this one's or between them. */
static void spliced(struct entry *e, uint32_t room)
{
    const struct entry *o = &pool[below(pool_count)];
    if (o->caplen <= o->from || e->caplen < e->from)
        return;
    uint32_t from = o->from + below(o->caplen - o->from), n = 1 + below(o->caplen - from);
    uint32_t at = e->from + below(e->caplen - e->from + 1);
    if (n > 64 && chance(70))
        n = 1 + below(64);
    if (chance(50)) {                                    /* between */
        if (e->caplen + n > room)
            return;
        memmove(e->bytes + at + n, e->bytes + at, e->caplen - at);
        e->caplen += n;
        e->len += n;
    } else if (at + n > e->caplen) {
        n = e->caplen - at;
    }
    memcpy(e->bytes + at, o->bytes + from, n);
}

#define ROOM 1600
static void changed(struct entry *e)
{
    uint32_t caplen = e->caplen, found[64], outer = 0;
    if (chance(60))
        outer = length_fields(e->bytes, e->from, e->length, found);
    if (chance(25))
        draw_flags(e->header);
    if (chance(3)) {
        mutate_outer(e->bytes, e->caplen, e->from, e->length);
        outer = 0;
    }
    for (int i = 1 + (int)below(chance(70) ? 3 : 8); i > 0; i--)
        switch (below(12)) {
        case 0: case 1: case 2: case 3: case 4: as_wanted(e); break;
        case 5: case 6: as_length(e); break;
        case 7: case 8: spliced(e, ROOM); break;
        default: mutate(e->bytes, &e->caplen, &e->len, e->from, ROOM); break;
        }
    if (e->len < e->caplen)
        e->len = e->caplen;
    /* The outer fields that carry the unit's length follow the packet's. */
    for (; outer > 0 && e->caplen != caplen; outer--) {
        uint8_t *field = e->bytes + found[outer - 1];
        uint32_t v = ((uint32_t)field[0] << 8 | field[1]) + e->caplen - caplen;
        field[0] = (uint8_t)(v >> 8);
        field[1] = (uint8_t)v;
    }
}

static unsigned long last_runs = 1;
static void watch(int signal_number)
{
    (void)signal_number;
    if (runs == last_runs)                               /* no run ended since the last look: this one does not end */
        _exit(9);
    last_runs = runs;
}

/* One child: from the corpus and the pool's file, for some seconds. */
static void child(const char *path, time_t until)
{
    static uint8_t bytes[CASE_MAX];
    struct itimerval every = {{1, 0}, {1, 0}};
    pool = calloc(POOL_MOST, sizeof *pool);
    start_printing();
    signal(SIGALRM, watch);
    setitimer(ITIMER_REAL, &every, NULL);
    for (uint32_t i = 0; i < point_count; i++) {
        struct entry e;
        entry_of(&e, tests[points[i].test].header, tests[points[i].test].packets[points[i].packet].at, bytes);
        take_known(&e);
    }
    pool_load(path, take_known);
    if (pool_count == 0)
        _exit(4);
    FILE *f = fopen(path, "ab");
    struct buffer c = {0};
    while (time(NULL) < until) {
        const struct entry *parent = &pool[chance(50) ? pool_count - 1 - below(pool_count < 40 ? pool_count : 40) : below(pool_count)];
        struct entry e;
        static struct pair kept[512];
        uint32_t kept_count;
        pairs_on = 1;
        run(parent);
        pairs_on = 0;
        kept_count = pair_count;
        memcpy(kept, pairs, sizeof kept);
        for (int i = 0; i < 200; i++) {
            if (shape != NULL && chance(5)) {            /* a packet of the unit's shape, new */
                static struct made_packet m;
                shape->make(&m);
                e = *parent;
                draw_flags(e.header);
                e.header[16] = 0;
                put32(e.head, m.linktype);
                e.caplen = e.len = m.n;
                e.from = m.from;
                e.length = -1;
                memcpy(bytes, m.b, m.n);
            } else {
                e = *parent;
                if (e.caplen > PACKET_MOST - ROOM)
                    break;
                memcpy(bytes, e.bytes, e.caplen);
            }
            e.bytes = bytes;
            pair_count = kept_count;
            memcpy(pairs, kept, sizeof kept);
            changed(&e);
            if (run(&e) && something_new(1)) {
                uint8_t size[4];
                pool_add(&e);
                entry_case(&c, &e);
                put32(size, (uint32_t)c.len);
                fwrite(size, 1, 4, f);
                fwrite(c.data, 1, c.len, f);
                fflush(f);
            }
        }
    }
    printf("%s: %lu runs, %u packets in the pool\n", unit_name, runs, pool_count);
    fflush(stdout);
    _exit(0);
}

/* ------------------------------------------------------------------ the choice */

static struct entry *candidates;
static uint32_t candidate_count;
static void take_candidate(struct entry *e)
{
    candidates = realloc(candidates, (candidate_count + 1) * sizeof *candidates);
    candidates[candidate_count] = *e;
    candidates[candidate_count].bytes = malloc(e->caplen + 1);
    memcpy(candidates[candidate_count].bytes, e->bytes, e->caplen);
    candidate_count++;
}

static int by_size(const void *a, const void *b)
{
    const struct entry *x = a, *y = b;
    return x->caplen != y->caplen ? (x->caplen < y->caplen ? -1 : 1) : memcmp(x->bytes, y->bytes, x->caplen);
}

static uint8_t *shared;                                  /* seen, across the processes */

/* What the packets given reach, each in a process of its own; `only_new`: 1 when this one reaches something not seen. */
static int reaches(const struct entry *e, int keep_it)
{
    int status;
    pid_t pid = fork();
    if (pid == 0) {
        alarm(2);
        start_printing();
        if (!run(e))
            _exit(1);
        int fresh = 0;
        for (uint32_t i = 0; i < touched_count; i++)
            fresh |= !shared[touched[i]];
        for (uint32_t i = 0; keep_it && fresh && i < touched_count; i++)
            shared[touched[i]] = 1;
        _exit(fresh ? 0 : 1);
    }
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static uint32_t counted(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < MAP; i++)
        n += shared[i];
    return n;
}

static void put16(struct buffer *b, uint32_t v)
{
    uint8_t two[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    add(b, two, 2);
}

static void write_whole(const char *path, const struct buffer *b)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL || fwrite(b->data, 1, b->len, f) != b->len || fclose(f) != 0)
        fail("cannot write the packets chosen");
}

static int join(const char *out, char **files, int count)
{
    struct buffer all = {0};
    uint32_t sum = 0;
    add(&all, "BEEC\0\0\0\0", 8);
    for (int i = 0; i < count; i++) {
        size_t n;
        uint8_t *one = slurp(files[i], &n);
        if (n < 8 || memcmp(one, "BEEC", 4) != 0)
            fail("a file to join is not a corpus");
        sum += get32(one + 4);
        add(&all, one + 8, n - 8);
    }
    put32(all.data + 4, sum);
    write_whole(out, &all);
    printf("%u packets found, %zu bytes\n", sum, all.len);
    return 0;
}

static int choose(const char *path, const char *out)
{
    static uint8_t bytes[CASE_MAX];
    struct buffer all = {0}, c = {0};
    uint32_t taken = 0, before;
    shared = mmap(NULL, MAP, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    add(&all, "BEEC\0\0\0\0", 8);
    for (uint32_t i = 0; i < point_count; i++) {
        struct entry e;
        entry_of(&e, tests[points[i].test].header, tests[points[i].test].packets[points[i].packet].at, bytes);
        if (points[i].test < upstream_count)
            reaches(&e, 1);
        else
            take_candidate(&e);
    }
    before = counted();
    pool_load(path, take_candidate);
    qsort(candidates, candidate_count, sizeof *candidates, by_size);
    for (uint32_t i = 0; i < candidate_count; i++) {
        struct entry *e = &candidates[i];
        char name[80];
        uint8_t size[4];
        if (!reaches(e, 0))
            continue;
        entry_case(&c, e);
        if (case_check(c.data, c.len) != 0 || !reference_takes(c.data, c.len))
            continue;
        reaches(e, 1);
        snprintf(name, sizeof name, "found-%s-%u", unit_name, ++taken);
        put16(&all, (uint32_t)strlen(name));
        add(&all, name, strlen(name));
        put16(&all, 0);
        put32(size, (uint32_t)c.len);
        add(&all, size, 4);
        add(&all, c.data, c.len);
    }
    put32(all.data + 4, taken);
    write_whole(out, &all);
    printf("%s: upstream's packets reach %u, with %u found (of %u, %zu bytes) %u\n", unit_name, before, taken, candidate_count, all.len, counted());
    return 0;
}

int main(int argc, char **argv)
{
    int picking = argc == 5 && strcmp(argv[1], "--pick") == 0;
    if (argc >= 4 && strcmp(argv[1], "--join") == 0)
        return join(argv[2], argv + 3, argc - 3);
    if (!picking && argc != 4)
        fail("usage: search <unit> <seconds> <pool>, or search --pick <unit> <pool> <out>");
    unit_name = argv[picking ? 2 : 1];
    load_corpus();
    load_reach(unit_name);
    for (size_t i = 0; i < sizeof shapes / sizeof shapes[0]; i++)
        if (strcmp(shapes[i].unit, unit_name) == 0)
            shape = &shapes[i];
    if (point_count == 0)
        fail("no packet of the corpus reaches this unit");
    if (picking)
        return choose(argv[3], argv[4]);
    time_t end = time(NULL) + atol(argv[2]);
    for (uint64_t round = 1; time(NULL) < end; round++) {
        pid_t pid = fork();
        if (pid == 0) {
            state = round * 0x9e3779b97f4a7c15ULL ^ (uint64_t)time(NULL) << 20 ^ (uint64_t)getpid();
            time_t until = time(NULL) + 15;
            child(argv[3], until < end ? until : end);
        }
        int status;
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 4)
            fail("no packet of the corpus runs");
    }
    return 0;
}
