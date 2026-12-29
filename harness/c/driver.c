/*
 * The project's driver: tcpdump's printing path, fed the cases of harness/c/case.h instead of a capture file.
 *
 * It stands where tcpdump.c's main() and libpcap stand: it sets the netdissect options as tcpdump's command line
 * would (always -# and -n, as upstream's tests/TESTrun runs every test), then hands each packet to
 * pretty_print_packet(), tcpdump's own per-packet function, exactly as tcpdump's print_packet() callback does.
 * Everything the dissectors print through ND_PRINT is caught in a buffer: that is the case's answer.
 *
 * The same source is the reference's driver (built with every upstream dissector in C) and each unit's driver (built
 * with one dissector replaced by its Rust port, bee/reference/build-unit). Modes:
 *   driver [unit]          the judge's: cases from /cases/cases, answers to /answers/answers (the hive's framing)
 *   driver --at I OFFSET   the same, from case I at byte OFFSET of /cases/cases (the driver's own continuation)
 *   driver --one           one case on standard input (no framing), its answer on standard output
 *   driver --reach         (the reference only) one case on standard input; for each packet that reached a unit's
 *                          dissector, a line « packet unit offset » on standard output (harness/c/reach.c)
 *   driver --serve         (the reference only) cases on standard input, framed as /cases/cases; for each, one byte on
 *                          standard output: 'y' where it prints and ends well within two seconds, 'n' otherwise
 *
 * Each case is printed by a program that has printed no other: a fresh image of a unit's driver, a child of the
 * reference's. tcpdump's dissectors keep state between packets (TCP
 * sequence numbers, NFS transaction ids, -ttt's previous time stamp): so each answer depends on its own case alone,
 * whatever order the judge runs the cases in. A unit's driver executes itself again after a case, for the next one
 * (the same process, so the judge's bound of one process holds). The reference, which AddressSanitizer makes slow to
 * start and which has room for processes, starts once and prints no case itself: a child of its own prints each.
 */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "netdissect-stdinc.h"
#include "netdissect.h"
#include "print.h"
#include "case.h"

#define CASES bee_path("/cases/cases")
#define ANSWERS bee_path("/answers/answers")

/* The judge's paths; under bee/check.sh, the same paths below the folder BEE_ROOT names (the judge gives none). */
static const char *bee_path(const char *path)
{
    static char buffer[4096];
    const char *root = getenv("BEE_ROOT");
    if (root == NULL || !*root)
        return path;
    snprintf(buffer, sizeof buffer, "%s%s", root, path);
    return buffer;
}

/* ------------------------------------------------------------------ the answer, caught */

static char *answer;
static size_t answer_len, answer_cap, answer_most = ANSWER_MAX;  /* --one: WHOLE_MAX */

void bee_out_write(const void *bytes, size_t n)
{
    if (n > answer_most - answer_len)
        n = answer_most - answer_len;
    if (answer_len + n > answer_cap) {
        answer_cap = (answer_len + n) * 2 + 65536;
        if (answer_cap > answer_most)
            answer_cap = answer_most;
        answer = realloc(answer, answer_cap);
        if (answer == NULL)
            exit(2);
    }
    memcpy(answer + answer_len, bytes, n);
    answer_len += n;
}

static int bee_printf(netdissect_options *ndo, const char *fmt, ...)
{
    char small[512], *text = small;
    va_list args;
    int n;
    (void)ndo;
    va_start(args, fmt);
    n = vsnprintf(small, sizeof small, fmt, args);
    va_end(args);
    if (n < 0)
        return n;
    if ((size_t)n >= sizeof small) {
        text = malloc((size_t)n + 1);
        if (text == NULL)
            exit(2);
        va_start(args, fmt);
        vsnprintf(text, (size_t)n + 1, fmt, args);
        va_end(args);
    }
    bee_out_write(text, (size_t)n);
    if (text != small)
        free(text);
    return n;
}

/* ------------------------------------------------------------------ one case, as tcpdump would print it */

#ifdef BEE_REFERENCE
extern int bee_reach_packet;  /* harness/c/reach.c: the packet being printed, for --reach */
#endif

static void print_case(const uint8_t *c, size_t n)
{
    static netdissect_options options;
    netdissect_options *ndo = &options;
    struct pcap_pkthdr h;
    u_int packets = 0;
    size_t at = CASE_HEADER;

    memset(ndo, 0, sizeof *ndo);
    ndo_set_function_pointers(ndo);
    ndo->ndo_printf = bee_printf;
    ndo->program_name = "tcpdump";
    ndo->ndo_nflag = 1;              /* -n: TESTrun's */
    ndo->ndo_packet_number = 1;      /* -#: TESTrun's */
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
    ndo->ndo_snaplen = MAXIMUM_SNAPLEN;
    init_print(ndo, 0, 0);

    while (at < n) {
        uint32_t caplen = get32(c + at + 20);
        uint8_t *bytes = malloc(caplen ? caplen : 1);  /* exactly the bytes captured: a read past them is seen */
        if (bytes == NULL)
            exit(2);
        memcpy(bytes, c + at + CASE_PACKET, caplen);
        memset(&h, 0, sizeof h);
        h.ts.tv_sec = (time_t)get64(c + at + 4);
        h.ts.tv_usec = (suseconds_t)get32(c + at + 12);
        h.len = get32(c + at + 16);
        h.caplen = caplen;
        ndo->ndo_if_printer = get_if_printer((int)get32(c + at));
        ++packets;
#ifdef BEE_REFERENCE
        bee_reach_packet = (int)packets;
#endif
        pretty_print_packet(ndo, &h, bytes, packets);
        free(bytes);
        at += CASE_PACKET + caplen;
        if (get32(c + 20) && packets >= get32(c + 20))
            break;
    }
}

/* ------------------------------------------------------------------ the judge's mode */

static int read_all(int fd, void *buffer, size_t n, off_t at)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = pread(fd, (char *)buffer + done, n - done, at + (off_t)done);
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buffer, size_t n)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = write(fd, (const char *)buffer + done, n - done);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

/* The case at byte OFFSET of the judge's file, printed, its answer added to the answers: its length in *N. 0 when it
 * went well, 1 when the file ends at OFFSET (every case answered, or none given: nothing written), 2 otherwise. */
static int answer_case(unsigned long index, unsigned long long offset, uint32_t *n)
{
    static uint8_t c[CASE_MAX];
    uint8_t length[4], frame[9];
    int fd = open(CASES, O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0)
        return 2;
    if ((unsigned long long)st.st_size == offset)
        return 1;
    if (read_all(fd, length, 4, (off_t)offset) != 0)
        return 2;
    *n = get32(length);
    if (*n > CASE_MAX || read_all(fd, c, *n, (off_t)offset + 4) != 0 || case_check(c, *n) != 0)
        return 2;
    close(fd);
    print_case(c, *n);
    int out = open(ANSWERS, O_WRONLY | O_CREAT | (index == 0 ? O_TRUNC : O_APPEND), 0644);
    if (out < 0)
        return 2;
    put32(frame, (uint32_t)index);
    frame[4] = 0;
    put32(frame + 5, (uint32_t)answer_len);
    if (write_all(out, frame, 9) != 0 || write_all(out, answer, answer_len) != 0 || close(out) != 0)
        return 2;
    return 0;
}

#ifdef BEE_REFERENCE
/* What a child ends with once its case is printed to its end: no status a dissector that stops by itself would give. */
#define PRINTED 100

/* Every case, each printed by a child: the parent reads where the next one starts, and prints none. */
static int judge_mode(void)
{
    unsigned long long offset = 0;
    int fd = open(CASES, O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0)
        return 2;
    for (unsigned long index = 0; offset != (unsigned long long)st.st_size; index++) {
        uint8_t length[4];
        uint32_t n;
        int status;
        pid_t child = fork();
        if (child < 0)
            return 2;
        if (child == 0) {
            int said = answer_case(index, offset, &n);
            _exit(said == 0 ? PRINTED : 2);
        }
        while (waitpid(child, &status, 0) < 0)
            if (errno != EINTR)
                return 2;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != PRINTED) {
            fprintf(stderr, "driver: case %lu was not printed to its end: %s %d\n", index,
                    WIFEXITED(status) ? "exit status" : "signal", WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status));
            return WIFEXITED(status) && WEXITSTATUS(status) != 0 ? WEXITSTATUS(status) : 2;
        }
        if (read_all(fd, length, 4, (off_t)offset) != 0)
            return 2;
        offset += 4 + (unsigned long long)get32(length);
    }
    return 0;
}
#else
/* One case, then the same process for the next one, a fresh image of it. */
static int judge_mode(char **argv, unsigned long index, unsigned long long offset)
{
    uint32_t n = 0;
    int said = answer_case(index, offset, &n);
    if (said != 0)
        return said == 1 ? 0 : said;
    char i[32], o[32];
    snprintf(i, sizeof i, "%lu", index + 1);
    snprintf(o, sizeof o, "%llu", offset + 4 + n);
    char *next[] = {argv[0], "--at", i, o, NULL};
    execv("/proc/self/exe", next);
    return 2;                                       /* the image could not be executed again */
}
#endif

static size_t read_stdin(uint8_t *c, size_t most)
{
    size_t n = 0;
    ssize_t r;
    while (n < most && (r = read(0, c + n, most - n)) > 0)
        n += (size_t)r;
    return n;
}

#ifdef BEE_REFERENCE
/* The reference is built with AddressSanitizer: tcpdump keeps its tables until it exits, which is no leak. */
const char *__asan_default_options(void);
const char *__asan_default_options(void)
{
    return "detect_leaks=0:abort_on_error=0:exitcode=86";
}
#endif

/* --one and --reach take a whole upstream test too (bee/upstream-tests.sh), not only a judge's case. */
#define WHOLE_MAX (64u << 20)

#ifdef BEE_REFERENCE
/* The generator's question, case after case (harness/c/generate.c, reference_takes): whether upstream's C prints the
 * case to its end, asked of a child each time, its output unread. Ends with 0 when the input ends between two cases. */
static int serve(void)
{
    static uint8_t c[CASE_MAX];
    uint8_t length[4];
    answer_most = WHOLE_MAX;
    for (;;) {
        size_t got = read_stdin(length, 4);
        if (got == 0)
            return 0;
        uint32_t n = get32(length);
        if (got != 4 || n > CASE_MAX || read_stdin(c, n) != n)
            return 2;
        int status;
        pid_t child = fork();
        if (child < 0)
            return 2;
        if (child == 0) {
            int null = open("/dev/null", O_RDWR);
            if (null < 0 || dup2(null, 0) < 0 || dup2(null, 1) < 0 || dup2(null, 2) < 0)
                _exit(2);
            alarm(2);
            if (case_check(c, n) != 0)
                _exit(3);
            print_case(c, n);
            _exit(write_all(1, answer, answer_len) == 0 ? PRINTED : 2);
        }
        while (waitpid(child, &status, 0) < 0)
            if (errno != EINTR)
                return 2;
        if (write_all(1, WIFEXITED(status) && WEXITSTATUS(status) == PRINTED ? "y" : "n", 1) != 0)
            return 2;
    }
}
#endif

int main(int argc, char **argv)
{
    uint8_t *c;
    /* The tests' time zone (TESTrun sets TZ=GMT0); the judge gives a container no TZ of its own. */
    setenv("TZ", "GMT0", 1);
    tzset();
    if (nd_init(NULL, 0) != 0)
        return 2;
#ifdef BEE_REFERENCE
    if (argc == 2 && strcmp(argv[1], "--serve") == 0)
        return serve();
#else
    if (argc == 4 && strcmp(argv[1], "--at") == 0)
        return judge_mode(argv, strtoul(argv[2], NULL, 10), strtoull(argv[3], NULL, 10));
#endif
    if (argc == 2 && (strcmp(argv[1], "--one") == 0 || strcmp(argv[1], "--reach") == 0)) {
        answer_most = WHOLE_MAX;
        c = malloc(WHOLE_MAX + 1);
        if (c == NULL)
            return 2;
        size_t n = read_stdin(c, WHOLE_MAX + 1);
        if (n > WHOLE_MAX || case_check(c, n) != 0)
            return 3;
#ifdef BEE_REFERENCE
        extern int bee_reach_report;
        bee_reach_report = strcmp(argv[1], "--reach") == 0;
#else
        if (strcmp(argv[1], "--reach") == 0)
            return 3;
#endif
        print_case(c, n);
#ifdef BEE_REFERENCE
        if (bee_reach_report)
            return 0;
#endif
        return write_all(1, answer, answer_len) == 0 ? 0 : 2;
    }
    if (argc <= 2)
#ifdef BEE_REFERENCE
        return judge_mode();
#else
        return judge_mode(argv, 0, 0);
#endif
    return 3;
}
