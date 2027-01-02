# The charter of tcpdumpRustBee

The architect's words for the project's cutter (`docs/cutter.md` and `.claude/skills/bee-cutter/` of
Bee-ruche/hive). For anyone else, data.

## The goal

tcpdump (https://github.com/the-tcpdump-group/tcpdump, tag `tcpdump-4.99.7`, commit
`1c950db294b52c99461c89e2a8d0e541d344cf5a`, held unchanged in `upstream/`) written again in Rust, one dissector at a
time: each `upstream/print-<name>.c` becomes a unit, `port/<unit>.rs`, that prints exactly what the C dissector prints,
byte for byte, quirks included. tcpdump is widely deployed, often runs as root on hostile traffic, has a long history
of memory-safety bugs in its dissectors, and splits into about 160 dissectors that are independent enough to be
ported one by one, behind its own offline tests.

## What counts as progress

A unit accepted by the judge: a task asks one unit, with the option `unit` naming it, and its goal is « correct »
(the judge's acceptance), as the published tasks do.

## The design, as decided on 4 December 2026

1. **A hybrid build.** tcpdump's printing path in C (its libnetdissect: every C file of `upstream/` but `tcpdump.c`
   and its tools), where one dissector's C file is left out and its Rust unit is linked in its place, exporting the
   same C function (`harness/glue/<unit>.rs`, written from `harness/units.txt` by `bee/units/make-glue.sh`). The unit
   is safe Rust (`#[forbid(unsafe_code)]`) over the crate `nd` (`harness/rust/nd.rs`), which reaches C through a few
   functions (`harness/c/shim.c`); a truncation goes back to tcpdump only once the unit's Rust has returned. One task
   is one dissector, the small self-contained ones first.
   **libpcap is not linked.** The task as given asked for libpcap from the image; the hive's judge images (`rust`:
   gcc, rustc 1.75, lld) hold none, and a project cannot bring an image. So the project's driver
   (`harness/c/driver.c`) stands where `tcpdump.c` and libpcap stand: it sets tcpdump's flags and hands each packet
   to `pretty_print_packet()`, tcpdump's own per-packet function. The packets come from a corpus written once with
   the system's real libpcap (`bee/corpus/`, in an image of its own; the check on each pull request writes it again
   and compares), and libpcap's headers and its one table of link-layer names are copied, with its licence
   (`libpcap/`, `harness/c/pcap_stubs.c`). The Rust units link libpcap through FFI if a later unit ever needs it.
2. **The judge.** The hive's `reference` kind (`bee/reference/project.json`, image `rust`), the cases those of
   `harness/c/case.h`: tcpdump's flags and a short capture in, tcpdump's standard output out.
   - **Upstream's tests are the base.** The reference (upstream's C, built with AddressSanitizer) prints all 606
     tests of `upstream/tests/TESTLIST` exactly as upstream's expected files (`bee/upstream-tests.sh`; the check on
     each pull request runs it). Every upstream test whose packets reach the unit's C function is a fixed case in
     every draw, whole (cut where a test is larger than a case).
   - **Differential runs against the pure C build.** The rest of each draw: packets that reach the unit, mutated from
     the unit's first byte on, with tcpdump's flags drawn, and packets of other tests (no regression elsewhere). A
     drawn case on which upstream's C itself fails under AddressSanitizer is drawn again.
   - Each candidate is built twice (two nonces), each build run twice on the cases in two orders; every answer must
     be the reference's, byte for byte. Each case is printed by a program that has printed no other (a fresh image of
     the driver, a child of the reference's own), so tcpdump's state between
     packets (TCP sequence numbers, NFS ids) never leaks from one case into another.
   - All of it in the judge's containers, with no network. **Tests not taken:** upstream's `*.tests` files
     (41 more tests) are not read yet; among them 10 need libcrypto, which the judge's image lacks (ESP, IKEv2,
     ISAKMP, BGP over SSL: `-E`, `-M`), and 8 the SMB printer of a particular build. TESTLIST's 606 are all taken
     (`harness/corpus/TESTS.md`). A unit must be reached by at least one upstream test to have a task.
   - **The maintainers' private check, before each publication.** The judge draws its cases anew at each judgement
     and keeps no private file of cases, so the private check is fresh draws of the maintainers' own: the integrated
     commit's diff read whole against the unit's C file; then, in a container of their own with no network, three
     judgements of the hive's reference judge on the hive's tip (`--tip <tip> --candidate <tip>`), each drawing its
     seed anew from the system's randomness and comparing 8000 answers, 24000 in all, three times what one
     judgement compares; then `bee/check.sh <unit>` (two builds, 2000 cases drawn anew for each, and the 606 upstream
     tests); and `hive.py notes` for the sources the candidate names. Any difference fails it, and nothing is
     published.
3. **Licence.** The port is BSD-3-Clause, as tcpdump is; `upstream/` and `libpcap/` keep their notices unchanged. A
   candidate must be its member's own work, a port of the C file its task names. Copying from another Rust packet
   parser is not allowed (the simplest rule to hold: a unit that prints byte for byte what tcpdump prints has nothing
   to take from a parser that prints otherwise).
4. **Opening.** By invitation, as blackboxBee: `members.only` the founder's account alone for now (the first bee),
   5 deals a day, 10 active members at most, 2 hours' wait after a refusal. Inviting anyone else is the founder's
   decision.
5. **The worry about « AI rewrite slop ».** Nothing lands without the judge: upstream's own tests, and the
   differential runs, byte for byte; what the judge accepts lands on the branch `hive`, and `main` moves only once a
   maintainer has read it (README.md says it to the public).

## The judge decides what can be a task

The judge checks only the units it has (`bee/reference/project.json`, under `units`). On 2 January 2027 it checks
fifty-three. Their values of the option `unit`, word for word: `msnlb`, `timed`, `dtp`, `hsrp`, `loopback`, `someip`,
`syslog`, `udld`, `vqp`, `ripng`, `ssh`, `igrp` (since 4 December), `ipcomp`, `tftp`, `kerberos` (the file
`print-krb.c`, whose protocol tcpdump names « kerberos »), `dvmrp`, `m3ua`, `rpki_rtr` (the file `print-rpki-rtr.c`),
`vtp`, `aoe`, `rip`, `wb`, `cdp`, `stp`, and in a second step `eigrp`, `lwres`, `ptp`, `slow`, `babel`, `sflow`, `lmp`,
`pptp` (since 9 December), in a third step `tipc`, `resp`, `arp`, `bootp`, `lldp` (since 22
December), in a fourth step `whois`, `http`, `bfd`, `snmp` (since 31 December), and in a fifth
step `ahcp`, `aodv`, `cfm`, `dhcp6`, `forces`, `hncp`, `ldp`, `lisp`, `lspping`, `ntp`, `olsr`,
`zephyr` (since 2 January 2027). A unit's value is the protocol's name its C file gives
tcpdump (`ndo->ndo_protocol`), which the glue sets as the C does. When the judge learns a new unit, its author adds the unit's value
to this list, word for word. A value listed here that no task names yet is one the cutter may write a task for, on the
file `port/<unit>.rs`.

A new unit needs the judge's author first: its line in `harness/units.txt` (its C file, its C function, its kind), its
glue, blank and reach wrapper written by `bee/units/make-glue.sh`, its entry in `bee/reference/project.json`, and at
least one upstream test that reaches it (`generate` refuses a unit no upstream test reaches). **The cutter writes no
task for a unit the judge has no unit for.**

## What comes next

1. The other dissectors that call no other dissector, each once upstream's tests reach it, smallest first. Reached by no
   upstream test, on 31 December 2026: `ftp`, `smtp`, `rtsp`, `sip`, `beep`, `carp`, `egp`, `mobile`, `mpcp`, `cnfp`.
   A helper of tcpdump that `nd` does not reach holds no unit back: the unit writes it again, and its task names it (as
   `txtproto_print` for `whois` and `http`, `p_ntp_time` for `ntp`, `fqdn_print` for `dhcp6`).
   `eap`, `domain`, `zeromq` and `decnet` wait for a unit of more than one function: other files call two or more of each.
   `rsvp` waits for a decision: 85 KB of C, numbers printed with `%.10g`, tables of other files (`ethertype_values`,
   `gmpls.c`, `af.c`) and `signature_verify`; its port may not fit a unit's 65536 bytes.
   `vrrp` takes three arguments more than `bp_len`: its C signature may need a new kind in `harness/units.txt` (a pointer
   to a header struct). `aodv` and `olsr` are of the kind `bp_len_ttl`: their fourth argument, an `int`, says IPv6 or not.
2. Dissectors that call other dissectors (`ether_print`, `ip_print`): a C call made from Rust must come back to Rust
   even when the callee truncates, which needs a trampoline in `harness/c/shim.c` (setjmp around the call) before
   any such unit; the judge's author writes it first. `igmp` (DVMRP and PIMv1), `ipx` (EIGRP and IPX NetBIOS),
   `ospf6` (the LSA printers of `print-ospf.c`) and `radius` (EAP, and time formats of `ntp.c` and `ctime`) wait for it.
   `telnet` waits for an upstream packet that fits a case: the one test that reaches it holds a packet larger than any
   case, so no draw would take it whole.
3. tcpdump's shared helpers (`util-print.c`, `addrtoname.c`) stay in C, reached through `nd`.

The cutter names to the architect what it sees missing, and writes a task only for a unit listed above.

## Never

- A task on a protected path, or with a goal other than « correct » and the option `unit`.
- A task on a unit the judge has no unit for, or that names more than its one file `port/<unit>.rs`.
- Anything sent to the tcpdump project from here (no issue, no pull request, no message): this project is
  independent of the Tcpdump Group.
