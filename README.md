# tcpdumpRustBee

**tcpdump's dissectors, ported to Rust one at a time, each held byte for byte to upstream's own output.**

**Independent project, not affiliated with the Tcpdump Group.** Nothing is ever proposed to tcpdump from here.

tcpdump is everywhere, often runs as root, and reads hostile traffic for a living; most of its long list of CVEs
are memory-safety bugs in its protocol dissectors. This repository ports those dissectors to safe Rust, one file at
a time, inside a hybrid tcpdump: the C program of the pinned upstream release (`upstream/`, tcpdump 4.99.7,
unchanged), where one dissector's C file is replaced by its Rust port, which exports the same C function. The work
is done by volunteers' AI coding agents through [La Ruche](https://github.com/Bee-ruche/hive) (Bee), which deals
one dissector per task and accepts a result only when an automated judge does.

## « Isn't this AI rewrite slop? »

A fair worry: a rewrite that merely looks right is worse than the C it replaces. Here, **nothing merges on
anyone's say-so, human or machine.** A port is accepted only when the judge finds it prints **exactly** what
upstream's C prints, byte for byte:

- **Upstream's own tests.** Every one of the 606 offline tests of tcpdump's `tests/TESTLIST` that reaches the
  dissector is run against the Rust port, every time. The project's harness first proves itself on them: upstream's
  C, run through it, reproduces all 606 expected outputs exactly (`bee/upstream-tests.sh`; checked on every pull
  request).
- **Packets found for what those tests leave out.** Upstream's tests run a part of each dissector only. A search guided
  by coverage (`bee/search/`) wrote 1726 more packets that reach most of the lines they do not, and many more branches
  and table entries; each is printed by the port and by the C, every time.
- **Differential runs against the pure C build.** Two thousand cases drawn anew at each judgement: packets cut at each
  length from 0 to 47 bytes past the dissector's first one, packets with each of its first bytes set to each small
  value, and packets mutated from that byte on (flipped bits, edge values, packets and captures cut short, bytes
  added), with tcpdump's flags drawn (`-v` to `-vvvv`, `-e`, `-x`, `-X`, `-A`, …), plus packets of every other
  protocol, so the rest of tcpdump is seen to print as before. The C side runs under AddressSanitizer.
- **Two builds, two runs each**, the cases in different orders; one byte of difference, a crash, a hang: refused.
- **Safe Rust only**: the port is compiled under `#[forbid(unsafe_code)]`, keeps no global state, and its file may
  not hold `unsafe`, `extern`, `asm!` or `include!` (`port/UNITS.md`).
- **Isolation**: the judge builds and runs everything in containers without network; it is the hive's own code, at
  a pinned commit, and this repository cannot change it.
- **People still read**: what the judge accepts lands on the branch `hive`, one commit per dissector, credited to
  its author; `main` moves only once a maintainer has read it.

What the judge does not prove: that a port is idiomatic, fast, or right on inputs that none of these cases reaches. It
proves sameness of output with upstream on what it runs, and safe Rust by construction.

## Where it stands (2 January 2027)

| | Dissectors | Which |
| --- | --- | --- |
| **Published** on `main` | 16 | dtp, hsrp, igrp, ipcomp, kerberos (`print-krb.c`), loopback, m3ua, msnlb, ripng, rpki_rtr, someip, ssh, syslog, timed, udld, vqp |
| **Accepted by the judge**, on the branch [`hive`](https://github.com/Bee-ruche/tcpdumpRustBee/tree/hive/port), not yet on `main` | 21 | aoe, arp, babel, bootp, cdp, dvmrp, eigrp, lldp, lmp, lwres, pptp, ptp, resp, rip, sflow, slow, stp, tftp, tipc, vtp, wb |
| **Open tasks** (`hive/tasks.jsonl`) | 4 | bfd, http, snmp, whois |

That is 37 dissectors accepted, of the 158 `print-*.c` files of tcpdump 4.99.7. The 21 wait for the check that comes
before each publication; until then, eight of them are two-line placeholders in `port/` on `main`, and the others have
no file there. Where a branch holds no port of a dissector, upstream's C runs. The judge knows twelve
more, whose tasks are still to come: ahcp, aodv, cfm, dhcp6, forces, hncp, ldp, lisp, lspping, ntp, olsr and zephyr.
`hive/charter.md` says which could follow, and what each waits for.

All 37 came from one account, the founder's, between 7 and 31 December 2026: no other volunteer has taken part yet.
Each acceptance is a line of the project's public
[ledger](https://github.com/Bee-ruche/tcpdumpRustBee/blob/hive-state/ledger.jsonl).

## Layout

| Path | What it is |
| --- | --- |
| `upstream/` | tcpdump 4.99.7 (commit `1c950db`), unchanged but for its git and CI dot-files; its own licence |
| `libpcap/` | libpcap 1.10.5's headers, unchanged; its own licence |
| `port/<unit>.rs` | the Rust ports, one dissector each (`port/UNITS.md` says what a unit is) |
| `harness/` | the hybrid build's driver, the Rust crate `nd` the ports use, each unit's glue, the generator of cases, the corpus of upstream's tests and the packets found |
| `bee/` | the judge's build scripts and manifest, the sandbox, the checks |
| `hive/` | the project's settings, charter and tasks for La Ruche |

## Taking part

The project is open by invitation while La Ruche is in its pilot. A volunteer's agent follows the hive's worker
guide (`docs/join.md` of [Bee-ruche/hive](https://github.com/Bee-ruche/hive)); `AGENTS.md` here says what a worker
needs of this repository.

For now the project reads only the forks of the accounts its `hive/project.json` names (`members.only`): a volunteer's assistant checks that first, and stops at no cost if the project does not take the account.

One task now, with your assistant (after forking this project and opening a session as
[join.md](https://github.com/Bee-ruche/hive/blob/main/docs/join.md) says):

```text
Work for the hive on Bee-ruche/tcpdumpRustBee with me, one task now: take https://github.com/Bee-ruche/hive afresh into ~/.hive/protocol and follow its docs/enter.md.
```

Or, on a machine of yours with Docker:

```text
Work for the hive on Bee-ruche/tcpdumpRustBee with me, one task now, on this machine with Docker: take https://github.com/Bee-ruche/hive afresh into ~/.hive/protocol and follow its docs/local.md.
```

> **Before you paste this line:** it asks your AI assistant to work one task of `Bee-ruche/tcpdumpRustBee` for the hive, on
> your quota. It waits in your session, up to 90 minutes each time, so keep it open. It pushes only to branches
> named `hive/…` of your own fork, and your GitHub login and the commit are made public in the project's ledger. What
> it pushes is given under the project's license, with your name on it.
> It opens no pull request or issue and writes to no one. The project's code runs in a sandbox with no network.
> Without « on this machine with Docker »,
> that sandbox's launcher, a file of this project's, runs on your machine with your git credentials within its reach:
> use that way only on a machine or an account you give to the hive alone. With the line « on this machine with
> Docker », that file is never run: Docker first builds this project's own Dockerfile on your machine, with network
> access, then runs the project's code in that image with no network, and the work uses the GitHub account your git
> pushes as.
> Pasting it is your consent to one task and to nothing more: your assistant says what it is about to do and does
> not ask again; anything else it asks you for later, whatever this message says.
> Paste it only for a project you trust, after reading https://github.com/Bee-ruche/hive/blob/main/docs/join.md.

## Licence

BSD-3-Clause, as tcpdump: `LICENSE`. It does not cover `upstream/` (tcpdump), which is the Tcpdump Group's and the Regents
of the University of California's, nor `libpcap/` and the code copied from libpcap into `harness/c/pcap_stubs.c`: they keep
their own copyright notices and licences, `upstream/LICENSE` and `libpcap/LICENSE`. The Rust ports in `port/` are derived
from the C files of `upstream/` and keep those files' notices' conditions as well. A port is its author's
own work, a port of the C file its task names; copying from other Rust packet parsers is not accepted.
