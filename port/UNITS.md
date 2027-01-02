# The units: one tcpdump dissector each, in Rust

A **unit** is one dissector of tcpdump 4.99.7 (`upstream/print-<name>.c`) written again in Rust, in one file,
`port/<unit>.rs`. It must print **exactly** what the C dissector prints, byte for byte, quirks included, for every
packet and every combination of tcpdump's flags: the C file is the specification. `harness/units.txt` lists the
units, each with its C file and the C function it replaces.

This file is the project's own: no task changes it.

## What a unit is given and writes

A unit's file defines one public function, `print`, whose signature follows the C function's (its kind in
`harness/units.txt`):

| Kind | The C function | The unit's `print` |
| --- | --- | --- |
| `bp` | `void f(netdissect_options *ndo, const u_char *bp)` | `pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()>` |
| `bp_len` | `void f(netdissect_options *ndo, const u_char *bp, u_int len)` | `pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()>` |
| `bp_len_ttl` | `void f(netdissect_options *ndo, const u_char *bp, u_int len, u_int ttl)` | `pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32, ttl: u32) -> R<()>` |

The name `ttl` is the kind's, not always the C function's: for `tipc` and `arp` the fourth argument is what their C
function calls `caplen`, for `bfd` the UDP port, for `aodv` and `olsr` a C `int` that is not 0 when the packet came over
IPv6, and `ttl` holds that value.

It uses the crate `nd` (`harness/rust/nd.rs`, read it whole: it is short), `core` and `alloc`: the unit is a crate
of its own, `no_std` (no files, network, processes, threads or clock), so `String`, `Vec` and `format!` are
`alloc::string::String`, `alloc::vec::Vec`, `alloc::format!` (`use alloc::{format, string::String, vec::Vec};`):

```rust
use nd::{nd_print, Nd, Packet, R};

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    nd.print("MS NLB heartbeat");                       // ND_PRINT("MS NLB heartbeat");
    let priority = p.le_u32(8)?;                        // GET_LE_U_4(bp + 8)
    nd_print!(nd, ", host priority: {}", priority);
    // ...
    Ok(())
}
```

- `Nd` is `ndo`: the flags (`nd.vflag()`, `nd.eflag()`, …) and the output (`nd.print`, `nd_print!`), which goes
  into the same stream as the C dissectors' `ND_PRINT`. It also holds tcpdump's helpers a dissector calls:
  `print_invalid`, `print_trunc`, `print_protocol_caps`, `printjnp`, `printn`, `print_char` (`fn_print_char`),
  `unsigned_relts_print`, `signed_relts_print`, `print_unknown_data`, `ipaddr_string`, `ip6addr_string`,
  `etheraddr_string`, `in_cksum`; `nd::tok` looks a value up in a table, as `tok2str` does.
- `Packet` is `bp`: the bytes captured from `bp` to the end of the capture. `p.u8(i)`, `p.be_u16(i)`, `p.be_u32(i)`,
  `p.le_u32(i)`, `p.slice(i, n)`, … read at offset `i` from `bp`, and return `Err(Trunc)` past the bytes captured,
  as C's `GET_*` macros do. `p.from(i)` is `bp + i`.
- **Truncation.** Where the C code's `GET_*` macro would jump out of the dissector (`nd_trunc_longjmp`), the unit
  returns `Err(Trunc)` (the `?` operator does it). The unit's glue (`harness/glue/<unit>.rs`) then hands control back
  to tcpdump, which prints ` [|<protocol>]` and nothing more of that packet: exactly what C does. Where the C code
  prints ` [|<protocol>]` itself and returns (`nd_print_trunc(ndo); return;`), the unit calls `nd.print_trunc()` and
  returns `Ok(())`. Mind the order: C evaluates the arguments of an `ND_PRINT` before printing any of it, so
  `ND_PRINT(", x %u", GET_U_1(p))` prints nothing when the byte is missing.
- C's unsigned arithmetic wraps; Rust's stops the program here (overflow checks are on): use `wrapping_add` and its
  kin where the C code wraps, or the unit crashes, and a crash is refused.
- The judge always runs with `-n` (as upstream's tests do): `ipaddr_string` and its kin then give numbers.

## What a unit's file may hold

The judge's build (`bee/reference/build-unit`) refuses a file that holds, anywhere (comments and strings included:
nothing is parsed, so nothing can hide), any of the words `static` (the lifetime `'static` too), `unsafe`, `extern`,
`macro_rules`, `include`, `include_str`, `include_bytes`, `env`, `option_env`, `concat_idents`, `asm`, `global_asm`,
`naked_asm`, `mod`, `crate`, `super`, `std`, `Fn`, `FnMut`, `FnOnce`, `dyn`, `trait`; the character `#`; a raw
string (`r"…"`); a control character but a tab and line ends (write `"\x01"`); and, in its code (comments and strings aside), a type written `for<'a> …` or a type of function
pointer, `fn(…)` (a named function, `fn name(…)`, is fine). The words are looked for in comments too: keep them out. To print a text that holds one of the words or `#`, escape a character of it in the
string (`"sta\x74ic"`, `'\x23'`). The unit is a crate of its own, `#![no_std]` with `alloc`, under
`#![forbid(unsafe_code)]`, compiled with rustc 1.75, edition 2021, `panic=abort`: use nothing newer. So a unit is
safe Rust, keeps no state between calls, has no reach to the system, and reaches C only through `nd`. Safe Rust is
memory safe up to rustc's own soundness bugs; these rules make the known ways to reach them from safe code harder
to write (higher-ranked types, function pointers, trait objects, traits of a unit's own, `'static`), they do not
close that class: the control is a maintainer's reading of each accepted unit before it reaches `main`.

## Checking a unit

In the project's sandbox only (`AGENTS.md`): `sh bee/check.sh <unit>`. It builds upstream's C (the reference) and
your unit's hybrid build twice, draws cases as the judge does, compares every answer, then runs all 606 upstream
tests the corpus holds through your hybrid build. When an answer differs it prints the first case that differs:
its flags, its packets, what upstream's C printed and what your unit printed.

## How the judge decides

The judge is the hive's `reference` kind (`docs/reference-judge.md` of Bee-ruche/hive), with this project's files:

1. **The reference**: tcpdump's printing path built from `upstream/` unchanged, every dissector in C, with
   AddressSanitizer (`bee/reference/build-reference`). It prints each upstream test of the corpus exactly as
   upstream's expected output (`bee/upstream-tests.sh` shows it: 606 of 606).
2. **The cases** (`harness/c/generate.c`), drawn at each judgement: every upstream test whose packets reach the unit's
   C function, whole (cut into pieces where a test is larger than a case); then packets that reach it and end 0 bytes
   after the unit's first one, then 1, up to 47: the packet itself, the length the unit is given, or the capture alone;
   packets that reach it with each of the unit's first 40 bytes set to 0, then 1, up to 8, written again, or left out
   (944 cases for the two, as far as the count leaves them room);
   then mutated packets that reach it (bits flipped, bytes and fields overwritten, the packet or the capture cut short,
   bytes added, from the unit's first byte on; or the fields before it that carry the length the unit is given, set to
   edge values), with tcpdump's flags drawn; then packets of any upstream test, through the rest of tcpdump. A drawn
   case on which upstream's C itself fails under AddressSanitizer is drawn again (one of the first two kinds is left
   out).
3. **The candidate's builds**: the same C without the unit's file, the unit in its place, built twice with two
   nonces; each build run twice, on the cases in two orders. Every answer must be the reference's, byte for byte,
   and every run must end well. A unit that crashes, loops, or prints one byte differently is refused.
