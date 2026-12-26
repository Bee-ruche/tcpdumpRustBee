//! `nd`: what a unit of tcpdumpRustBee is given of tcpdump.
//!
//! A unit is one dissector of tcpdump (`upstream/print-<name>.c`) written again in Rust, in one file,
//! `port/<unit>.rs`, over this crate, `core` and `alloc` (the unit is `no_std`). It prints exactly what the C
//! dissector prints, byte for byte (`port/UNITS.md`). This crate is the project's own: no candidate changes it.
//!
//! - [`Nd`] is the dissector's `netdissect_options *ndo`: the command line's flags and the output. Everything a
//!   unit prints goes through it (`nd_print!`, [`Nd::print`]), into the same stream as the C dissectors' `ND_PRINT`.
//! - [`Packet`] is the dissector's `const u_char *bp`: the bytes captured from `bp` to the end of the capture
//!   (`ndo->ndo_snapend`). Reading past them is a [`Trunc`], as a C `GET_*` macro's read is.
//! - [`Trunc`] is what a C dissector's `GET_*` macros do on such a read (`nd_trunc_longjmp`): the unit returns
//!   `Err(Trunc)`, and its glue (`harness/glue/<unit>.rs`) then hands control back to tcpdump, which prints
//!   ` [|<protocol>]` and nothing more of the packet. Nothing in C ever jumps over a Rust frame.

use std::ffi::{c_char, c_int, c_uint, CStr};
use std::fmt;

/// tcpdump's `netdissect_options`, which Rust never sees inside.
#[repr(C)]
pub struct Options {
    _private: [u8; 0],
}

extern "C" {
    fn bee_nd_flag(ndo: *const Options, which: c_int) -> c_int;
    fn bee_nd_snapend(ndo: *const Options) -> *const u8;
    fn bee_nd_write(ndo: *mut Options, bytes: *const u8, n: usize);
    fn bee_nd_set_protocol(ndo: *mut Options, name: *const c_char);
    fn bee_nd_protocol(ndo: *const Options) -> *const c_char;
    fn bee_nd_trunc(ndo: *mut Options) -> !;
    fn bee_in_cksum(bytes: *const u8, n: usize) -> u16;
    fn ipaddr_string(ndo: *mut Options, ap: *const u8) -> *const c_char;
    fn ip6addr_string(ndo: *mut Options, ap: *const u8) -> *const c_char;
    fn etheraddr_string(ndo: *mut Options, ep: *const u8) -> *const c_char;
    fn hex_print(ndo: *mut Options, indent: *const c_char, cp: *const u8, length: c_uint);
}

/// A read past the bytes captured: the unit stops, and tcpdump prints ` [|<protocol>]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trunc;

/// What most of a unit's functions return.
pub type R<T> = Result<T, Trunc>;

/// Prints through an [`Nd`], as C's `ND_PRINT` does: `nd_print!(nd, "{}.{}", a, b);`.
#[macro_export]
macro_rules! nd_print {
    ($nd:expr, $($arg:tt)*) => {
        $nd.print_fmt(::core::format_args!($($arg)*))
    };
}

/// The dissector's `ndo`: flags and output.
pub struct Nd {
    ndo: *mut Options,
}

/// The bytes captured from where the dissector was called (`bp`) to the end of the capture.
#[derive(Clone, Copy)]
pub struct Packet<'a> {
    data: &'a [u8],
    base: *const u8,
    // Where `base` points, as an address that only grows and saturates (so that no `at` brings it back below where
    // the dissector was called), and the end of the capture: what print_unknown_data compares, as C compares pointers.
    addr: usize,
    end: usize,
}

/// For a unit's glue only (`harness/glue/`): the `Nd` and the `Packet` of a C call, with the protocol's name set
/// as the C dissector sets `ndo->ndo_protocol` on entry. `name` ends with a NUL byte.
///
/// # Safety
/// `ndo` and `bp` are the arguments tcpdump called the dissector with.
pub unsafe fn enter<'a>(ndo: *mut Options, bp: *const u8, name: &'static [u8]) -> (Nd, Packet<'a>) {
    let mut nd = Nd { ndo };
    nd.set_protocol(name);
    let end = bee_nd_snapend(ndo);
    let data: &'a [u8] = if bp.is_null() || end.is_null() || (end as usize) <= (bp as usize) {
        &[]
    } else {
        std::slice::from_raw_parts(bp, end as usize - bp as usize)
    };
    // (a null bp counts as past the end: nothing is ever read through it)
    let addr = if bp.is_null() { usize::MAX } else { bp as usize };
    (nd, Packet { data, base: bp, addr, end: end as usize })
}

/// For a unit's glue only: the unit returned `Err(Trunc)`; back to tcpdump, which prints ` [|<protocol>]`.
///
/// # Safety
/// `ndo` is the argument tcpdump called the dissector with, and no Rust frame of the unit is still running.
pub unsafe fn truncated(ndo: *mut Options) -> ! {
    bee_nd_trunc(ndo)
}

impl<'a> Packet<'a> {
    /// The bytes captured from here on.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }
    /// How many bytes are captured from here on (C's `ND_BYTES_AVAILABLE_AFTER(bp)`).
    pub fn available(&self) -> usize {
        self.data.len()
    }
    /// Whether `n` bytes from `at` are captured (C's `ND_TTEST_LEN(bp + at, n)`).
    pub fn has(&self, at: usize, n: usize) -> bool {
        at.checked_add(n).map_or(false, |end| end <= self.data.len())
    }
    /// `n` bytes from `at` (C's `ND_TCHECK_LEN` before reading them).
    pub fn slice(&self, at: usize, n: usize) -> R<&'a [u8]> {
        if self.has(at, n) {
            Ok(&self.data[at..at + n])
        } else {
            Err(Trunc)
        }
    }
    /// The packet from `at` on, as C's `bp + at`; empty past the bytes captured.
    pub fn from(&self, at: usize) -> Packet<'a> {
        let data = if at <= self.data.len() { &self.data[at..] } else { &[] };
        Packet { data, base: self.base.wrapping_add(at), addr: self.addr.saturating_add(at), end: self.end }
    }
    /// `GET_U_1(bp + at)`.
    pub fn u8(&self, at: usize) -> R<u8> {
        self.data.get(at).copied().ok_or(Trunc)
    }
    /// `GET_S_1(bp + at)`.
    pub fn s8(&self, at: usize) -> R<i8> {
        self.u8(at).map(|b| b as i8)
    }
    fn array<const N: usize>(&self, at: usize) -> R<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.slice(at, N)?);
        Ok(out)
    }
    /// `GET_BE_U_2(bp + at)`.
    pub fn be_u16(&self, at: usize) -> R<u16> {
        self.array::<2>(at).map(u16::from_be_bytes)
    }
    /// `GET_BE_U_3(bp + at)`.
    pub fn be_u24(&self, at: usize) -> R<u32> {
        self.array::<3>(at).map(|b| u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
    /// `GET_BE_U_4(bp + at)`.
    pub fn be_u32(&self, at: usize) -> R<u32> {
        self.array::<4>(at).map(u32::from_be_bytes)
    }
    /// `GET_BE_S_4(bp + at)`.
    pub fn be_s32(&self, at: usize) -> R<i32> {
        self.array::<4>(at).map(i32::from_be_bytes)
    }
    /// `GET_BE_U_8(bp + at)`.
    pub fn be_u64(&self, at: usize) -> R<u64> {
        self.array::<8>(at).map(u64::from_be_bytes)
    }
    /// `GET_LE_U_2(bp + at)`.
    pub fn le_u16(&self, at: usize) -> R<u16> {
        self.array::<2>(at).map(u16::from_le_bytes)
    }
    /// `GET_LE_U_4(bp + at)`.
    pub fn le_u32(&self, at: usize) -> R<u32> {
        self.array::<4>(at).map(u32::from_le_bytes)
    }
    /// The four bytes of an IPv4 address at `at`.
    pub fn ipv4(&self, at: usize) -> R<[u8; 4]> {
        self.array::<4>(at)
    }
    /// The sixteen bytes of an IPv6 address at `at`.
    pub fn ipv6(&self, at: usize) -> R<[u8; 16]> {
        self.array::<16>(at)
    }
    /// The six bytes of a MAC address at `at`.
    pub fn mac(&self, at: usize) -> R<[u8; 6]> {
        self.array::<6>(at)
    }
}

fn c_text(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: tcpdump's address functions return a NUL-terminated string that lives as long as tcpdump runs.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

impl Nd {
    fn flag(&self, which: u8) -> u32 {
        // SAFETY: self.ndo is the dissector's own, for the length of the call (enter).
        unsafe { bee_nd_flag(self.ndo, which as c_int) as u32 }
    }
    /// `-v`, counted (`ndo->ndo_vflag`).
    pub fn vflag(&self) -> u32 {
        self.flag(b'v')
    }
    /// `-e` (`ndo->ndo_eflag`).
    pub fn eflag(&self) -> u32 {
        self.flag(b'e')
    }
    /// `-q` (`ndo->ndo_qflag`).
    pub fn qflag(&self) -> u32 {
        self.flag(b'q')
    }
    /// `-n` (`ndo->ndo_nflag`; always given by the judge, as by upstream's tests).
    pub fn nflag(&self) -> u32 {
        self.flag(b'n')
    }
    /// `-x`, counted.
    pub fn xflag(&self) -> u32 {
        self.flag(b'x')
    }
    /// `-X`, counted.
    pub fn big_xflag(&self) -> u32 {
        self.flag(b'X')
    }
    /// `-A`, counted.
    pub fn aflag(&self) -> u32 {
        self.flag(b'A')
    }
    /// `-H`.
    pub fn hflag(&self) -> u32 {
        self.flag(b'H')
    }
    /// `-g`.
    pub fn gflag(&self) -> u32 {
        self.flag(b'g')
    }
    /// `-b`.
    pub fn bflag(&self) -> u32 {
        self.flag(b'b')
    }
    /// `-K`.
    pub fn kflag(&self) -> u32 {
        self.flag(b'K')
    }
    /// `-S`.
    pub fn sflag(&self) -> u32 {
        self.flag(b'S')
    }
    /// `-u`.
    pub fn uflag(&self) -> u32 {
        self.flag(b'u')
    }

    /// Prints bytes as they are (C's `ND_PRINT("%s", …)` of the same bytes).
    pub fn print_bytes(&mut self, bytes: &[u8]) {
        // SAFETY: as in flag; the bytes are read for the length of the call.
        unsafe { bee_nd_write(self.ndo, bytes.as_ptr(), bytes.len()) }
    }
    /// Prints a text.
    pub fn print(&mut self, text: &str) {
        self.print_bytes(text.as_bytes())
    }
    /// What `nd_print!` calls.
    pub fn print_fmt(&mut self, args: fmt::Arguments<'_>) {
        match args.as_str() {
            Some(text) => self.print(text),
            None => self.print(&fmt::format(args)),
        }
    }

    /// The protocol's name tcpdump prints in ` [|<name>]` (`ndo->ndo_protocol`).
    pub fn protocol(&self) -> String {
        // SAFETY: as in flag.
        c_text(unsafe { bee_nd_protocol(self.ndo) })
    }
    /// Sets that name, as C's `ndo->ndo_protocol = "<name>"`: `name` ends with a NUL byte (`b"ntp\0"`).
    pub fn set_protocol(&mut self, name: &'static [u8]) {
        assert!(name.last() == Some(&0) && !name[..name.len() - 1].contains(&0), "a protocol's name ends with one NUL byte");
        // SAFETY: as in flag; the name lives for ever.
        unsafe { bee_nd_set_protocol(self.ndo, name.as_ptr() as *const c_char) }
    }

    /// `nd_print_trunc(ndo)`: ` [|<protocol>]`.
    pub fn print_trunc(&mut self) {
        let text = format!(" [|{}]", self.protocol());
        self.print(&text)
    }
    /// `nd_print_invalid(ndo)`: ` (invalid)`.
    pub fn print_invalid(&mut self) {
        self.print(" (invalid)")
    }
    /// `nd_print_protocol(ndo)`: the protocol's name.
    pub fn print_protocol(&mut self) {
        let text = self.protocol();
        self.print(&text)
    }
    /// `nd_print_protocol_caps(ndo)`: the protocol's name in capitals.
    pub fn print_protocol_caps(&mut self) {
        let text = self.protocol().to_ascii_uppercase();
        self.print(&text)
    }

    /// `fn_print_char(ndo, c)`: a byte as tcpdump shows it (`M-` before a byte above 127, `^` before a control).
    pub fn print_char(&mut self, c: u8) {
        let mut c = c;
        if c >= 0x80 {
            c &= 0x7f;
            self.print("M-");
        }
        if !(0x20..0x7f).contains(&c) {
            c ^= 0x40;
            self.print("^");
        }
        self.print_bytes(&[c]);
    }
    /// `nd_printjnp(ndo, bp + at, n)`: at most `n` bytes as [`Nd::print_char`] shows them, up to a NUL byte;
    /// past the bytes captured, what was captured is printed, then `Err(Trunc)`.
    pub fn printjnp(&mut self, p: &Packet<'_>, at: usize, n: usize) -> R<()> {
        for i in 0..n {
            let c = p.u8(at.checked_add(i).ok_or(Trunc)?)?;
            if c == 0 {
                break;
            }
            self.print_char(c);
        }
        Ok(())
    }
    /// `nd_printn(ndo, bp + at, n, NULL)`: exactly `n` bytes as [`Nd::print_char`] shows them; past the bytes
    /// captured, what was captured is printed, then `Err(Trunc)`.
    pub fn printn(&mut self, p: &Packet<'_>, at: usize, n: usize) -> R<()> {
        for i in 0..n {
            let c = p.u8(at.checked_add(i).ok_or(Trunc)?)?;
            self.print_char(c);
        }
        Ok(())
    }

    /// `ipaddr_string(ndo, a)`: an IPv4 address as tcpdump prints it (numbers under -n).
    pub fn ipaddr_string(&mut self, a: [u8; 4]) -> String {
        // SAFETY: as in flag; the four bytes are read during the call.
        c_text(unsafe { ipaddr_string(self.ndo, a.as_ptr()) })
    }
    /// `ip6addr_string(ndo, a)`: an IPv6 address as tcpdump prints it.
    pub fn ip6addr_string(&mut self, a: [u8; 16]) -> String {
        // SAFETY: as above, sixteen bytes.
        c_text(unsafe { ip6addr_string(self.ndo, a.as_ptr()) })
    }
    /// `etheraddr_string(ndo, a)`: a MAC address as tcpdump prints it.
    pub fn etheraddr_string(&mut self, a: [u8; 6]) -> String {
        // SAFETY: as above, six bytes.
        c_text(unsafe { etheraddr_string(self.ndo, a.as_ptr()) })
    }

    /// `unsigned_relts_print(ndo, secs)`: a duration as `1d2h3m4s` (`0s` for none).
    pub fn unsigned_relts_print(&mut self, secs: u32) {
        const UNITS: [(&str, u32); 6] = [("y", 31536000), ("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1)];
        if secs == 0 {
            self.print("0s");
            return;
        }
        let mut secs = secs;
        for (name, length) in UNITS {
            if secs >= length {
                nd_print!(self, "{}{}", secs / length, name);
                secs -= (secs / length) * length;
            }
        }
    }
    /// `signed_relts_print(ndo, secs)`: the same, with `-` before a negative duration.
    pub fn signed_relts_print(&mut self, secs: i32) {
        if secs < 0 {
            self.print("-");
            if secs == i32::MIN {
                // C prints -2147483648 seconds as « -68y5w3d3h14m8s »: 2147483648 does not fit an int32_t.
                self.unsigned_relts_print(2147483648);
                return;
            }
            self.unsigned_relts_print((-secs) as u32);
        } else {
            self.unsigned_relts_print(secs as u32);
        }
    }

    /// `print_unknown_data(ndo, bp + at, indent, len)`: a hex dump of at most `len` bytes captured from `at`,
    /// each line starting with `indent`; false (and tcpdump's own message) when `at` is past the bytes captured.
    pub fn print_unknown_data(&mut self, p: &Packet<'_>, at: usize, indent: &str, len: u32) -> bool {
        // C's test is on the pointers: bp + at past the end of the capture (a Packet made past it is empty, but its
        // address keeps where it points; it saturates, so a huge `at` is past the end, never back before the packet).
        let cp = p.addr.saturating_add(at);
        if cp > p.end {
            nd_print!(self, "{}Dissector error: print_unknown_data() called with pointer past end of packet", indent);
            return false;
        }
        let shown = (len as usize).min(p.end - cp);
        let mut text: Vec<u8> = indent.bytes().filter(|&b| b != 0).collect();
        text.push(0);
        // SAFETY: as in flag; `shown` bytes from `at` are captured, so hex_print reads none past them.
        unsafe { hex_print(self.ndo, text.as_ptr() as *const c_char, p.base.wrapping_add(at), shown as c_uint) }
        true
    }

    /// `in_cksum` over one block of bytes: 0 when a checksum inside them is right.
    pub fn in_cksum(&self, bytes: &[u8]) -> u16 {
        // SAFETY: the bytes are read during the call.
        unsafe { bee_in_cksum(bytes.as_ptr(), bytes.len()) }
    }
}

impl fmt::Write for Nd {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.print(s);
        Ok(())
    }
}

/// The text a table of tcpdump's (`struct tok`) gives a value, if any: `tok2str`'s lookup.
pub fn tok<'t>(table: &[(u32, &'t str)], value: u32) -> Option<&'t str> {
    table.iter().find(|(v, _)| *v == value).map(|(_, s)| *s)
}
