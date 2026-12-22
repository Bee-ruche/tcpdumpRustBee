// The glue of the unit telnet (written by bee/units/make-glue.sh from harness/units.txt: do not edit). tcpdump's C
// calls telnet_print(), the one external function of upstream/print-telnet.c; here the unit's Rust answers that call. The
// protocol's name is set as the C function sets it on entry; a Trunc from the unit goes back to tcpdump only once
// the unit's Rust has returned.
#[no_mangle]
pub unsafe extern "C" fn telnet_print(ndo: *mut nd::Options, bp: *const u8, length: u32) {
    let (mut nd, p) = nd::enter(ndo, bp, b"telnet\0");
    if unit::print(&mut nd, &p, length).is_err() {
        nd::truncated(ndo)
    }
}
