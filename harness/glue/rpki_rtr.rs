// The glue of the unit rpki_rtr (written by bee/units/make-glue.sh from harness/units.txt: do not edit). tcpdump's C
// calls rpki_rtr_print(), the one external function of upstream/print-rpki-rtr.c; here the unit's Rust answers that call. The
// protocol's name is set as the C function sets it on entry; a Trunc from the unit goes back to tcpdump only once
// the unit's Rust has returned.
#[no_mangle]
pub unsafe extern "C" fn rpki_rtr_print(ndo: *mut nd::Options, bp: *const u8, length: u32) {
    let (mut nd, p) = nd::enter(ndo, bp, b"rpki_rtr\0");
    if unit::print(&mut nd, &p, length).is_err() {
        nd::truncated(ndo)
    }
}
