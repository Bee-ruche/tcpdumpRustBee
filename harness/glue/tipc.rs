// The glue of the unit tipc (written by bee/units/make-glue.sh from harness/units.txt: do not edit). tcpdump's C
// calls tipc_print(), the one external function of upstream/print-tipc.c; here the unit's Rust answers that call. The
// protocol's name is set as the C function sets it on entry; a Trunc from the unit goes back to tcpdump only once
// the unit's Rust has returned.
#[no_mangle]
pub unsafe extern "C" fn tipc_print(ndo: *mut nd::Options, bp: *const u8, length: u32, ttl: u32) {
    let (mut nd, p) = nd::enter(ndo, bp, b"tipc\0");
    if unit::print(&mut nd, &p, length, ttl).is_err() {
        nd::truncated(ndo)
    }
}
