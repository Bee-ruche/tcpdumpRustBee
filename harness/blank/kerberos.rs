//! The blank of the unit kerberos (written by bee/units/make-glue.sh from harness/units.txt: do not edit): what stands
//! in port/kerberos.rs's place when the judge tries the project's own build and driver (its control). It builds, and
//! panics if it is ever called.
use nd::{Nd, Packet, R};

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let _ = (nd, p);
    panic!("the blank unit prints nothing")
}
