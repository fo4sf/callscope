//! Input for the Windows release archive test. Read as PE data only.
#![crate_type = "cdylib"]

#[no_mangle]
pub extern "C" fn entry_alpha(value: u32) -> u32 {
    value.wrapping_mul(5).wrapping_add(3)
}
