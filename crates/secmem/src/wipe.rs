//! Volatile zeroing that the optimizer may not remove.
#![allow(unsafe_code)]

use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

/// Overwrites `bytes` with zeros using volatile writes.
///
/// Unlike `fill(0)` on memory that is about to be freed, the writes cannot be elided as dead
/// stores.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference to a `u8`.
        unsafe { ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
