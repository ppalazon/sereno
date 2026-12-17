//! Fixed-capacity secret buffer in its own locked mapping.
#![allow(unsafe_code)]

use std::fmt;
use std::hint::black_box;
use std::ptr::{self, NonNull};
use std::slice;

use crate::wipe::wipe;
use crate::{Error, ErrorKind};

#[cfg(test)]
thread_local! {
    /// Set by `Drop`: whether the whole mapping was zero just before it was unmapped.
    pub(crate) static LAST_DROP_ZEROED: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

/// Returned when a write would exceed a [`SecretBuf`]'s capacity. The buffer is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityError;

impl fmt::Display for CapacityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secret buffer capacity exceeded")
    }
}

impl std::error::Error for CapacityError {}

/// A bounded byte buffer for secrets such as a **Passphrase** or **Access PIN**.
///
/// - The bytes live in a private anonymous mapping, never in the allocator's heap, so no
///   reallocation or neighbouring allocation can copy them to unlocked memory.
/// - The mapping is `mlock`ed (never swapped), `MADV_DONTDUMP` (excluded from core dumps) and
///   `MADV_WIPEONFORK` (a forked child sees zeros).
/// - The capacity is fixed at construction. Writes past it fail with [`CapacityError`]; the
///   buffer never grows.
/// - The contents are zeroed with volatile writes on [`clear`](Self::clear),
///   [`pop`](Self::pop), [`truncate`](Self::truncate) and drop.
/// - It is not `Clone`, and `Debug` never prints the contents or the length.
/// - Equality is constant-time in the contents (the length is not treated as secret).
///
/// Invariant: every byte at or beyond `len` is zero.
pub struct SecretBuf {
    base: NonNull<u8>,
    map_len: usize,
    len: usize,
    cap: usize,
}

// SAFETY: `SecretBuf` exclusively owns its mapping; the raw pointer is not shared and mutation
// requires `&mut self`, so moving it between threads is sound.
unsafe impl Send for SecretBuf {}
// SAFETY: `&SecretBuf` only permits reads of the mapping, which cannot race without a `&mut`.
unsafe impl Sync for SecretBuf {}

impl SecretBuf {
    /// Allocates an empty buffer that can hold up to `capacity` bytes, locked in RAM.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::Map`] if the mapping cannot be created.
    /// - [`ErrorKind::Advise`] if the kernel rejects `MADV_DONTDUMP` or `MADV_WIPEONFORK`.
    /// - [`ErrorKind::Lock`] if `mlock` fails, typically because `RLIMIT_MEMLOCK` is exceeded
    ///   (`ENOMEM`) or locking is not permitted (`EPERM`). No unlocked buffer is ever returned.
    pub fn new(capacity: usize) -> Result<Self, Error> {
        let page = page_size()?;
        // At least one page: `mmap` rejects zero length.
        let map_len = capacity
            .max(1)
            .checked_next_multiple_of(page)
            .ok_or_else(|| Error::with_errno(ErrorKind::Map, libc::ENOMEM))?;

        // SAFETY: anonymous private mapping with a null hint and fd -1; no existing memory is
        // affected. The result is checked against `MAP_FAILED` before use.
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(Error::last_os(ErrorKind::Map));
        }
        let base = NonNull::new(addr.cast::<u8>())
            .ok_or_else(|| Error::with_errno(ErrorKind::Map, libc::EFAULT))?;

        // From here `Drop` owns the mapping and unmaps it on any early return.
        let buf = Self {
            base,
            map_len,
            len: 0,
            cap: capacity,
        };
        buf.protect()?;
        Ok(buf)
    }

    /// Allocates a buffer of exactly `bytes.len()` capacity holding a copy of `bytes`.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let mut buf = Self::new(bytes.len())?;
        // Cannot fail: capacity equals `bytes.len()`.
        buf.append(bytes)
            .map_err(|CapacityError| Error::with_errno(ErrorKind::Map, libc::EINVAL))?;
        Ok(buf)
    }

    fn protect(&self) -> Result<(), Error> {
        let addr = self.base.as_ptr().cast::<libc::c_void>();
        // SAFETY: `addr`/`map_len` describe the live mapping owned by `self`.
        if unsafe { libc::madvise(addr, self.map_len, libc::MADV_DONTDUMP) } != 0 {
            return Err(Error::last_os(ErrorKind::Advise));
        }
        // SAFETY: as above.
        if unsafe { libc::madvise(addr, self.map_len, libc::MADV_WIPEONFORK) } != 0 {
            return Err(Error::last_os(ErrorKind::Advise));
        }
        // SAFETY: as above.
        if unsafe { libc::mlock(addr, self.map_len) } != 0 {
            return Err(Error::last_os(ErrorKind::Lock));
        }
        Ok(())
    }

    /// Maximum number of bytes the buffer can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Number of bytes currently held.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the buffer holds no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The held bytes. Copying them out defeats the protection; avoid it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `base` points to a live mapping of at least `cap >= len` bytes, all
        // initialised (anonymous mappings are zero-filled), and `&self` forbids concurrent
        // mutation.
        unsafe { slice::from_raw_parts(self.base.as_ptr(), self.len) }
    }

    fn full_mut(&mut self) -> &mut [u8] {
        // SAFETY: the mapping is live, at least `map_len` bytes, initialised, and `&mut self`
        // gives exclusive access.
        unsafe { slice::from_raw_parts_mut(self.base.as_ptr(), self.map_len) }
    }

    /// Appends one byte.
    ///
    /// # Errors
    ///
    /// [`CapacityError`] if the buffer is full; the buffer is unchanged.
    pub fn push(&mut self, byte: u8) -> Result<(), CapacityError> {
        self.append(&[byte])
    }

    /// Appends all of `bytes`, or nothing if they do not fit.
    ///
    /// # Errors
    ///
    /// [`CapacityError`] if `len + bytes.len()` exceeds the capacity; the buffer is unchanged.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), CapacityError> {
        let new_len = self.len.checked_add(bytes.len()).ok_or(CapacityError)?;
        if new_len > self.cap {
            return Err(CapacityError);
        }
        let start = self.len;
        let dest = self
            .full_mut()
            .get_mut(start..new_len)
            .ok_or(CapacityError)?;
        dest.copy_from_slice(bytes);
        self.len = new_len;
        Ok(())
    }

    /// Removes and returns the last byte, zeroing its slot.
    pub fn pop(&mut self) -> Option<u8> {
        let last = self.len.checked_sub(1)?;
        let byte = *self.as_bytes().get(last)?;
        self.truncate(last);
        Some(byte)
    }

    /// Shortens the buffer to `len` bytes, zeroing the removed ones. No effect if `len` is not
    /// smaller than the current length.
    pub fn truncate(&mut self, len: usize) {
        if len >= self.len {
            return;
        }
        let old = self.len;
        if let Some(tail) = self.full_mut().get_mut(len..old) {
            wipe(tail);
        }
        self.len = len;
    }

    /// Zeroes and empties the buffer.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Constant-time comparison of the contents with `other`.
    ///
    /// Time depends only on the lengths, never on where the contents first differ. Different
    /// lengths compare unequal immediately; the length is not treated as secret (an **Access
    /// PIN** has a fixed length).
    #[must_use]
    pub fn ct_eq_bytes(&self, other: &[u8]) -> bool {
        let mine = self.as_bytes();
        if mine.len() != other.len() {
            return false;
        }
        let mut diff = 0_u8;
        for (a, b) in mine.iter().zip(other) {
            diff |= black_box(a ^ b);
        }
        black_box(diff) == 0
    }

    /// Constant-time comparison of two buffers. See [`ct_eq_bytes`](Self::ct_eq_bytes).
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.ct_eq_bytes(other.as_bytes())
    }
}

impl PartialEq for SecretBuf {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretBuf {}

impl fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBuf(<redacted>)")
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        let len = self.len;
        if let Some(used) = self.full_mut().get_mut(..len) {
            wipe(used);
        }
        #[cfg(test)]
        LAST_DROP_ZEROED.with(|cell| {
            // SAFETY: the mapping is still live here; it is unmapped below.
            let all = unsafe { slice::from_raw_parts(self.base.as_ptr(), self.map_len) };
            cell.set(Some(all.iter().all(|&b| b == 0)));
        });
        // SAFETY: unmaps exactly the mapping created in `new`; `self` is never used again.
        // This also releases the `mlock`. Failure is impossible for a valid mapping.
        let rc = unsafe { libc::munmap(self.base.as_ptr().cast::<libc::c_void>(), self.map_len) };
        debug_assert_eq!(rc, 0, "munmap of secret mapping failed");
    }
}

fn page_size() -> Result<usize, Error> {
    // SAFETY: `sysconf` with a valid name has no memory-safety requirements.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| Error::with_errno(ErrorKind::Map, libc::EINVAL))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn last_drop_zeroed() -> Option<bool> {
        LAST_DROP_ZEROED.with(std::cell::Cell::take)
    }

    #[test]
    fn mapping_is_zero_after_drop_wipe() {
        let buf = SecretBuf::from_slice(b"hunter2-passphrase").unwrap();
        assert_eq!(buf.as_bytes(), b"hunter2-passphrase");
        drop(buf);
        assert_eq!(last_drop_zeroed(), Some(true));
    }

    #[test]
    fn clear_zeroes_the_backing_bytes() {
        let mut buf = SecretBuf::from_slice(b"123456").unwrap();
        let base = buf.base.as_ptr();
        buf.clear();
        // SAFETY: the mapping is live and at least 6 bytes long.
        let raw = unsafe { slice::from_raw_parts(base, 6) };
        assert_eq!(raw, &[0; 6]);
        assert!(buf.is_empty());
    }

    #[test]
    fn pop_zeroes_the_removed_byte() {
        let mut buf = SecretBuf::from_slice(b"12").unwrap();
        let base = buf.base.as_ptr();
        assert_eq!(buf.pop(), Some(b'2'));
        // SAFETY: the mapping is live and at least 2 bytes long.
        let raw = unsafe { slice::from_raw_parts(base, 2) };
        assert_eq!(raw, b"1\0");
    }
}
