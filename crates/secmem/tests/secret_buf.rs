//! Behaviour of `SecretBuf` observable by a caller and by the kernel.
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;

use sereno_secmem::{CapacityError, SecretBuf, wipe};

/// The `/proc/self/smaps` entry covering `addr`: (locked kB, `VmFlags` tokens).
fn smaps_entry(addr: usize) -> (u64, Vec<String>) {
    let smaps = fs::read_to_string("/proc/self/smaps").unwrap();
    let mut in_entry = false;
    let mut locked = None;
    let mut flags = None;
    for line in smaps.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        if let Some((lo, hi)) = first
            .split_once('-')
            .filter(|(lo, _)| lo.len() >= 8 && lo.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            let lo = usize::from_str_radix(lo, 16).unwrap();
            let hi = usize::from_str_radix(hi, 16).unwrap();
            in_entry = (lo..hi).contains(&addr);
        } else if in_entry {
            if let Some(rest) = line.strip_prefix("Locked:") {
                locked = rest.trim().trim_end_matches("kB").trim().parse().ok();
            } else if let Some(rest) = line.strip_prefix("VmFlags:") {
                flags = Some(rest.split_whitespace().map(str::to_owned).collect());
            }
        }
    }
    (
        locked.expect("mapping not in smaps"),
        flags.expect("VmFlags missing"),
    )
}

#[test]
fn buffer_is_locked_undumpable_and_wiped_on_fork() {
    let mut buf = SecretBuf::new(32).unwrap();
    buf.append(b"1234").unwrap();
    let addr = buf.as_bytes().as_ptr() as usize;

    let (locked_kb, flags) = smaps_entry(addr);
    assert!(
        locked_kb >= 4,
        "Locked: {locked_kb} kB, expected at least one page"
    );
    for flag in ["lo", "dd", "wf"] {
        assert!(
            flags.iter().any(|f| f == flag),
            "VmFlags {flags:?} lacks {flag}"
        );
    }
}

#[test]
fn capacity_is_bounded_and_failed_writes_change_nothing() {
    let mut buf = SecretBuf::new(4).unwrap();
    assert_eq!(buf.capacity(), 4);
    buf.append(b"123").unwrap();
    assert_eq!(buf.append(b"45"), Err(CapacityError));
    assert_eq!(buf.as_bytes(), b"123");
    buf.push(b'4').unwrap();
    assert_eq!(buf.push(b'5'), Err(CapacityError));
    assert_eq!(buf.as_bytes(), b"1234");
}

#[test]
fn writes_never_move_the_buffer() {
    let mut buf = SecretBuf::new(5000).unwrap();
    buf.push(b'x').unwrap();
    let start = buf.as_bytes().as_ptr();
    for _ in 1..5000 {
        buf.push(b'x').unwrap();
    }
    assert_eq!(buf.as_bytes().as_ptr(), start);
    assert_eq!(buf.len(), 5000);
}

#[test]
fn zero_capacity_buffer_accepts_nothing() {
    let mut buf = SecretBuf::new(0).unwrap();
    assert!(buf.is_empty());
    assert_eq!(buf.push(1), Err(CapacityError));
}

#[test]
fn pop_truncate_and_clear_shrink_the_contents() {
    let mut buf = SecretBuf::from_slice(b"abcd").unwrap();
    assert_eq!(buf.pop(), Some(b'd'));
    buf.truncate(10);
    assert_eq!(buf.as_bytes(), b"abc");
    buf.truncate(1);
    assert_eq!(buf.as_bytes(), b"a");
    buf.clear();
    assert!(buf.is_empty());
    assert_eq!(buf.pop(), None);
    buf.append(b"wxyz").unwrap();
    assert_eq!(buf.as_bytes(), b"wxyz");
}

#[test]
fn equality_compares_contents() {
    let a = SecretBuf::from_slice(b"1234").unwrap();
    let mut b = SecretBuf::new(16).unwrap();
    b.append(b"1234").unwrap();
    assert_eq!(a, b);
    assert!(a.ct_eq_bytes(b"1234"));
    for other in [&b"1235"[..], b"0234", b"123", b"12345", b""] {
        assert!(!a.ct_eq_bytes(other), "{other:?}");
    }
    assert_ne!(a, SecretBuf::from_slice(b"1243").unwrap());
}

#[test]
fn debug_output_hides_contents_and_length() {
    let buf = SecretBuf::from_slice(b"s3cr3t-pin").unwrap();
    let shown = format!("{buf:?} {buf:#?}");
    assert!(!shown.contains("s3cr3t"));
    assert!(!shown.contains("10"));
}

#[test]
fn wipe_zeroes_every_byte() {
    let mut bytes = *b"passphrase";
    wipe(&mut bytes);
    assert_eq!(bytes, [0; 10]);
}
