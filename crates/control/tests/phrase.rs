//! The Verification Phrase on the private pipe: its length limit, on both sides.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Cursor;

use sereno_control::{MAX_PHRASE_LEN, read_phrase, write_phrase};
use sereno_secmem::SecretBuf;

fn phrase(len: usize) -> SecretBuf {
    SecretBuf::from_slice(&vec![b'a'; len]).unwrap()
}

#[test]
fn a_phrase_of_the_longest_length_is_written_and_read_back() {
    let mut wire = Vec::new();
    write_phrase(&mut wire, Some(&phrase(MAX_PHRASE_LEN))).unwrap();
    assert_eq!(wire.len(), 1 + MAX_PHRASE_LEN);
    assert_eq!(usize::from(wire[0]), MAX_PHRASE_LEN);
    let got = read_phrase(&mut wire.as_slice()).unwrap().unwrap();
    assert_eq!(got.as_bytes(), vec![b'a'; MAX_PHRASE_LEN].as_slice());
}

#[test]
fn a_phrase_longer_than_the_limit_is_not_written() {
    for len in [MAX_PHRASE_LEN + 1, MAX_PHRASE_LEN + 2, 255] {
        let mut wire = Vec::new();
        assert!(
            write_phrase(&mut wire, Some(&phrase(len))).is_err(),
            "{len}"
        );
        assert!(wire.is_empty(), "{len}: nothing reaches the pipe");
    }
}

#[test]
fn no_phrase_is_one_zero_byte() {
    let mut wire = Vec::new();
    write_phrase(&mut wire, None).unwrap();
    assert_eq!(wire, [0]);
    assert!(read_phrase(&mut wire.as_slice()).unwrap().is_none());
}

#[test]
fn a_phrase_longer_than_the_limit_is_refused_before_its_text_is_read() {
    for len in [MAX_PHRASE_LEN + 1, MAX_PHRASE_LEN + 2, 255] {
        let mut wire = vec![u8::try_from(len).unwrap()];
        wire.extend(std::iter::repeat_n(b'a', len));
        let mut input = Cursor::new(wire);
        assert!(read_phrase(&mut input).is_err(), "{len}");
        assert_eq!(
            input.position(),
            1,
            "{len}: only the length byte is consumed"
        );
    }
}
