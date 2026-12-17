//! Bounded random and mutation run of the fuzz entry point.
//!
//! `cargo fuzz` is the real fuzzer (see the crate README). This test runs the
//! same entry point (`sereno_assuan::fuzzing::exercise`) on seeded, mutated
//! sessions so that every `cargo test` exercises it. Reproduce a failure with
//! the printed seed and iteration; scale the run with `SERENO_ASSUAN_SMOKE_ITERS`.

// Tests may panic: a failed expectation is the failure report.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use sereno_assuan::fuzzing::exercise;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound.max(1)).unwrap_or(1)).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

const SEEDS: &[&[u8]] = &[
    b"OPTION lc-ctype=en_US.UTF-8\nSETDESC Unlock%0Akey%25\nSETPROMPT Passphrase:\nSETERROR bad\nGETPIN\nBYE\n",
    b"SETTITLE t\nSETOK _OK\nSETCANCEL _C\nSETNOTOK _N\nSETQUALITYBAR\nCONFIRM --one-button\nMESSAGE\nGETINFO pid\nRESET\n",
    b"OK Pleased to meet you\nS PROGRESS a b\n# comment\nD (7:sig-val(3:rsa(1:s3:a%25b)))\nD more\nOK\n",
    b"OK hi\nINQUIRE CIPHERTEXT\nERR 67109139 Bad thing <GPG Agent>\nOK\n",
    b"ERR 83886179 Operation cancelled <Pinentry>\nD a\0b\nEND\nCAN\n\n",
];

const DICTIONARY: &[&[u8]] = &[
    b"\n",
    b"\r\n",
    b"\0",
    b"%",
    b"%00",
    b"%0A",
    b"%zz",
    b" ",
    b"D ",
    b"OK",
    b"ERR ",
    b"S ",
    b"INQUIRE ",
    b"END",
    b"CAN",
    b"BYE",
    b"GETPIN",
    b"OPTION ",
    b"#",
    b"\xff\xfe",
];

fn mutate(rng: &mut XorShift, input: &mut Vec<u8>) {
    for _ in 0..=rng.below(6) {
        let len = input.len();
        match rng.below(7) {
            0 if len > 0 => {
                let at = rng.below(len);
                if let Some(b) = input.get_mut(at) {
                    *b ^= 1 << rng.below(8);
                }
            }
            1 if len > 0 => {
                let at = rng.below(len);
                input.remove(at);
            }
            2 => {
                let at = rng.below(len + 1);
                input.insert(at, rng.byte());
            }
            3 => {
                let at = rng.below(len + 1);
                let word = DICTIONARY[rng.below(DICTIONARY.len())];
                input.splice(at..at, word.iter().copied());
            }
            4 if len > 1 => {
                let from = rng.below(len);
                let to = (from + rng.below(len - from)).min(len);
                let chunk = input[from..to].to_vec();
                let at = rng.below(len + 1);
                input.splice(at..at, chunk);
            }
            5 if len > 0 => input.truncate(rng.below(len)),
            6 => {
                // A very long line, to hit the size limit from different offsets.
                let at = rng.below(len + 1);
                let fill = vec![b'a'; 900 + rng.below(300)];
                input.splice(at..at, fill);
            }
            _ => {}
        }
    }
}

#[test]
fn mutated_sessions_never_panic_or_break_invariants() {
    let iterations: u64 = std::env::var("SERENO_ASSUAN_SMOKE_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let seed = 0x5eed_5eed_1234_5678_u64;
    let mut rng = XorShift(seed);
    for iteration in 0..iterations {
        let mut input = if rng.below(4) == 0 {
            (0..rng.below(600)).map(|_| rng.byte()).collect()
        } else {
            SEEDS[rng.below(SEEDS.len())].to_vec()
        };
        mutate(&mut rng, &mut input);
        if let Err(violation) = exercise(&input) {
            panic!("seed {seed:#x} iteration {iteration}: {violation:?} for input {input:?}");
        }
    }
    println!("fuzz smoke: {iterations} iterations, seed {seed:#x}, no violations");
}
