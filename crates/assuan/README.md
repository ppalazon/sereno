# sereno-assuan

Strict Assuan parser and responder for the Gate, pinentry and dialog helper. No `libassuan`, no `unsafe`, no panics on input. The API is documented in the rustdoc (`cargo doc -p sereno-assuan --open`).

## Test

```sh
cargo test -p sereno-assuan
```

The suite includes property tests, a bounded mutation smoke run of the fuzz entry point (`SERENO_ASSUAN_SMOKE_ITERS=200000` scales it) and two tests against a real `gpg-agent --server`. Those two print `SKIPPED: ...` and return when `gpg` or `gpg-agent` is missing.

## Fuzz

The fuzz target is `fuzz/fuzz_targets/assuan_session.rs`. It calls `sereno_assuan::fuzzing::exercise`, which feeds the input to the line reader, the pinentry server and the agent client and checks the round-trip invariants.

With `cargo-fuzz` and a nightly toolchain:

```sh
cd crates/assuan
cargo +nightly fuzz run assuan_session -- -dict=fuzz/assuan.dict -max_len=2048
```

On a stable-only host, build libFuzzer through `libfuzzer-sys` directly:

```sh
cd crates/assuan/fuzz
RUSTC_BOOTSTRAP=1 \
RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
  -Cllvm-args=-sanitizer-coverage-pc-table \
  -Cllvm-args=-sanitizer-coverage-trace-compares \
  --cfg fuzzing -Cdebug-assertions -Coverflow-checks" \
cargo run --release --target x86_64-unknown-linux-gnu --bin assuan_session -- \
  -max_total_time=30 -max_len=2048 -dict=assuan.dict /tmp/assuan-corpus
```
