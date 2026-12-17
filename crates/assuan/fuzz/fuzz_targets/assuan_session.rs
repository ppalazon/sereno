#![no_main]

use libfuzzer_sys::fuzz_target;

// Feeds the input to the line reader, the pinentry server and the agent
// client. A panic or a returned `Violation` is a finding.
fuzz_target!(|data: &[u8]| {
    if let Err(violation) = sereno_assuan::fuzzing::exercise(data) {
        panic!("{violation:?}");
    }
});
