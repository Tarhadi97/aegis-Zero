#![no_main]

use aegis_zero::trust_registry::TrustRegistrySnapshot;
use libfuzzer_sys::fuzz_target;

// The parser must reject arbitrary bytes without panicking or allocating beyond
// its documented input and entry-count limits.
fuzz_target!(|data: &[u8]| {
    let _ = TrustRegistrySnapshot::parse(data);
});
