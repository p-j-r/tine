#![no_main]

use libfuzzer_sys::fuzz_target;
use tine_bc::{BcModule, FORMAT_VERSION};

fuzz_target!(|data: &[u8]| {
    if let Ok(module) = BcModule::decode(data) {
        let reencoded = module.encode();
        let _ = module.blake3_hash();
        let _ = BcModule::decode(&reencoded);
    }

    // Also exercise payload decoding past the 6-byte magic + format_version header.
    let mut wrapped = Vec::with_capacity(6 + data.len());
    wrapped.extend_from_slice(b"TBC1");
    wrapped.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    wrapped.extend_from_slice(data);
    if let Ok(module) = BcModule::decode(&wrapped) {
        let _ = module.blake3_hash();
    }
});
