#![no_main]

use libfuzzer_sys::fuzz_target;
use tine_check::{CheckOptions, check_source};

fuzz_target!(|data: &[u8]| {
    let src = String::from_utf8_lossy(data);
    let _ = check_source(&src, CheckOptions::default());
});
