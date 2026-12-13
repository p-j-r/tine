#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use tine_check::{CheckOptions, check_source};
use tine_std::TineError;
use tine_vm::{Vm, VmLimits, VmOutcome};

fuzz_target!(|data: &[u8]| {
    let src = String::from_utf8_lossy(data);
    let checked = check_source(&src, CheckOptions::default());
    if checked.has_errors() {
        return;
    }

    let Ok(module) = tine_bc::compile_program(&checked.program) else {
        return;
    };

    let limits = VmLimits {
        max_fuel: 20_000,
        max_memory_bytes: 1024 * 1024,
        max_recursion_depth: 64,
        max_output_bytes: 64 * 1024,
        default_max_host_calls: 16,
        max_host_calls_per_cap: BTreeMap::new(),
    };

    let Ok(mut vm) = Vm::new(module, false, limits) else {
        return;
    };

    let mut outcome = vm.run();
    for _ in 0..16 {
        match outcome {
            VmOutcome::HostCall(_) => {
                outcome = vm.resume(Err(TineError::PermissionDenied(
                    "host calls disabled in fuzz target".into(),
                )));
            }
            _ => break,
        }
    }
});
