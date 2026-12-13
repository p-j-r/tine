use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_std::host::{HostBackend, SimHost};
use tine_vm::{FnFuelStats, HeapObj, MeteredHeap, Value, Vm, VmLimits, VmOutcome};

use crate::error::BenchError;
use crate::fixture::{LoadedFixture, collect_work_files, validate_checker};

/// Detailed execution output from running a fixture through `tine_check` -> `tine_bc` -> `tine_vm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmRunnerOutput {
    pub pass: bool,
    pub check_passed: bool,
    pub check_us: u64,
    pub compile_us: u64,
    pub run_us: u64,
    pub fuel_used: u64,
    pub peak_memory_bytes: u64,
    pub pure_eligible_fuel: u64,
    pub pure_fuel_share: f64,
    pub max_single_call_fuel: u64,
    pub top_pure_fn: Option<String>,
    pub fn_fuel_stats: Vec<FnFuelStats>,
    pub stdout: String,
    pub stderr: String,
    #[serde(skip)]
    pub work_files: BTreeMap<String, Vec<u8>>,
    pub error: Option<String>,
}

/// Runs a loaded fixture through `tine_check`, `tine_bc`, and `tine_vm` backed by `SimHost`.
pub fn run_tine_vm(fixture: &LoadedFixture) -> Result<VmRunnerOutput, BenchError> {
    let t_check = Instant::now();
    let check_out = check_source(&fixture.solution_rs, CheckOptions::all());
    let check_us = t_check.elapsed().as_micros() as u64;

    if check_out.has_errors() {
        let rendered = check_out.render(&format!("{}/solution.rs", fixture.id));
        return Ok(VmRunnerOutput {
            pass: false,
            check_passed: false,
            check_us,
            compile_us: 0,
            run_us: 0,
            fuel_used: 0,
            peak_memory_bytes: 0,
            pure_eligible_fuel: 0,
            pure_fuel_share: 0.0,
            max_single_call_fuel: 0,
            top_pure_fn: None,
            fn_fuel_stats: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            work_files: BTreeMap::new(),
            error: Some(format!("tine_check failed:\n{rendered}")),
        });
    }

    let t_compile = Instant::now();
    let module = match compile_program(&check_out.program) {
        Ok(m) => m,
        Err(err) => {
            return Ok(VmRunnerOutput {
                pass: false,
                check_passed: true,
                check_us,
                compile_us: t_compile.elapsed().as_micros() as u64,
                run_us: 0,
                fuel_used: 0,
                peak_memory_bytes: 0,
                pure_eligible_fuel: 0,
                pure_fuel_share: 0.0,
                max_single_call_fuel: 0,
                top_pure_fn: None,
                fn_fuel_stats: Vec::new(),
                stdout: String::new(),
                stderr: String::new(),
                work_files: BTreeMap::new(),
                error: Some(format!("tine_bc compile failed: {err}")),
            });
        }
    };
    let compile_us = t_compile.elapsed().as_micros() as u64;

    let sim_host = SimHost::new(&fixture.repo_dir, fixture.sim_fixture.clone())
        .map_err(|e| BenchError::Runner(format!("SimHost init failed for {}: {e}", fixture.id)))?;

    let mut vm = Vm::new(module, fixture.sim_fixture.allow_exec, VmLimits::default())
        .map_err(|e| BenchError::Runner(format!("Vm::new failed for {}: {e}", fixture.id)))?;

    let backend: &dyn HostBackend = &sim_host;
    let t_run = Instant::now();
    let outcome = vm.run_with_backend(backend);
    let run_us = t_run.elapsed().as_micros() as u64;

    let mut error = match outcome {
        VmOutcome::Finished(val) => check_vm_ok_unit(&vm.heap, val),
        VmOutcome::Panic(p) => Some(format!("VM panicked: {}", p.message)),
        VmOutcome::LimitExceeded(k) => Some(format!("VM limit exceeded: {k}")),
        VmOutcome::Error(e) => Some(format!("VM error: {e}")),
        VmOutcome::Cancelled => Some("VM cancelled".to_string()),
        VmOutcome::HostCall(req) => Some(format!(
            "unexpected unresolved host call: {}.{}",
            req.capability, req.method
        )),
    };

    let work_files = collect_work_files(sim_host.work_path())?;
    let validation = validate_checker(&fixture.checker, &vm.stdout, &work_files);
    if error.is_none() && !validation.passed {
        error = Some(format!(
            "checker validation failed: {}",
            validation.failures.join("; ")
        ));
    }

    let fuel_used = vm.fuel_used;
    let peak_memory_bytes = vm.heap.peak_bytes;

    let mut pure_eligible_fuel = 0u64;
    let mut max_single_call_fuel = 0u64;
    let mut top_pure_fn: Option<String> = None;
    let mut top_pure_fuel = 0u64;

    for stat in &vm.fn_fuel_stats {
        if stat.is_pure_fastpath_eligible {
            pure_eligible_fuel = pure_eligible_fuel.saturating_add(stat.total_fuel);
            if stat.max_single_call_fuel > max_single_call_fuel {
                max_single_call_fuel = stat.max_single_call_fuel;
            }
            if stat.total_fuel > top_pure_fuel {
                top_pure_fuel = stat.total_fuel;
                top_pure_fn = Some(stat.name.clone());
            }
        }
    }

    let pure_fuel_share = if fuel_used > 0 {
        pure_eligible_fuel as f64 / fuel_used as f64
    } else {
        0.0
    };

    let pass = error.is_none() && validation.passed;

    Ok(VmRunnerOutput {
        pass,
        check_passed: true,
        check_us,
        compile_us,
        run_us,
        fuel_used,
        peak_memory_bytes,
        pure_eligible_fuel,
        pure_fuel_share,
        max_single_call_fuel,
        top_pure_fn,
        fn_fuel_stats: vm.fn_fuel_stats,
        stdout: vm.stdout,
        stderr: vm.stderr,
        work_files,
        error,
    })
}

fn check_vm_ok_unit(heap: &MeteredHeap, val: Value) -> Option<String> {
    let Value::Heap(hid) = val else {
        return Some(format!("expected Result<()> heap object, got {val:?}"));
    };
    let obj = match heap.get(hid) {
        Ok(o) => o,
        Err(e) => return Some(format!("heap lookup error: {e}")),
    };
    match obj {
        HeapObj::Result(Ok(Value::Unit)) => None,
        HeapObj::Result(Ok(other)) => Some(format!("expected Ok(()), got Ok({other:?})")),
        HeapObj::Result(Err(Value::Heap(ehid))) => match heap.get(*ehid) {
            Ok(HeapObj::TineError { variant, message }) => {
                let msg = match heap.get(*message) {
                    Ok(HeapObj::String(s)) => s.clone(),
                    _ => "<non-string error>".to_string(),
                };
                Some(format!("guest returned Err({variant}({msg:?}))"))
            }
            Ok(other) => Some(format!("expected TineError in Err(..), got {other:?}")),
            Err(e) => Some(format!("heap error reading TineError: {e}")),
        },
        other => Some(format!("expected Result from run(), got {other:?}")),
    }
}
