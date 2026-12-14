use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use tempfile::TempDir;
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_std::TineError;
use tine_std::host::{
    HostBackend, HostCallLog, HostCallRecord, HostRequest, ReplayHost, SimFixture, SimHost,
};
use tine_std::json::Value as JsonValue;
use tine_vm::{HeapObj, MeteredHeap, Value, Vm, VmLimits, VmOutcome};

use crate::prebuilt::prebuilt_tine_std;
use crate::{
    DifferentialReport, ExecutionOutcome, OracleError, OracleOptions, RejectionParityReport,
    RustcRunReport, VmRunReport,
};

struct LoggingReplayHost {
    inner: ReplayHost,
    records: Mutex<Vec<HostCallRecord>>,
    mismatch: Mutex<Option<String>>,
}

impl LoggingReplayHost {
    fn new(log: HostCallLog) -> Self {
        Self {
            inner: ReplayHost::new(log),
            records: Mutex::new(Vec::new()),
            mismatch: Mutex::new(None),
        }
    }

    fn take_log(&self) -> HostCallLog {
        HostCallLog {
            records: self.records.lock().expect("records lock").clone(),
        }
    }

    fn mismatch(&self) -> Option<String> {
        self.mismatch.lock().expect("mismatch lock").clone()
    }
}

impl HostBackend for LoggingReplayHost {
    fn call(&self, req: HostRequest) -> tine_std::Result<JsonValue> {
        let cap = req.capability.clone();
        let method = req.method.clone();
        let args = req.args.clone();
        let before_rem = self.inner.remaining();
        let res = self.inner.call(HostRequest {
            capability: cap.clone(),
            method: method.clone(),
            args: args.clone(),
        });
        let after_rem = self.inner.remaining();
        if after_rem == before_rem {
            let mut guard = self.mismatch.lock().expect("mismatch lock");
            if guard.is_none() {
                *guard = Some(format!(
                    "VM host call mismatch or extra call at {cap}.{method}({}): {res:?}",
                    tine_std::json::to_string(&args)
                ));
            }
        }
        self.records.lock().expect("records lock").push(HostCallRecord {
            capability: cap,
            method,
            args,
            result: res.clone(),
        });
        res
    }
}

pub(crate) fn run_differential_replay(
    program_src: &str,
    host_log: HostCallLog,
    options: OracleOptions,
) -> Result<DifferentialReport, OracleError> {
    let vm_backend = LoggingReplayHost::new(host_log.clone());
    let mut vm_report =
        execute_vm(program_src, &vm_backend, options.allow_exec, options.vm_limits)?;
    vm_report.host_log = vm_backend.take_log();

    if let Some(mismatch) = vm_backend.mismatch() {
        return Err(OracleError::HostCallLogMismatch(mismatch));
    }
    if !vm_backend.inner.is_exhausted() {
        return Err(OracleError::HostCallLogMismatch(format!(
            "VM did not exhaust ReplayHost log ({} remaining of {} records)",
            vm_backend.inner.remaining(),
            host_log.records.len()
        )));
    }
    if vm_report.host_log != host_log {
        return Err(OracleError::HostCallLogMismatch(
            "VM recorded host log differed from supplied host log".into(),
        ));
    }

    let rustc_report = compile_and_run_rustc(program_src, &host_log, options.allow_exec)?;
    verify_parity(&vm_report, &rustc_report)?;

    Ok(DifferentialReport {
        vm: vm_report,
        rustc: rustc_report,
        work_files: BTreeMap::new(),
    })
}

pub(crate) fn run_differential_sim_impl(
    program_src: &str,
    repo_dir: &Path,
    mut sim_fixture: SimFixture,
    options: OracleOptions,
) -> Result<DifferentialReport, OracleError> {
    let allow_exec = options.allow_exec && sim_fixture.allow_exec;
    sim_fixture.allow_exec = allow_exec;
    let sim_host = SimHost::new(repo_dir, sim_fixture)
        .map_err(|e| OracleError::SimHostError(e.to_string()))?;

    let mut vm_report = execute_vm(program_src, &sim_host, allow_exec, options.vm_limits)?;
    let recorded_log = sim_host.take_log();
    vm_report.host_log = recorded_log.clone();

    let mut work_files = BTreeMap::new();
    collect_work_files(sim_host.work_path(), sim_host.work_path(), &mut work_files)?;

    let rustc_report = compile_and_run_rustc(program_src, &recorded_log, allow_exec)?;
    verify_parity(&vm_report, &rustc_report)?;

    Ok(DifferentialReport {
        vm: vm_report,
        rustc: rustc_report,
        work_files,
    })
}

fn collect_work_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), OracleError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| OracleError::Io(format!("read work dir {}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| OracleError::Io(e.to_string()))?;
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| OracleError::Io(e.to_string()))?;
        if ft.is_dir() {
            collect_work_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path)
                .map_err(|e| OracleError::Io(format!("read work file {}: {e}", path.display())))?;
            out.insert(rel, bytes);
        }
    }
    Ok(())
}

fn execute_vm(
    program_src: &str,
    backend: &dyn HostBackend,
    allow_exec: bool,
    limits: VmLimits,
) -> Result<VmRunReport, OracleError> {
    let check_out = check_source(program_src, CheckOptions::all());
    if check_out.has_errors() {
        return Err(OracleError::TineCheckFailed(check_out.render("<oracle>")));
    }

    let module = compile_program(&check_out.program)
        .map_err(|e| OracleError::BytecodeCompileFailed(e.to_string()))?;

    let mut vm = Vm::new(module, allow_exec, limits)
        .map_err(|e| OracleError::VmInternalError(e.to_string()))?;

    let outcome = match vm.run_with_backend(backend) {
        VmOutcome::Finished(val) => decode_vm_result(&vm.heap, val)?,
        VmOutcome::Panic(p) => ExecutionOutcome::Panic(p.message),
        VmOutcome::LimitExceeded(k) => return Err(OracleError::VmLimitExceeded(k)),
        VmOutcome::Error(e) => return Err(OracleError::VmInternalError(e.to_string())),
        VmOutcome::Cancelled => {
            return Err(OracleError::VmInternalError("execution cancelled".into()));
        }
        VmOutcome::HostCall(req) => {
            return Err(OracleError::VmInternalError(format!(
                "unexpected unresolved host call: {}.{}",
                req.capability, req.method
            )));
        }
    };

    Ok(VmRunReport {
        stdout: vm.stdout,
        stderr: vm.stderr,
        outcome,
        host_log: HostCallLog::default(),
        fuel_used: vm.fuel_used,
        peak_memory: vm.heap.peak_bytes,
    })
}

fn decode_vm_result(heap: &MeteredHeap, val: Value) -> Result<ExecutionOutcome, OracleError> {
    let Value::Heap(hid) = val else {
        return Err(OracleError::VmInternalError(format!(
            "expected Result<()> heap object from run(), got {val:?}"
        )));
    };
    let obj = heap
        .get(hid)
        .map_err(|e| OracleError::VmInternalError(e.to_string()))?;
    match obj {
        HeapObj::Result(Ok(Value::Unit)) => Ok(ExecutionOutcome::Ok),
        HeapObj::Result(Ok(other)) => Err(OracleError::VmInternalError(format!(
            "expected Ok(()), got Ok({other:?})"
        ))),
        HeapObj::Result(Err(Value::Heap(ehid))) => {
            let err_obj = heap
                .get(*ehid)
                .map_err(|e| OracleError::VmInternalError(e.to_string()))?;
            match err_obj {
                HeapObj::TineError { variant, message } => {
                    let msg = match heap
                        .get(*message)
                        .map_err(|e| OracleError::VmInternalError(e.to_string()))?
                    {
                        HeapObj::String(s) => s.clone(),
                        other => {
                            return Err(OracleError::VmInternalError(format!(
                                "expected String inside TineError, got {other:?}"
                            )));
                        }
                    };
                    Ok(ExecutionOutcome::Err(build_tine_error(variant, msg)?))
                }
                other => Err(OracleError::VmInternalError(format!(
                    "expected HeapObj::TineError in Err(..), got {other:?}"
                ))),
            }
        }
        other => Err(OracleError::VmInternalError(format!(
            "expected HeapObj::Result from run(), got {other:?}"
        ))),
    }
}

pub(crate) fn build_tine_error(variant: &str, msg: String) -> Result<TineError, OracleError> {
    match variant {
        "Io" => Ok(TineError::Io(msg)),
        "PermissionDenied" => Ok(TineError::PermissionDenied(msg)),
        "NotFound" => Ok(TineError::NotFound(msg)),
        "InvalidInput" => Ok(TineError::InvalidInput(msg)),
        "Json" => Ok(TineError::Json(msg)),
        "Regex" => Ok(TineError::Regex(msg)),
        "Csv" => Ok(TineError::Csv(msg)),
        "Patch" => Ok(TineError::Patch(msg)),
        "Host" => Ok(TineError::Host(msg)),
        "Limit" => Ok(TineError::Limit(msg)),
        "Conflict" => Ok(TineError::Conflict(msg)),
        "Rejected" => Ok(TineError::Rejected(msg)),
        "TooLarge" => Ok(TineError::TooLarge(msg)),
        "Unavailable" => Ok(TineError::Unavailable(msg)),
        "Other" => Ok(TineError::Other(msg)),
        "Custom" => Ok(TineError::Custom(msg)),
        other => Err(OracleError::VmInternalError(format!(
            "unknown TineError variant: {other}"
        ))),
    }
}

fn compile_and_run_rustc(
    program_src: &str,
    host_log: &HostCallLog,
    allow_exec: bool,
) -> Result<RustcRunReport, OracleError> {
    let std_info = prebuilt_tine_std()?;
    let tmp = TempDir::new().map_err(|e| OracleError::Io(format!("create TempDir: {e}")))?;
    let main_rs_path = tmp.path().join("main.rs");
    let bin_path = tmp.path().join(binary_name());
    let log_path = tmp.path().join("host_log.json");
    let result_path = tmp.path().join("result.json");

    let wrapper_src = generate_wrapper_source(program_src);
    fs::write(&main_rs_path, wrapper_src)
        .map_err(|e| OracleError::Io(format!("write wrapper main.rs: {e}")))?;

    let serialized_log = serde_json::to_string(host_log)
        .map_err(|e| OracleError::Io(format!("serialize HostCallLog: {e}")))?;
    fs::write(&log_path, serialized_log)
        .map_err(|e| OracleError::Io(format!("write host_log.json: {e}")))?;

    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut compile_cmd = Command::new(rustc);
    compile_cmd
        .args(["--edition", "2024", "-C", "overflow-checks=yes", "--extern"])
        .arg(format!("tine_std={}", std_info.rlib_path.display()));
    for dir in &std_info.dep_dirs {
        compile_cmd
            .arg("-L")
            .arg(format!("dependency={}", dir.display()));
    }
    let compile_out = compile_cmd
        .arg(&main_rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|e| OracleError::RustcCompileFailed {
            stderr: format!("failed to invoke rustc: {e}"),
        })?;

    if !compile_out.status.success() {
        return Err(OracleError::RustcCompileFailed {
            stderr: String::from_utf8_lossy(&compile_out.stderr).into_owned(),
        });
    }

    let run_out = build_guest_command(&bin_path, &log_path, &result_path, allow_exec)
        .output()
        .map_err(|e| OracleError::RustcRunFailed(format!("failed to execute compiled oracle: {e}")))?;

    let stdout = String::from_utf8(run_out.stdout)
        .map_err(|e| OracleError::RustcRunFailed(format!("rustc stdout not valid UTF-8: {e}")))?;
    let stderr = String::from_utf8(run_out.stderr)
        .map_err(|e| OracleError::RustcRunFailed(format!("rustc stderr not valid UTF-8: {e}")))?;

    let result_raw = fs::read_to_string(&result_path).map_err(|e| {
        OracleError::RustcRunFailed(format!(
            "oracle binary did not write result marker ({}, exit={:?}): {e}\nstderr:\n{stderr}",
            result_path.display(),
            run_out.status.code()
        ))
    })?;

    let parsed = parse_result_json(&result_raw)?;
    if let Some(mismatch) = parsed.replay_mismatch {
        return Err(OracleError::HostCallLogMismatch(mismatch));
    }

    Ok(RustcRunReport {
        stdout,
        stderr,
        outcome: parsed.outcome,
        exit_code: run_out.status.code(),
        replay_exhausted: parsed.replay_exhausted,
        replay_remaining: parsed.replay_remaining,
    })
}

pub(crate) fn build_guest_command(
    bin_path: &Path,
    log_path: &Path,
    result_path: &Path,
    allow_exec: bool,
) -> Command {
    let mut cmd = Command::new(bin_path);
    cmd.env("TINE_ORACLE_LOG_FILE", log_path)
        .env("TINE_ORACLE_RESULT_FILE", result_path)
        .env("TINE_ORACLE_ALLOW_EXEC", if allow_exec { "1" } else { "0" })
        .env("RUST_BACKTRACE", "0");
    cmd
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRustcResult {
    pub(crate) outcome: ExecutionOutcome,
    pub(crate) replay_exhausted: bool,
    pub(crate) replay_remaining: usize,
    pub(crate) replay_mismatch: Option<String>,
}

pub(crate) fn parse_result_json(result_raw: &str) -> Result<ParsedRustcResult, OracleError> {
    let parsed: serde_json::Value = serde_json::from_str(result_raw).map_err(|e| {
        OracleError::RustcRunFailed(format!("invalid result.json from oracle binary: {e}"))
    })?;
    let obj = parsed.as_object().ok_or_else(|| {
        OracleError::RustcRunFailed("result.json from oracle binary must be a JSON object".into())
    })?;

    let replay_exhausted = obj
        .get("replay_exhausted")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            OracleError::RustcRunFailed(
                "missing or non-boolean 'replay_exhausted' in result.json".into(),
            )
        })?;
    let replay_remaining_u64 = obj
        .get("replay_remaining")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            OracleError::RustcRunFailed(
                "missing or non-integer 'replay_remaining' in result.json".into(),
            )
        })?;
    let replay_remaining = usize::try_from(replay_remaining_u64).map_err(|_| {
        OracleError::RustcRunFailed("'replay_remaining' in result.json overflows usize".into())
    })?;
    let replay_mismatch = match obj.get("replay_mismatch") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| {
                    OracleError::RustcRunFailed(
                        "invalid non-string 'replay_mismatch' in result.json".into(),
                    )
                })?
                .to_string(),
        ),
    };

    let kind = obj.get("kind").and_then(|v| v.as_str()).ok_or_else(|| {
        OracleError::RustcRunFailed("missing or non-string 'kind' in result.json".into())
    })?;
    let outcome = match kind {
        "ok" => ExecutionOutcome::Ok,
        "err" => {
            let variant = obj
                .get("variant")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    OracleError::RustcRunFailed(
                        "missing or non-string 'variant' for err outcome in result.json".into(),
                    )
                })?;
            let message = obj
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    OracleError::RustcRunFailed(
                        "missing or non-string 'message' for err outcome in result.json".into(),
                    )
                })?
                .to_string();
            ExecutionOutcome::Err(build_tine_error(variant, message)?)
        }
        "panic" => {
            let message = obj
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    OracleError::RustcRunFailed(
                        "missing or non-string 'message' for panic outcome in result.json".into(),
                    )
                })?
                .to_string();
            ExecutionOutcome::Panic(message)
        }
        other => {
            return Err(OracleError::RustcRunFailed(format!(
                "unknown oracle result kind: {other:?}"
            )));
        }
    };

    Ok(ParsedRustcResult {
        outcome,
        replay_exhausted,
        replay_remaining,
        replay_mismatch,
    })
}

#[cfg(windows)]
fn binary_name() -> &'static str {
    "oracle_guest.exe"
}

#[cfg(not(windows))]
fn binary_name() -> &'static str {
    "oracle_guest"
}

fn generate_wrapper_source(program_src: &str) -> String {
    let mut out = String::with_capacity(program_src.len() + 4096);
    out.push_str(
        r#"#![allow(unused)]

mod guest {
    #![allow(unused)]
"#,
    );
    out.push_str(program_src);
    out.push_str(
        r#"
    use std::fmt::Write as _;
}

struct StrictReplayHost {
    inner: tine_std::host::ReplayHost,
    mismatch: std::sync::Mutex<Option<String>>,
}

impl tine_std::host::HostBackend for StrictReplayHost {
    fn call(&self, req: tine_std::host::HostRequest) -> tine_std::Result<tine_std::json::Value> {
        let cap = req.capability.clone();
        let method = req.method.clone();
        let args_str = tine_std::json::to_string(&req.args);
        let before_rem = self.inner.remaining();
        let res = self.inner.call(req);
        let after_rem = self.inner.remaining();
        if after_rem == before_rem {
            if let Ok(mut guard) = self.mismatch.lock() {
                if guard.is_none() {
                    *guard = Some(format!(
                        "rustc replay mismatch or extra call at {cap}.{method}({args_str}): {res:?}"
                    ));
                }
            }
        }
        res
    }
}

"#);
    out.push_str(include_str!("guest_codec.rs"));
    out.push_str(
        r#"
fn main() {
    let log_path = std::env::var("TINE_ORACLE_LOG_FILE").expect("TINE_ORACLE_LOG_FILE");
    let result_path = std::env::var("TINE_ORACLE_RESULT_FILE").expect("TINE_ORACLE_RESULT_FILE");
    let allow_exec = std::env::var("TINE_ORACLE_ALLOW_EXEC")
        .map(|v| v == "1")
        .unwrap_or(false);

    let log_raw = std::fs::read_to_string(&log_path).expect("read TINE_ORACLE_LOG_FILE");
    let log = parse_host_call_log(&log_raw).expect("parse HostCallLog");

    let replay = std::sync::Arc::new(StrictReplayHost {
        inner: tine_std::host::ReplayHost::new(log),
        mismatch: std::sync::Mutex::new(None),
    });
    let backend: std::sync::Arc<dyn tine_std::host::HostBackend> = replay.clone();

    let panic_slot: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let hook_slot = std::sync::Arc::clone(&panic_slot);
    std::panic::set_hook(Box::new(move |info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "explicit panic".to_string()
        };
        if let Ok(mut guard) = hook_slot.lock() {
            *guard = Some(msg);
        }
    }));

    let run_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let cx = tine_std::cx::Cx::from_backend_with_exec(backend, allow_exec);
        tine_std::host::block_on(guest::run(cx))
    }));

    let _ = std::io::Write::flush(&mut std::io::stdout());
    let _ = std::io::Write::flush(&mut std::io::stderr());

    let mismatch = replay.mismatch.lock().ok().and_then(|g| g.clone());
    let replay_exhausted = replay.inner.is_exhausted() && mismatch.is_none();
    let replay_remaining = replay.inner.remaining();

    let mut doc = tine_std::collections::BTreeMap::new();
    doc.insert(
        "replay_exhausted".to_string(),
        tine_std::json::Value::Bool(replay_exhausted),
    );
    doc.insert(
        "replay_remaining".to_string(),
        tine_std::json::Value::Int(replay_remaining as i64),
    );
    if let Some(ref m) = mismatch {
        doc.insert(
            "replay_mismatch".to_string(),
            tine_std::json::Value::String(m.clone()),
        );
    }

    let exit_code = match run_res {
        Ok(Ok(())) => {
            doc.insert(
                "kind".to_string(),
                tine_std::json::Value::String("ok".to_string()),
            );
            if replay_exhausted { 0 } else { 102 }
        }
        Ok(Err(err)) => {
            let (variant, msg) = encode_tine_error(&err);
            doc.insert(
                "kind".to_string(),
                tine_std::json::Value::String("err".to_string()),
            );
            doc.insert(
                "variant".to_string(),
                tine_std::json::Value::String(variant.to_string()),
            );
            doc.insert(
                "message".to_string(),
                tine_std::json::Value::String(msg.to_string()),
            );
            if replay_exhausted { 0 } else { 102 }
        }
        Err(_) => {
            let msg = panic_slot
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "panic".to_string());
            doc.insert(
                "kind".to_string(),
                tine_std::json::Value::String("panic".to_string()),
            );
            doc.insert(
                "message".to_string(),
                tine_std::json::Value::String(msg),
            );
            101
        }
    };

    let json_out = tine_std::json::to_string(&tine_std::json::Value::Object(doc));
    std::fs::write(&result_path, json_out).expect("write TINE_ORACLE_RESULT_FILE");
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
"#,
    );
    out
}

pub(crate) fn verify_parity(
    vm: &VmRunReport,
    rustc: &RustcRunReport,
) -> Result<(), OracleError> {
    if !rustc.replay_exhausted {
        return Err(OracleError::HostCallLogMismatch(format!(
            "rustc ReplayHost was not exhausted ({} calls remaining; VM made {} calls); vm_outcome={:?}, rustc_outcome={:?}",
            rustc.replay_remaining,
            vm.host_log.records.len(),
            vm.outcome,
            rustc.outcome
        )));
    }

    if vm.stdout.as_bytes() != rustc.stdout.as_bytes() {
        return Err(OracleError::DifferentialMismatch(format!(
            "stdout mismatch (vm_outcome={:?}, rustc_outcome={:?}):\n--- tine_vm ({} bytes) ---\n{}\n--- rustc ({} bytes) ---\n{}",
            vm.outcome,
            rustc.outcome,
            vm.stdout.len(),
            vm.stdout,
            rustc.stdout.len(),
            rustc.stdout
        )));
    }

    let rustc_clean_stderr = match rustc.outcome {
        ExecutionOutcome::Panic(_) => strip_rustc_panic_banner(&rustc.stderr),
        _ => rustc.stderr.clone(),
    };

    if vm.stderr.as_bytes() != rustc_clean_stderr.as_bytes() {
        return Err(OracleError::DifferentialMismatch(format!(
            "stderr mismatch:\n--- tine_vm ({} bytes) ---\n{}\n--- rustc ({} bytes) ---\n{}",
            vm.stderr.len(),
            vm.stderr,
            rustc_clean_stderr.len(),
            rustc_clean_stderr
        )));
    }

    match (&vm.outcome, &rustc.outcome) {
        (ExecutionOutcome::Ok, ExecutionOutcome::Ok) => Ok(()),
        (ExecutionOutcome::Err(ve), ExecutionOutcome::Err(re)) => {
            if ve == re {
                Ok(())
            } else {
                Err(OracleError::DifferentialMismatch(format!(
                    "Err(TineError) mismatch:\n  tine_vm: {ve:?}\n  rustc:   {re:?}"
                )))
            }
        }
        (ExecutionOutcome::Panic(vp), ExecutionOutcome::Panic(rp)) => {
            if panic_messages_match(vp, rp) {
                Ok(())
            } else {
                Err(OracleError::DifferentialMismatch(format!(
                    "panic message mismatch:\n  tine_vm: {vp:?}\n  rustc:   {rp:?}"
                )))
            }
        }
        (vo, ro) => Err(OracleError::DifferentialMismatch(format!(
            "outcome mismatch:\n  tine_vm: {vo:?}\n  rustc:   {ro:?}\nstdout:\n{}\nstderr:\n{}",
            vm.stdout, vm.stderr
        ))),
    }
}

pub(crate) fn panic_messages_match(vm_msg: &str, rustc_msg: &str) -> bool {
    if vm_msg == rustc_msg {
        return true;
    }
    if vm_msg == "assertion failed" && rustc_msg.starts_with("assertion failed:") {
        return true;
    }
    if let (Some(vp), Some(rp)) = (vm_msg.split_once(';'), rustc_msg.split_once(';'))
        && vp.0 == rp.0
        && vp.0.contains("not a char boundary")
    {
        return true;
    }
    // String slicing OOB: VM emits "range {start|end} index {n} out of range for slice of length {len}",
    // whereas rustc emits "byte index {n} is out of bounds of `...`".
    if let (Some(vm_idx), Some(rc_idx)) = (
        extract_vm_slice_oob_index(vm_msg),
        extract_rustc_str_oob_index(rustc_msg),
    ) && vm_idx == rc_idx
    {
        return true;
    }
    // Reversed string slice: VM emits "slice index starts at {s} but ends at {e}",
    // whereas rustc emits "begin <= end ({s} <= {e}) when slicing `...`".
    if let Some(rest) = vm_msg.strip_prefix("slice index starts at ")
        && let Some((s, e)) = rest.split_once(" but ends at ")
        && rustc_msg.contains(&format!("begin <= end ({s} <= {e})"))
    {
        return true;
    }
    false
}

fn extract_vm_slice_oob_index(msg: &str) -> Option<&str> {
    let rest = msg
        .strip_prefix("range start index ")
        .or_else(|| msg.strip_prefix("range end index "))?;
    rest.split_once(" out of range for slice of length ")
        .map(|(idx, _)| idx)
}

fn extract_rustc_str_oob_index(msg: &str) -> Option<&str> {
    let stripped = msg
        .strip_prefix("start ")
        .or_else(|| msg.strip_prefix("end "))
        .unwrap_or(msg);
    let rest = stripped.strip_prefix("byte index ")?;
    rest.split_once(" is out of bounds of ")
        .or_else(|| rest.split_once(" is out of bounds for "))
        .map(|(idx, _)| idx)
}

fn is_backtrace_continuation(line: &str) -> bool {
    if line.starts_with(' ')
        || line.starts_with('\t')
        || line.starts_with("note: Some details are omitted")
        || line.starts_with("note: run with `RUST_BACKTRACE=1`")
    {
        return true;
    }
    if let Some((prefix, _)) = line.split_once(": ")
        && prefix.len() >= 4
        && prefix.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

/// Strips a standard `rustc` panic banner (`thread '...' panicked at ...`, backtrace note,
/// and optional `stack backtrace:` block) from `stderr` if present, preserving any guest
/// `eprintln!` output emitted outside the panic banner.
pub(crate) fn strip_rustc_panic_banner(stderr: &str) -> String {
    let mut kept = Vec::new();
    let lines: Vec<&str> = stderr.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("thread '") && line.contains("panicked at ") {
            // Skip the banner line, the panic payload line(s), and optional note/backtrace lines.
            i += 1;
            while i < lines.len()
                && !lines[i].starts_with("note: run with `RUST_BACKTRACE=1`")
                && !lines[i].starts_with("stack backtrace:")
            {
                i += 1;
            }
            if i < lines.len() && lines[i].starts_with("note: run with `RUST_BACKTRACE=1`") {
                i += 1;
            }
            if i < lines.len() && lines[i].starts_with("stack backtrace:") {
                i += 1;
                while i < lines.len() && is_backtrace_continuation(lines[i]) {
                    i += 1;
                }
            }
            continue;
        }
        kept.push(line);
        i += 1;
    }
    let mut result = kept.join("\n");
    if stderr.ends_with('\n') && !result.is_empty() {
        result.push('\n');
    }
    result
}

pub(crate) fn verify_rejection_parity_impl(
    invalid_src: &str,
    require_entrypoint: bool,
) -> Result<RejectionParityReport, OracleError> {
    let std_info = prebuilt_tine_std()?;
    let tmp = TempDir::new().map_err(|e| OracleError::Io(format!("create TempDir: {e}")))?;

    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = if require_entrypoint {
        let main_rs_path = tmp.path().join("main.rs");
        let bin_path = tmp.path().join(binary_name());
        fs::write(&main_rs_path, generate_wrapper_source(invalid_src))
            .map_err(|e| OracleError::Io(format!("write reject main.rs: {e}")))?;
        let mut cmd = Command::new(rustc);
        cmd.args(["--edition", "2024", "-C", "overflow-checks=yes", "--extern"])
            .arg(format!("tine_std={}", std_info.rlib_path.display()));
        for dir in &std_info.dep_dirs {
            cmd.arg("-L").arg(format!("dependency={}", dir.display()));
        }
        cmd.arg(&main_rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .map_err(|e| OracleError::Io(format!("invoke rustc: {e}")))?
    } else {
        let guest_rs_path = tmp.path().join("guest.rs");
        let rmeta_path = tmp.path().join("libtine_guest_reject.rmeta");
        fs::write(&guest_rs_path, invalid_src)
            .map_err(|e| OracleError::Io(format!("write guest.rs: {e}")))?;
        let mut cmd = Command::new(rustc);
        cmd.args([
            "--edition",
            "2024",
            "-C",
            "overflow-checks=yes",
            "--crate-type",
            "lib",
            "--crate-name",
            "tine_guest_reject",
            "--emit=metadata",
            "--extern",
        ])
        .arg(format!("tine_std={}", std_info.rlib_path.display()));
        for dir in &std_info.dep_dirs {
            cmd.arg("-L").arg(format!("dependency={}", dir.display()));
        }
        cmd.arg(&guest_rs_path)
            .arg("-o")
            .arg(&rmeta_path)
            .output()
            .map_err(|e| OracleError::Io(format!("invoke rustc: {e}")))?
    };

    if output.status.success() {
        return Err(OracleError::ExpectedRustcRejection(invalid_src.to_string()));
    }
    let rustc_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    let check_out = check_source(
        invalid_src,
        CheckOptions {
            require_entrypoint,
            ..CheckOptions::all()
        },
    );
    if !check_out.has_errors() {
        return Err(OracleError::MissingTineRejection { rustc_stderr });
    }

    Ok(RejectionParityReport {
        rustc_stderr,
        tine_diagnostics: check_out.diagnostics,
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;
    use crate::guest_codec::{decode_tine_error, encode_tine_error, parse_host_call_log};

    #[test]
    fn build_guest_command_sets_rust_backtrace_zero() {
        let cmd = build_guest_command(
            Path::new("/tmp/oracle_guest"),
            Path::new("/tmp/host_log.json"),
            Path::new("/tmp/result.json"),
            false,
        );
        let envs: BTreeMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
            .collect();
        assert_eq!(
            envs.get(OsStr::new("RUST_BACKTRACE")),
            Some(&Some(OsStr::new("0").to_os_string()))
        );
        assert_eq!(
            envs.get(OsStr::new("TINE_ORACLE_ALLOW_EXEC")),
            Some(&Some(OsStr::new("0").to_os_string()))
        );
    }

    #[test]
    fn strip_rustc_panic_banner_skips_stack_backtrace_blocks() {
        let bt1 = concat!(
            "guest stderr line\n",
            "thread 'main' panicked at src/main.rs:12:5:\n",
            "assertion `left == right` failed\n  left: 1\n right: 2\n",
            "stack backtrace:\n",
            "   0: std::panicking::begin_panic_handler\n",
            "             at /rustc/1.94.1/library/std/src/panicking.rs:645:5\n",
            "   1: core::panicking::panic_fmt\n",
            "             at /rustc/1.94.1/library/core/src/panicking.rs:72:14\n",
            "note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.\n",
        );
        assert_eq!(strip_rustc_panic_banner(bt1), "guest stderr line\n");

        let bt_full_with_after = concat!(
            "before\n",
            "thread 'main' panicked at src/main.rs:9:1:\n",
            "boom\n",
            "stack backtrace:\n",
            "   0: foo::bar\n",
            "             at src/main.rs:9:1\n",
            "   1: std::rt::lang_start\n",
            "after\n",
        );
        assert_eq!(strip_rustc_panic_banner(bt_full_with_after), "before\nafter\n");

        let only_bt = concat!(
            "thread 'main' panicked at src/main.rs:1:1:\n",
            "boom\n",
            "stack backtrace:\n",
            "   0: foo\n",
            "note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.\n",
        );
        assert_eq!(strip_rustc_panic_banner(only_bt), "");
    }

    #[test]
    fn decode_tine_error_fails_closed_on_malformed_json() {
        // Roundtrip all 16 variants via encode_tine_error
        let all_variants = [
            TineError::Io("io".into()),
            TineError::PermissionDenied("perm".into()),
            TineError::NotFound("nf".into()),
            TineError::InvalidInput("inv".into()),
            TineError::Json("json".into()),
            TineError::Regex("re".into()),
            TineError::Csv("csv".into()),
            TineError::Patch("patch".into()),
            TineError::Host("host".into()),
            TineError::Limit("limit".into()),
            TineError::Conflict("conf".into()),
            TineError::Rejected("rej".into()),
            TineError::TooLarge("big".into()),
            TineError::Unavailable("unavail".into()),
            TineError::Other("other".into()),
            TineError::Custom("custom".into()),
        ];
        for err in &all_variants {
            let (variant, msg) = encode_tine_error(err);
            let mut obj = BTreeMap::new();
            obj.insert(variant.to_string(), JsonValue::String(msg.to_string()));
            let decoded = decode_tine_error(&JsonValue::Object(obj)).expect("roundtrip");
            assert_eq!(&decoded, err);
        }

        // Non-object values
        for bad_val in [
            JsonValue::Null,
            JsonValue::Bool(true),
            JsonValue::Int(1),
            JsonValue::String("NotFound".into()),
            JsonValue::Array(vec![]),
        ] {
            assert!(
                decode_tine_error(&bad_val).is_err(),
                "expected error for non-object {bad_val:?}"
            );
        }

        // Empty and multi-key objects
        assert!(decode_tine_error(&JsonValue::Object(BTreeMap::new())).is_err());
        let mut multi = BTreeMap::new();
        multi.insert("Io".into(), JsonValue::String("a".into()));
        multi.insert("Json".into(), JsonValue::String("b".into()));
        assert!(decode_tine_error(&JsonValue::Object(multi)).is_err());

        // Non-string message must fail closed (never silently turn into "")
        for bad_msg in [
            JsonValue::Null,
            JsonValue::Bool(false),
            JsonValue::Int(42),
            JsonValue::Float(1.5),
            JsonValue::Array(vec![]),
            JsonValue::Object(BTreeMap::new()),
        ] {
            let mut obj = BTreeMap::new();
            obj.insert("NotFound".to_string(), bad_msg.clone());
            let err = decode_tine_error(&JsonValue::Object(obj))
                .expect_err("non-string message must fail closed");
            assert!(err.contains("expected string message"), "got: {err}");
        }

        // Unknown variant
        let mut unknown = BTreeMap::new();
        unknown.insert("Bogus".to_string(), JsonValue::String("msg".into()));
        assert!(decode_tine_error(&JsonValue::Object(unknown)).is_err());
    }

    #[test]
    fn parse_host_call_log_fails_closed_on_malformed_json() {
        let valid = r#"{
            "records": [
                {"capability": "clock", "method": "now", "args": {}, "result": {"Ok": 123}},
                {"capability": "repo", "method": "read", "args": null, "result": {"Err": {"NotFound": "missing"}}}
            ]
        }"#;
        let parsed = parse_host_call_log(valid).expect("valid host log");
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[1].args, JsonValue::Null);
        assert_eq!(
            parsed.records[1].result,
            Err(TineError::NotFound("missing".into()))
        );

        // Missing `args` must fail closed (never silently default to Null)
        let missing_args = r#"{
            "records": [
                {"capability": "clock", "method": "now", "result": {"Ok": 123}}
            ]
        }"#;
        let err = parse_host_call_log(missing_args).expect_err("missing args must fail");
        assert!(err.contains("missing args"), "got: {err}");

        // Non-string error message inside Err must fail closed
        let bad_err_msg = r#"{
            "records": [
                {"capability": "repo", "method": "read", "args": {}, "result": {"Err": {"NotFound": 999}}}
            ]
        }"#;
        assert!(parse_host_call_log(bad_err_msg).is_err());

        // Missing capability / method / records / ambiguous result
        for bad_json in [
            "{}",
            r#"{"records": [{"method": "now", "args": {}, "result": {"Ok": 1}}]}"#,
            r#"{"records": [{"capability": "clock", "args": {}, "result": {"Ok": 1}}]}"#,
            r#"{"records": [{"capability": "clock", "method": "now", "args": {}, "result": {}}]}"#,
            r#"{"records": [{"capability": "clock", "method": "now", "args": {}, "result": {"Ok": 1, "Err": {"Io": "x"}}}]}"#,
        ] {
            assert!(
                parse_host_call_log(bad_json).is_err(),
                "expected failure for malformed log: {bad_json}"
            );
        }
    }

    #[test]
    fn parse_result_json_fails_closed_on_malformed_json() {
        let ok = parse_result_json(r#"{"kind":"ok","replay_exhausted":true,"replay_remaining":0}"#)
            .expect("valid ok");
        assert_eq!(ok.outcome, ExecutionOutcome::Ok);
        assert!(ok.replay_exhausted);
        assert_eq!(ok.replay_remaining, 0);
        assert_eq!(ok.replay_mismatch, None);

        let err_res = parse_result_json(
            r#"{"kind":"err","variant":"NotFound","message":"gone","replay_exhausted":false,"replay_remaining":2,"replay_mismatch":"extra"}"#,
        )
        .expect("valid err");
        assert_eq!(
            err_res.outcome,
            ExecutionOutcome::Err(TineError::NotFound("gone".into()))
        );
        assert!(!err_res.replay_exhausted);
        assert_eq!(err_res.replay_remaining, 2);
        assert_eq!(err_res.replay_mismatch.as_deref(), Some("extra"));

        for bad in [
            "{not json",
            "[]",
            r#"{"kind":"ok","replay_remaining":0}"#,
            r#"{"kind":"ok","replay_exhausted":"yes","replay_remaining":0}"#,
            r#"{"kind":"ok","replay_exhausted":true}"#,
            r#"{"kind":"ok","replay_exhausted":true,"replay_remaining":-1}"#,
            r#"{"kind":"ok","replay_exhausted":true,"replay_remaining":0,"replay_mismatch":42}"#,
            r#"{"replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"bogus","replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"err","message":"x","replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"err","variant":123,"message":"x","replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"err","variant":"Custom","replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"err","variant":"Custom","message":null,"replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"err","variant":"Bogus","message":"x","replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"panic","replay_exhausted":true,"replay_remaining":0}"#,
            r#"{"kind":"panic","message":99,"replay_exhausted":true,"replay_remaining":0}"#,
        ] {
            assert!(
                parse_result_json(bad).is_err(),
                "expected parse_result_json to fail closed on: {bad}"
            );
        }
    }
}
