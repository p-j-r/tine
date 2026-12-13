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
    sim_fixture: SimFixture,
    options: OracleOptions,
) -> Result<DifferentialReport, OracleError> {
    let allow_exec = sim_fixture.allow_exec;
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
    let check_out = check_source(
        program_src,
        CheckOptions {
            require_entrypoint: true,
        },
    );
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

    let run_out = Command::new(&bin_path)
        .env("TINE_ORACLE_LOG_FILE", &log_path)
        .env("TINE_ORACLE_RESULT_FILE", &result_path)
        .env("TINE_ORACLE_ALLOW_EXEC", if allow_exec { "1" } else { "0" })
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

    let parsed: serde_json::Value = serde_json::from_str(&result_raw).map_err(|e| {
        OracleError::RustcRunFailed(format!("invalid result.json from oracle binary: {e}"))
    })?;

    let replay_exhausted = parsed["replay_exhausted"].as_bool().unwrap_or(false);
    let replay_remaining = parsed["replay_remaining"].as_u64().unwrap_or(0) as usize;
    let replay_mismatch = parsed["replay_mismatch"].as_str().map(str::to_string);

    let outcome = match parsed["kind"].as_str() {
        Some("ok") => ExecutionOutcome::Ok,
        Some("err") => {
            let variant = parsed["variant"].as_str().unwrap_or("Custom");
            let message = parsed["message"].as_str().unwrap_or("").to_string();
            ExecutionOutcome::Err(build_tine_error(variant, message)?)
        }
        Some("panic") => {
            let message = parsed["message"].as_str().unwrap_or("").to_string();
            ExecutionOutcome::Panic(message)
        }
        other => {
            return Err(OracleError::RustcRunFailed(format!(
                "unknown oracle result kind: {other:?}"
            )));
        }
    };

    if let Some(mismatch) = replay_mismatch {
        return Err(OracleError::HostCallLogMismatch(mismatch));
    }

    Ok(RustcRunReport {
        stdout,
        stderr,
        outcome,
        exit_code: run_out.status.code(),
        replay_exhausted,
        replay_remaining,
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

fn decode_tine_error(val: &tine_std::json::Value) -> Result<tine_std::TineError, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "expected object for TineError".to_string())?;
    let (variant, msg_val) = obj
        .iter()
        .next()
        .ok_or_else(|| "empty TineError object".to_string())?;
    let msg = msg_val.as_str().unwrap_or("").to_string();
    match variant.as_str() {
        "Io" => Ok(tine_std::TineError::Io(msg)),
        "PermissionDenied" => Ok(tine_std::TineError::PermissionDenied(msg)),
        "NotFound" => Ok(tine_std::TineError::NotFound(msg)),
        "InvalidInput" => Ok(tine_std::TineError::InvalidInput(msg)),
        "Json" => Ok(tine_std::TineError::Json(msg)),
        "Regex" => Ok(tine_std::TineError::Regex(msg)),
        "Csv" => Ok(tine_std::TineError::Csv(msg)),
        "Patch" => Ok(tine_std::TineError::Patch(msg)),
        "Host" => Ok(tine_std::TineError::Host(msg)),
        "Limit" => Ok(tine_std::TineError::Limit(msg)),
        "Conflict" => Ok(tine_std::TineError::Conflict(msg)),
        "Rejected" => Ok(tine_std::TineError::Rejected(msg)),
        "TooLarge" => Ok(tine_std::TineError::TooLarge(msg)),
        "Unavailable" => Ok(tine_std::TineError::Unavailable(msg)),
        "Other" => Ok(tine_std::TineError::Other(msg)),
        "Custom" => Ok(tine_std::TineError::Custom(msg)),
        other => Err(format!("unknown TineError variant: {other}")),
    }
}

fn encode_tine_error(err: &tine_std::TineError) -> (&'static str, &str) {
    match err {
        tine_std::TineError::Io(m) => ("Io", m.as_str()),
        tine_std::TineError::PermissionDenied(m) => ("PermissionDenied", m.as_str()),
        tine_std::TineError::NotFound(m) => ("NotFound", m.as_str()),
        tine_std::TineError::InvalidInput(m) => ("InvalidInput", m.as_str()),
        tine_std::TineError::Json(m) => ("Json", m.as_str()),
        tine_std::TineError::Regex(m) => ("Regex", m.as_str()),
        tine_std::TineError::Csv(m) => ("Csv", m.as_str()),
        tine_std::TineError::Patch(m) => ("Patch", m.as_str()),
        tine_std::TineError::Host(m) => ("Host", m.as_str()),
        tine_std::TineError::Limit(m) => ("Limit", m.as_str()),
        tine_std::TineError::Conflict(m) => ("Conflict", m.as_str()),
        tine_std::TineError::Rejected(m) => ("Rejected", m.as_str()),
        tine_std::TineError::TooLarge(m) => ("TooLarge", m.as_str()),
        tine_std::TineError::Unavailable(m) => ("Unavailable", m.as_str()),
        tine_std::TineError::Other(m) => ("Other", m.as_str()),
        tine_std::TineError::Custom(m) => ("Custom", m.as_str()),
    }
}

fn parse_host_call_log(raw: &str) -> Result<tine_std::host::HostCallLog, String> {
    let root = tine_std::json::parse(raw).map_err(|e| e.to_string())?;
    let records_val = root
        .as_object()
        .and_then(|m| m.get("records"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| "missing records array in HostCallLog".to_string())?;

    let mut records = Vec::with_capacity(records_val.len());
    for item in records_val {
        let obj = item
            .as_object()
            .ok_or_else(|| "HostCallRecord must be an object".to_string())?;
        let capability = obj
            .get("capability")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing capability".to_string())?
            .to_string();
        let method = obj
            .get("method")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing method".to_string())?
            .to_string();
        let args = obj
            .get("args")
            .cloned()
            .unwrap_or(tine_std::json::Value::Null);
        let res_obj = obj
            .get("result")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "missing result object".to_string())?;
        let result = if let Some(ok_val) = res_obj.get("Ok") {
            Ok(ok_val.clone())
        } else if let Some(err_val) = res_obj.get("Err") {
            Err(decode_tine_error(err_val)?)
        } else {
            return Err("result object missing Ok or Err key".to_string());
        };
        records.push(tine_std::host::HostCallRecord {
            capability,
            method,
            args,
            result,
        });
    }
    Ok(tine_std::host::HostCallLog { records })
}

fn main() {
    let log_path = std::env::var("TINE_ORACLE_LOG_FILE").expect("TINE_ORACLE_LOG_FILE");
    let result_path = std::env::var("TINE_ORACLE_RESULT_FILE").expect("TINE_ORACLE_RESULT_FILE");
    let allow_exec = std::env::var("TINE_ORACLE_ALLOW_EXEC")
        .map(|v| v == "1")
        .unwrap_or(true);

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
            "stdout mismatch:\n--- tine_vm ({} bytes) ---\n{}\n--- rustc ({} bytes) ---\n{}",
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
    if let (Some(vp), Some(rp)) = (vm_msg.split_once(';'), rustc_msg.split_once(';')) {
        let vp_head = vp
            .0
            .strip_prefix("start ")
            .or_else(|| vp.0.strip_prefix("end "))
            .unwrap_or(vp.0);
        let rp_head = rp
            .0
            .strip_prefix("start ")
            .or_else(|| rp.0.strip_prefix("end "))
            .unwrap_or(rp.0);
        if vp_head == rp_head && vp_head.contains("not a char boundary") {
            return true;
        }
    }
    if let (Some(vm_rest), Some(rc_rest)) = (
        vm_msg.strip_prefix("from_ascii_radix: "),
        rustc_msg
            .strip_prefix("from_ascii_bytes_radix: ")
            .or_else(|| rustc_msg.strip_prefix("from_str_radix: "))
            .or_else(|| rustc_msg.strip_prefix("from_ascii_radix: ")),
    ) && vm_rest == rc_rest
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

/// Strips a standard `rustc` panic banner (`thread '...' panicked at ...` and backtrace note)
/// from `stderr` if present, preserving any guest `eprintln!` output emitted before the panic.
pub(crate) fn strip_rustc_panic_banner(stderr: &str) -> String {
    let mut kept = Vec::new();
    let lines: Vec<&str> = stderr.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("thread '") && line.contains("panicked at ") {
            // Skip the banner line, the panic payload line(s), and optional note lines.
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

    let check_out = check_source(invalid_src, CheckOptions { require_entrypoint });
    if !check_out.has_errors() {
        return Err(OracleError::MissingTineRejection { rustc_stderr });
    }

    Ok(RejectionParityReport {
        rustc_stderr,
        tine_diagnostics: check_out.diagnostics,
    })
}
