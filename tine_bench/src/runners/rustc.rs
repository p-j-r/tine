use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tine_oracle::prebuilt_tine_std;
use tine_std::host::{HostBackend, HostRequest, SimHost};
use tine_std::json::Value as JsonValue;

use crate::error::BenchError;
use crate::fixture::{LoadedFixture, collect_work_files, validate_checker};

/// Detailed execution output from compiling `solution.rs` with `rustc` against
/// `tine_oracle::prebuilt_tine_std()` and running live against `SimHost`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustcRunnerOutput {
    pub pass: bool,
    pub compile_us: u64,
    pub run_us: u64,
    pub stdout: String,
    pub stderr: String,
    #[serde(skip)]
    pub work_files: BTreeMap<String, Vec<u8>>,
    pub error: Option<String>,
}

/// Compiles `solution.rs` with `rustc --edition 2024 -C overflow-checks=yes` against
/// `tine_oracle::prebuilt_tine_std()`, executes it against a live `SimHost` IPC bridge,
/// and validates `CheckerSpec`.
pub fn run_tine_rustc(fixture: &LoadedFixture) -> Result<RustcRunnerOutput, BenchError> {
    let std_info = prebuilt_tine_std()
        .map_err(|e| BenchError::Oracle(format!("prebuilt_tine_std failed: {e}")))?;

    let tmp = TempDir::new()?;
    let main_rs_path = tmp.path().join("main.rs");
    let bin_path = tmp.path().join(guest_binary_name());
    let result_path = tmp.path().join("result.json");

    let wrapper_src = generate_sim_wrapper(&fixture.solution_rs);
    fs::write(&main_rs_path, wrapper_src)?;

    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let t_compile = Instant::now();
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
        .map_err(|e| BenchError::Runner(format!("failed to invoke rustc: {e}")))?;
    let compile_us = t_compile.elapsed().as_micros() as u64;

    if !compile_out.status.success() {
        let stderr = String::from_utf8_lossy(&compile_out.stderr).into_owned();
        return Ok(RustcRunnerOutput {
            pass: false,
            compile_us,
            run_us: 0,
            stdout: String::new(),
            stderr: stderr.clone(),
            work_files: BTreeMap::new(),
            error: Some(format!("rustc compilation failed:\n{stderr}")),
        });
    }

    let sim_host = SimHost::new(&fixture.repo_dir, fixture.sim_fixture.clone())
        .map_err(|e| BenchError::Runner(format!("SimHost init failed for {}: {e}", fixture.id)))?;
    let allow_exec = fixture.sim_fixture.allow_exec;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let done = AtomicBool::new(false);
    let bridge_error = thread::scope(|scope| {
        let host_ref = &sim_host;
        let done_ref = &done;
        let server_handle = scope.spawn(move || serve_sim_host(&listener, host_ref, done_ref));

        let t_run = Instant::now();
        let run_out = Command::new(&bin_path)
            .current_dir(tmp.path())
            .env("TINE_BENCH_HOST_ADDR", addr.to_string())
            .env("TINE_BENCH_RESULT_FILE", &result_path)
            .env("TINE_BENCH_ALLOW_EXEC", if allow_exec { "1" } else { "0" })
            .output();
        let run_us = t_run.elapsed().as_micros() as u64;

        done.store(true, Ordering::Release);
        let server_res = server_handle
            .join()
            .unwrap_or_else(|_| Err("SimHost IPC server thread panicked".to_string()));

        (run_out, run_us, server_res)
    });

    let (run_out_res, run_us, server_res) = bridge_error;
    let run_out =
        run_out_res.map_err(|e| BenchError::Runner(format!("failed to execute guest: {e}")))?;

    let stdout = String::from_utf8_lossy(&run_out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&run_out.stderr).into_owned();

    let mut error = server_res.err();
    if error.is_none() {
        match fs::read_to_string(&result_path) {
            Ok(raw) => {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
                    match parsed["kind"].as_str() {
                        Some("ok") => {}
                        Some("err") => {
                            let variant = parsed["variant"].as_str().unwrap_or("Custom");
                            let msg = parsed["message"].as_str().unwrap_or("");
                            error = Some(format!("guest returned Err({variant}({msg:?}))"));
                        }
                        Some("panic") => {
                            let msg = parsed["message"].as_str().unwrap_or("panic");
                            error = Some(format!("guest panicked: {msg}"));
                        }
                        other => {
                            error = Some(format!("unexpected result kind: {other:?}"));
                        }
                    }
                } else {
                    error = Some(format!("invalid result JSON from guest: {raw}"));
                }
            }
            Err(e) => {
                error = Some(format!(
                    "guest did not write result marker ({}, exit={:?}): {e}",
                    result_path.display(),
                    run_out.status.code()
                ));
            }
        }
    }

    if error.is_none() && !run_out.status.success() {
        error = Some(format!("guest exited with status {}", run_out.status));
    }

    let work_files = collect_work_files(sim_host.work_path())?;
    let validation = validate_checker(&fixture.checker, &stdout, &work_files);
    if error.is_none() && !validation.passed {
        error = Some(format!(
            "checker validation failed: {}",
            validation.failures.join("; ")
        ));
    }

    let pass = error.is_none() && validation.passed;
    Ok(RustcRunnerOutput {
        pass,
        compile_us,
        run_us,
        stdout,
        stderr,
        work_files,
        error,
    })
}

fn serve_sim_host(
    listener: &TcpListener,
    sim_host: &SimHost,
    done: &AtomicBool,
) -> Result<(), String> {
    let stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if done.load(Ordering::Acquire) {
                    return Ok(());
                }
                thread::sleep(Duration::from_micros(100));
            }
            Err(e) => return Err(format!("accept failed: {e}")),
        }
    };

    stream
        .set_nonblocking(false)
        .map_err(|e| format!("set_nonblocking(false) failed: {e}"))?;

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("TcpStream::try_clone failed: {e}"))?,
    );
    let mut writer = stream;
    let backend: &dyn HostBackend = sim_host;

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("IPC read_line failed: {e}"))?;
        if n == 0 {
            break;
        }
        let req: HostRequest = serde_json::from_str(line.trim_end())
            .map_err(|e| format!("invalid HostRequest JSON: {e}"))?;
        let res: std::result::Result<JsonValue, tine_std::TineError> = backend.call(req);
        let encoded =
            serde_json::to_string(&res).map_err(|e| format!("encode response failed: {e}"))?;
        writer
            .write_all(encoded.as_bytes())
            .map_err(|e| format!("IPC write failed: {e}"))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("IPC newline write failed: {e}"))?;
        writer.flush().map_err(|e| format!("IPC flush failed: {e}"))?;
    }

    Ok(())
}

#[cfg(windows)]
fn guest_binary_name() -> &'static str {
    "bench_guest.exe"
}

#[cfg(not(windows))]
fn guest_binary_name() -> &'static str {
    "bench_guest"
}

fn generate_sim_wrapper(program_src: &str) -> String {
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

struct SocketHostBackend {
    io: std::sync::Mutex<(std::io::BufReader<std::net::TcpStream>, std::net::TcpStream)>,
}

impl SocketHostBackend {
    fn connect(addr: &str) -> Result<Self, String> {
        let stream = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let reader_stream = stream.try_clone().map_err(|e| e.to_string())?;
        Ok(Self {
            io: std::sync::Mutex::new((std::io::BufReader::new(reader_stream), stream)),
        })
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

impl tine_std::host::HostBackend for SocketHostBackend {
    fn call(&self, req: tine_std::host::HostRequest) -> tine_std::Result<tine_std::json::Value> {
        use std::io::{BufRead as _, Write as _};
        let mut req_obj = tine_std::collections::BTreeMap::new();
        req_obj.insert(
            "capability".to_string(),
            tine_std::json::Value::String(req.capability),
        );
        req_obj.insert(
            "method".to_string(),
            tine_std::json::Value::String(req.method),
        );
        req_obj.insert("args".to_string(), req.args);
        let encoded = tine_std::json::to_string(&tine_std::json::Value::Object(req_obj));

        let mut guard = self
            .io
            .lock()
            .map_err(|_| tine_std::TineError::Host("IPC mutex poisoned".into()))?;
        let (reader, writer) = &mut *guard;
        writer
            .write_all(encoded.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .and_then(|()| writer.flush())
            .map_err(|e| tine_std::TineError::Host(format!("IPC write error: {e}")))?;

        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| tine_std::TineError::Host(format!("IPC read error: {e}")))?;
        if n == 0 {
            return Err(tine_std::TineError::Host("IPC host closed connection".into()));
        }

        let resp = tine_std::json::parse(line.trim_end())
            .map_err(|e| tine_std::TineError::Host(format!("IPC parse error: {e}")))?;
        let obj = resp
            .as_object()
            .ok_or_else(|| tine_std::TineError::Host("IPC response must be object".into()))?;
        if let Some(ok_val) = obj.get("Ok") {
            Ok(ok_val.clone())
        } else if let Some(err_val) = obj.get("Err") {
            let te = decode_tine_error(err_val).map_err(tine_std::TineError::Host)?;
            Err(te)
        } else {
            Err(tine_std::TineError::Host(
                "IPC response missing Ok or Err".into(),
            ))
        }
    }
}

fn main() {
    let addr = std::env::var("TINE_BENCH_HOST_ADDR").expect("TINE_BENCH_HOST_ADDR");
    let result_path = std::env::var("TINE_BENCH_RESULT_FILE").expect("TINE_BENCH_RESULT_FILE");
    let allow_exec = std::env::var("TINE_BENCH_ALLOW_EXEC")
        .map(|v| v == "1")
        .unwrap_or(true);

    let backend: std::sync::Arc<dyn tine_std::host::HostBackend> =
        std::sync::Arc::new(SocketHostBackend::connect(&addr).expect("connect to SimHost IPC"));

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

    let mut doc = tine_std::collections::BTreeMap::new();
    let exit_code = match run_res {
        Ok(Ok(())) => {
            doc.insert(
                "kind".to_string(),
                tine_std::json::Value::String("ok".to_string()),
            );
            0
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
            100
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
    std::fs::write(&result_path, json_out).expect("write TINE_BENCH_RESULT_FILE");
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
"#,
    );
    out
}
