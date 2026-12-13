#![forbid(unsafe_code)]

//! `tine_dev` — Developer-only CLI for Tine maintainers (`ifgen`, `oracle`, `bench`, `replay`).
//! Kept separate from `tine_cli` so production deployments never compile or link dev tools.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use tine_bc::BcModule;
use tine_check::{CheckOptions, MemoryModuleProvider, NoopModuleProvider, check_source_with_provider};
use tine_oracle::{
    DifferentialReport, OracleOptions, run_differential_sim_with_options,
    run_differential_with_options,
};
use tine_proto::CapProfile;
use tine_snap::{ReplaySession, read_replay_jsonl};
use tine_std::host::SimFixture;
use tine_vm::{HeapObj, MeteredHeap, Value, Vm, VmLimits, VmOutcome};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Developer-only `tine-dev` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "tine-dev",
    version,
    about = "Tine maintainer developer tools (ifgen, differential oracle, benchmark suite)"
)]
pub struct DevCli {
    #[command(subcommand)]
    pub command: DevCommand,
}

#[derive(Debug, Subcommand)]
pub enum DevCommand {
    /// Check or regenerate `tine_ifgen` interface artifacts from `cx.rs`.
    Ifgen(IfgenArgs),
    /// Run differential parity checks between `tine_vm` and `rustc`.
    Oracle(OracleArgs),
    /// Run the §7 benchmark suite across task fixtures.
    Bench(BenchArgs),
    /// Deterministically replay a recorded `HostCallLog` (optionally with `--oracle`).
    Replay(DevReplayArgs),
}

#[derive(Debug, Args)]
pub struct IfgenArgs {
    /// Workspace root directory containing `tine_std/src/cx.rs`.
    #[arg(long, value_name = "DIR", default_value = ".")]
    pub workspace: PathBuf,
    /// Check whether all generated artifacts are up to date (exits 1 if stale).
    #[arg(long, conflicts_with = "write")]
    pub check: bool,
    /// Regenerate all interface artifacts (default when `--check` is omitted).
    #[arg(long, conflicts_with = "check")]
    pub write: bool,
    /// Render tool documentation filtered for a capability profile (e.g. `wot`, `wot-ro`, `local`).
    #[arg(long, value_name = "PROFILE", conflicts_with_all = ["check", "write"])]
    pub profile: Option<String>,
    /// Write profile-filtered tool documentation to `<FILE>` instead of stdout.
    #[arg(long, value_name = "FILE", requires = "profile")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct OracleArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Fixture directory containing `fixture.json` and optional `repo/`.
    #[arg(long, value_name = "DIR", conflicts_with = "log")]
    pub fixture: Option<PathBuf>,
    /// Recorded JSONL `HostCallLog` file to replay differentially.
    #[arg(long, value_name = "LOG.JSONL", conflicts_with = "fixture")]
    pub log: Option<PathBuf>,
    /// Explicit read-only `cx.repo` root (defaults to `<fixture>/repo` or temp empty dir).
    #[arg(long, value_name = "DIR", conflicts_with = "log")]
    pub repo: Option<PathBuf>,
    /// Maximum VM fuel budget.
    #[arg(long)]
    pub fuel: Option<u64>,
    /// Maximum VM heap memory in bytes.
    #[arg(long)]
    pub mem: Option<usize>,
    /// Grant `cx.exec.run(...)` capability.
    #[arg(long)]
    pub allow_exec: bool,
    /// Output JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Directory containing task fixture subdirectories.
    #[arg(long, value_name = "DIR", default_value = "fixtures")]
    pub fixtures: PathBuf,
    /// Optional output path for the Markdown benchmark report.
    #[arg(long, value_name = "MD_FILE")]
    pub out: Option<PathBuf>,
    /// Optional output path for the JSON benchmark report.
    #[arg(long, value_name = "JSON_FILE")]
    pub json_out: Option<PathBuf>,
    /// Skip the `rustc` + `SimHost` baseline runner.
    #[arg(long)]
    pub skip_rustc: bool,
    /// Exit non-zero if any enabled runner fails a task or §7 targets fail.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct DevReplayArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Path to the recorded JSONL `HostCallLog`.
    #[arg(long, value_name = "LOG.JSONL")]
    pub log: PathBuf,
    /// Verify bit-exact parity against `rustc` via `tine_oracle::run_differential`.
    #[arg(long)]
    pub oracle: bool,
    /// Directory containing `lib::<name>` modules (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Maximum VM fuel budget.
    #[arg(long)]
    pub fuel: Option<u64>,
    /// Maximum VM heap memory in bytes.
    #[arg(long)]
    pub mem: Option<usize>,
    /// Grant `cx.exec.run(...)` capability.
    #[arg(long)]
    pub allow_exec: bool,
    /// Always print VM metrics (`fuel`, `peak_memory_bytes`, exit status) to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

/// Runs `tine-dev` from process environment arguments.
pub fn run_from_env() -> ExitCode {
    run_from_args(std::env::args_os())
}

/// Parses and executes `tine-dev` from an iterator of command-line arguments.
pub fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match DevCli::try_parse_from(args) {
        Ok(c) => c,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            return ExitCode::from(u8::try_from(code).unwrap_or(2));
        }
    };

    match execute_cli(cli) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

/// Dispatches a parsed [`DevCli`] command and returns its exit code.
pub fn execute_cli(cli: DevCli) -> Result<u8, String> {
    match cli.command {
        DevCommand::Ifgen(args) => cmd_ifgen(args),
        DevCommand::Oracle(args) => cmd_oracle(args),
        DevCommand::Bench(args) => cmd_bench(args),
        DevCommand::Replay(args) => cmd_replay(args),
    }
}

fn cmd_ifgen(args: IfgenArgs) -> Result<u8, String> {
    if let Some(profile_name) = args.profile.as_deref() {
        let profile = CapProfile::from_name(profile_name)?;
        let cx_path = args.workspace.join(tine_ifgen::CX_SOURCE_REL_PATH);
        let iface = tine_ifgen::parse_cx_file(&cx_path)
            .map_err(|e| format!("failed to parse {}: {e}", cx_path.display()))?;
        let rendered = tine_ifgen::render_doc::render_rust_tool_doc_for_profile(&iface, profile);
        if let Some(out_path) = args.out.as_deref() {
            ensure_parent_dir(out_path)?;
            fs::write(out_path, rendered)
                .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
        } else {
            print!("{rendered}");
        }
        return Ok(0);
    }

    if args.check {
        let stale = tine_ifgen::check_up_to_date(&args.workspace)
            .map_err(|e| format!("ifgen check failed: {e}"))?;
        if stale.is_empty() {
            println!("ifgen: all generated artifacts are up to date");
            Ok(0)
        } else {
            for path in stale {
                eprintln!("stale or missing: {}", path.display());
            }
            Ok(1)
        }
    } else {
        let generated = tine_ifgen::generate_all(&args.workspace)
            .map_err(|e| format!("ifgen write failed: {e}"))?;
        for path in generated {
            println!("generated: {}", path.display());
        }
        Ok(0)
    }
}

fn cmd_oracle(args: OracleArgs) -> Result<u8, String> {
    let src = read_utf8_file(&args.file)?;
    let limits = build_vm_limits(args.fuel, args.mem);

    let report: DifferentialReport = if let Some(log_path) = args.log.as_deref() {
        let raw_log = read_utf8_file(log_path)?;
        let log = read_replay_jsonl(&raw_log)
            .map_err(|e| format!("failed to parse {}: {e}", log_path.display()))?;
        let allow_exec = args.allow_exec || log.records.iter().any(|r| r.capability == "exec");
        run_differential_with_options(
            &src,
            log,
            OracleOptions {
                allow_exec,
                vm_limits: limits,
            },
        )
        .map_err(|e| format!("oracle parity failed: {e}"))?
    } else {
        let (sim_fixture, repo_dir, _temp_repo) = load_sim_fixture_and_repo(
            args.fixture.as_deref(),
            args.repo.as_deref(),
            args.allow_exec,
            true,
        )?;
        let allow_exec = sim_fixture.allow_exec;
        run_differential_sim_with_options(
            &src,
            &repo_dir,
            sim_fixture,
            OracleOptions {
                allow_exec,
                vm_limits: limits,
            },
        )
        .map_err(|e| format!("oracle parity failed: {e}"))?
    };

    if args.json {
        let payload = json!({
            "parity": true,
            "outcome": format!("{:?}", report.vm.outcome),
            "fuel_used": report.vm.fuel_used,
            "peak_memory_bytes": report.vm.peak_memory,
            "host_calls": report.vm.host_log.records.len(),
            "stdout": report.vm.stdout,
            "stderr": report.vm.stderr,
            "work_file_count": report.work_files.len(),
        });
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize oracle JSON: {e}"))?;
        println!("{rendered}");
    } else {
        println!(
            "parity: OK (outcome={:?}, fuel={}, peak_memory_bytes={}, host_calls={}, work_files={})",
            report.vm.outcome,
            report.vm.fuel_used,
            report.vm.peak_memory,
            report.vm.host_log.records.len(),
            report.work_files.len()
        );
        if !report.vm.stdout.is_empty() {
            print!("{}", report.vm.stdout);
        }
        if !report.vm.stderr.is_empty() {
            eprint!("{}", report.vm.stderr);
        }
    }
    Ok(0)
}

fn cmd_bench(args: BenchArgs) -> Result<u8, String> {
    let report = tine_bench::run_suite(&args.fixtures, !args.skip_rustc)
        .map_err(|e| format!("benchmark suite failed: {e}"))?;
    let markdown = tine_bench::render_markdown(&report);

    if let Some(md_path) = args.out.as_deref() {
        ensure_parent_dir(md_path)?;
        fs::write(md_path, &markdown)
            .map_err(|e| format!("failed to write {}: {e}", md_path.display()))?;
    }

    if let Some(json_path) = args.json_out.as_deref() {
        let json_str = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize benchmark JSON: {e}"))?;
        ensure_parent_dir(json_path)?;
        fs::write(json_path, json_str)
            .map_err(|e| format!("failed to write {}: {e}", json_path.display()))?;
    }

    print!("{markdown}");

    let failed_runners: Vec<String> = report
        .runner_summaries
        .iter()
        .filter(|r| r.passed < r.total)
        .map(|r| format!("{} ({}/{})", r.runner_name, r.passed, r.total))
        .collect();

    if !failed_runners.is_empty() {
        eprintln!(
            "bench warning: runner(s) failed tasks: {}",
            failed_runners.join(", ")
        );
    }

    if args.strict && (!failed_runners.is_empty() || !report.section7_target.overall_passed) {
        return Ok(1);
    }

    Ok(0)
}

fn cmd_replay(args: DevReplayArgs) -> Result<u8, String> {
    let src = read_utf8_file(&args.file)?;
    let log_raw = read_utf8_file(&args.log)?;
    let log = read_replay_jsonl(&log_raw)
        .map_err(|e| format!("failed to parse {}: {e}", args.log.display()))?;

    let allow_exec = args.allow_exec || log.records.iter().any(|r| r.capability == "exec");
    let limits = build_vm_limits(args.fuel, args.mem);

    if args.oracle {
        if args.lib_dir.is_some() {
            return Err(
                "`tine-dev replay --oracle` does not support `--lib-dir` (oracle compiles standalone source)"
                    .to_string(),
            );
        }
        let report = run_differential_with_options(
            &src,
            log,
            OracleOptions {
                allow_exec,
                vm_limits: limits,
            },
        )
        .map_err(|e| format!("oracle differential replay failed: {e}"))?;

        print!("{}", report.vm.stdout);
        eprint!("{}", report.vm.stderr);

        let is_ok = matches!(report.vm.outcome, tine_oracle::ExecutionOutcome::Ok);
        if args.verbose || !is_ok {
            eprintln!(
                "tine-dev replay (oracle): parity=OK outcome={:?} fuel={} peak_memory_bytes={}",
                report.vm.outcome, report.vm.fuel_used, report.vm.peak_memory
            );
        } else {
            eprintln!(
                "oracle parity: OK (fuel={}, peak_memory_bytes={})",
                report.vm.fuel_used, report.vm.peak_memory
            );
        }
        return Ok(if is_ok { 0 } else { 1 });
    }

    let module = check_and_compile(&args.file, &src, args.lib_dir.as_deref())?;
    let mut vm = Vm::new(module, allow_exec, limits).map_err(|e| format!("Vm::new failed: {e}"))?;
    let session = ReplaySession::new(log);
    let outcome = session
        .run_vm(&mut vm)
        .map_err(|e| format!("replay failed: {e}"))?;

    if !session.is_exhausted() {
        return Err(format!(
            "replay log not exhausted: {} of {} record(s) remaining",
            session.remaining(),
            session.len()
        ));
    }

    print!("{}", vm.stdout);
    eprint!("{}", vm.stderr);

    let ok = match &outcome {
        VmOutcome::Finished(val) => decode_vm_unit_result(&vm.heap, val.clone()).is_ok(),
        _ => false,
    };
    if args.verbose || !ok {
        eprintln!(
            "tine-dev replay: outcome={:?} fuel={} peak_memory_bytes={}",
            outcome, vm.fuel_used, vm.heap.peak_bytes
        );
    }
    Ok(if ok { 0 } else { 1 })
}

fn check_and_compile(
    file: &Path,
    src: &str,
    lib_dir: Option<&Path>,
) -> Result<BcModule, String> {
    let opts = CheckOptions::all();
    let check_out = match lib_dir {
        Some(dir) => {
            let provider = load_lib_dir_provider(dir)?;
            check_source_with_provider(src, &provider, opts)
        }
        None => check_source_with_provider(src, &NoopModuleProvider, opts),
    };

    if check_out.has_errors() {
        let rendered = check_out.render(&file.display().to_string());
        eprint!("{rendered}");
        return Err(format!("tine_check failed for {}", file.display()));
    }

    tine_bc::compile_program(&check_out.program)
        .map_err(|e| format!("bytecode compilation failed: {e}"))
}

fn load_lib_dir_provider(dir: &Path) -> Result<MemoryModuleProvider, String> {
    if !dir.is_dir() {
        return Err(format!(
            "lib directory does not exist or is not a directory: {}",
            dir.display()
        ));
    }
    let mut modules = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            modules.push((stem.to_string(), read_utf8_file(&path)?));
        }
    }
    modules.sort_by(|a, b| a.0.cmp(&b.0));
    let mut provider = MemoryModuleProvider::new();
    for (name, source) in modules {
        provider.insert(name, source);
    }
    Ok(provider)
}

fn decode_vm_unit_result(heap: &MeteredHeap, val: Value) -> Result<(), String> {
    let Value::Heap(hid) = val else {
        return Err(format!("expected Result<()> heap object, got {val:?}"));
    };
    let obj = heap.get(hid).map_err(|e| format!("heap error: {e}"))?;
    match obj {
        HeapObj::Result(Ok(Value::Unit)) => Ok(()),
        other => Err(format!("expected Ok(()), got {other:?}")),
    }
}

/// Envelope allowing `fixture.json` files to carry a benchmark `"checker"` block
/// alongside [`SimFixture`]'s strict `#[serde(deny_unknown_fields)]` schema.
#[derive(Debug, Clone)]
pub struct FixtureJsonEnvelope {
    pub sim: SimFixture,
    pub checker: Option<serde_json::Value>,
}

impl FixtureJsonEnvelope {
    /// Parses a `fixture.json` string, allowing an optional top-level `"checker"` object
    /// while preserving `#[serde(deny_unknown_fields)]` validation on [`SimFixture`].
    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        let mut value: serde_json::Value = serde_json::from_str(raw)?;
        let checker = value.as_object_mut().and_then(|obj| obj.remove("checker"));
        let sim: SimFixture = serde_json::from_value(value)?;
        Ok(Self { sim, checker })
    }
}

fn load_sim_fixture_and_repo(
    fixture_dir: Option<&Path>,
    explicit_repo: Option<&Path>,
    allow_exec_flag: bool,
    default_allow_exec_without_fixture: bool,
) -> Result<(SimFixture, PathBuf, Option<TempDirGuard>), String> {
    let mut sim_fixture = if let Some(dir) = fixture_dir {
        let json_path = dir.join("fixture.json");
        let raw = read_utf8_file(&json_path)?;
        let mut parsed = FixtureJsonEnvelope::from_json_str(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", json_path.display()))?
            .sim;
        if allow_exec_flag {
            parsed.allow_exec = true;
        }
        parsed
    } else {
        SimFixture {
            allow_exec: allow_exec_flag || default_allow_exec_without_fixture,
            ..SimFixture::default()
        }
    };

    if allow_exec_flag {
        sim_fixture.allow_exec = true;
    }

    if let Some(repo) = explicit_repo {
        if !repo.is_dir() {
            return Err(format!(
                "repo directory does not exist or is not a directory: {}",
                repo.display()
            ));
        }
        return Ok((sim_fixture, repo.to_path_buf(), None));
    }

    if let Some(dir) = fixture_dir {
        let candidate = dir.join("repo");
        if candidate.is_dir() {
            return Ok((sim_fixture, candidate, None));
        }
    }

    let temp_repo = TempDirGuard::new("tine_dev_repo")?;
    let path = temp_repo.path().to_path_buf();
    Ok((sim_fixture, path, Some(temp_repo)))
}

fn build_vm_limits(fuel: Option<u64>, mem: Option<usize>) -> VmLimits {
    let mut limits = VmLimits::default();
    if let Some(f) = fuel {
        limits.max_fuel = f;
    }
    if let Some(m) = mem {
        limits.max_memory_bytes = m as u64;
    }
    limits
}

fn read_utf8_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}_{pid}_{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to create temp directory {}: {err}",
                        candidate.display()
                    ));
                }
            }
        }
        Err("failed to allocate unique temp directory".to_string())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
