#![forbid(unsafe_code)]

//! `tine_dev` — Developer-only CLI for Tine maintainers (`ifgen`, `oracle`, `bench`, `replay`, `fixture`).
//! Kept separate from `tine_cli` so production deployments never compile or link dev tools.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tine_bc::BcModule;
use tine_check::{
    CheckOptions, MemoryModuleProvider, NoopModuleProvider, check_source,
    check_source_with_provider,
};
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
    /// Run the benchmark suite across task fixtures.
    Bench(BenchArgs),
    /// Deterministically replay a recorded `HostCallLog` (optionally with `--oracle`).
    Replay(DevReplayArgs),
    /// Inspect and validate task/demo fixtures.
    Fixture(FixtureArgs),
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
    /// Skip the `rustc` + `SimHost` reference runner.
    #[arg(long)]
    pub skip_rustc: bool,
    /// Exit non-zero if any enabled runner fails a task or target checks fail.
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

#[derive(Debug, Args)]
pub struct FixtureArgs {
    #[command(subcommand)]
    pub command: FixtureCommand,
}

#[derive(Debug, Subcommand)]
pub enum FixtureCommand {
    /// Validate a `fixture.json` file, a single fixture directory, or a fixtures root directory.
    Validate(FixtureValidateArgs),
}

#[derive(Debug, Args)]
pub struct FixtureValidateArgs {
    /// Path to a `fixture.json` file, a fixture directory, or a fixtures root directory.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Also run `tine_check` on each fixture entrypoint (`solution.rs` / `task.rs`).
    #[arg(long)]
    pub check_source: bool,
    /// Output JSON validation summary to stdout.
    #[arg(long)]
    pub json: bool,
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
        DevCommand::Fixture(args) => cmd_fixture(args),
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

/// Strict schema for the optional `"checker"` block embedded in benchmark `fixture.json` files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrictCheckerSpec {
    #[serde(default)]
    pub stdout_contains: Vec<String>,
    #[serde(default)]
    pub stdout_not_contains: Vec<String>,
    #[serde(default)]
    pub work_files_exist: Vec<String>,
    #[serde(default)]
    pub work_file_contains: BTreeMap<String, CheckerContentSpec>,
}

/// Allowed expectation value for a `checker.work_file_contains` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CheckerContentSpec {
    Single(String),
    Multiple(Vec<String>),
}

/// Structured validation result for one discovered fixture manifest or directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureValidationEntry {
    pub name: String,
    pub path: String,
    pub fixture_json: String,
    pub source_file: Option<String>,
    pub has_repo: bool,
    pub ok: bool,
    pub errors: Vec<String>,
}

/// Aggregated validation report produced by `tine-dev fixture validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureValidationReport {
    pub ok: bool,
    pub path: String,
    pub total: usize,
    pub valid: usize,
    pub invalid: usize,
    pub fixtures: Vec<FixtureValidationEntry>,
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

    /// Reads and strictly parses a `fixture.json` file via [`Self::from_json_str`].
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = read_utf8_file(path)?;
        Self::from_json_str(&raw).map_err(|e| format!("failed to parse {}: {e}", path.display()))
    }

    /// Reads and strictly parses `<dir>/fixture.json` via [`Self::from_file`].
    pub fn from_dir(dir: &Path) -> Result<Self, String> {
        Self::from_file(&dir.join("fixture.json"))
    }

    /// Strictly parses the optional `"checker"` block (`#[serde(deny_unknown_fields)]`).
    pub fn parse_checker(&self) -> Result<Option<StrictCheckerSpec>, String> {
        let Some(val) = &self.checker else {
            return Ok(None);
        };
        let parsed: StrictCheckerSpec = serde_json::from_value(val.clone())
            .map_err(|e| format!("invalid `checker` schema: {e}"))?;
        Ok(Some(parsed))
    }

    /// Validates all internal relative paths, repository names, and JSON strings in the envelope.
    pub fn validate_paths_and_fields(&self) -> Vec<String> {
        let mut errors = Vec::new();

        if !self.sim.transcript_initial.is_empty()
            && let Err(e) = serde_json::from_str::<serde_json::Value>(&self.sim.transcript_initial)
        {
            errors.push(format!("invalid JSON in `transcript_initial`: {e}"));
        }

        for (idx, rule) in self.sim.exec.iter().enumerate() {
            if let Some(out_file) = rule.out_file.as_deref()
                && !out_file.is_empty()
                && let Err(e) =
                    validate_safe_relative_path(out_file, &format!("exec[{idx}].out_file"), false)
            {
                errors.push(e);
            }
            for (f_idx, changed) in rule.files_changed.iter().enumerate() {
                if let Err(e) = validate_safe_relative_path(
                    changed,
                    &format!("exec[{idx}].files_changed[{f_idx}]"),
                    false,
                ) {
                    errors.push(e);
                }
            }
        }

        for (repo_name, repo) in &self.sim.vc.repos {
            if let Err(e) = validate_vc_repo_name(repo_name) {
                errors.push(e);
            }
            for (rev_name, files) in &repo.revisions {
                if rev_name.is_empty() || rev_name.contains('\0') {
                    errors.push(format!(
                        "vc.repos.{repo_name}.revisions has invalid revision selector {rev_name:?}"
                    ));
                }
                for rel_path in files.keys() {
                    if let Err(e) = validate_safe_relative_path(
                        rel_path,
                        &format!("vc.repos.{repo_name}.revisions.{rev_name}"),
                        false,
                    ) {
                        errors.push(e);
                    }
                }
            }
            for rel_path in repo.blame.keys() {
                if let Err(e) = validate_safe_relative_path(
                    rel_path,
                    &format!("vc.repos.{repo_name}.blame"),
                    false,
                ) {
                    errors.push(e);
                }
            }
            for (chg_id, diags) in &repo.findings {
                if chg_id.is_empty() || chg_id.contains('\0') {
                    errors.push(format!(
                        "vc.repos.{repo_name}.findings has invalid change id {chg_id:?}"
                    ));
                }
                for (d_idx, diag) in diags.iter().enumerate() {
                    if !diag.path.is_empty()
                        && let Err(e) = validate_safe_relative_path(
                            &diag.path,
                            &format!("vc.repos.{repo_name}.findings.{chg_id}[{d_idx}].path"),
                            false,
                        )
                    {
                        errors.push(e);
                    }
                }
            }
            for (p_idx, deny_pat) in repo.deny_paths.iter().enumerate() {
                if let Err(e) = validate_safe_relative_path(
                    deny_pat,
                    &format!("vc.repos.{repo_name}.deny_paths[{p_idx}]"),
                    true,
                ) {
                    errors.push(e);
                }
            }
        }

        match self.parse_checker() {
            Ok(Some(checker)) => {
                for (idx, rel_path) in checker.work_files_exist.iter().enumerate() {
                    if let Err(e) = validate_safe_relative_path(
                        rel_path,
                        &format!("checker.work_files_exist[{idx}]"),
                        false,
                    ) {
                        errors.push(e);
                    }
                }
                for rel_path in checker.work_file_contains.keys() {
                    if let Err(e) = validate_safe_relative_path(
                        rel_path,
                        "checker.work_file_contains",
                        false,
                    ) {
                        errors.push(e);
                    }
                }
            }
            Ok(None) => {}
            Err(e) => errors.push(e),
        }

        errors
    }
}

fn cmd_fixture(args: FixtureArgs) -> Result<u8, String> {
    match args.command {
        FixtureCommand::Validate(validate_args) => cmd_fixture_validate(validate_args),
    }
}

fn cmd_fixture_validate(args: FixtureValidateArgs) -> Result<u8, String> {
    let report = validate_fixtures_path(&args.path, args.check_source)?;

    if args.json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize fixture validation JSON: {e}"))?;
        println!("{rendered}");
    } else if report.ok {
        let noun = if report.valid == 1 {
            "fixture"
        } else {
            "fixtures"
        };
        println!("validated {} {noun} cleanly", report.valid);
    } else {
        for entry in report.fixtures.iter().filter(|f| !f.ok) {
            eprintln!("invalid fixture {} ({}):", entry.name, entry.path);
            for err in &entry.errors {
                eprintln!("  - {err}");
            }
        }
        eprintln!(
            "fixture validation failed: {} of {} fixtures had errors",
            report.invalid, report.total
        );
    }

    Ok(if report.ok { 0 } else { 1 })
}

/// Validates a single `fixture.json` file, a single fixture directory, or a root directory
/// containing multiple fixture subdirectories.
pub fn validate_fixtures_path(
    path: &Path,
    check_source_code: bool,
) -> Result<FixtureValidationReport, String> {
    let targets = discover_fixture_targets(path)?;
    let mut entries = Vec::with_capacity(targets.len());

    for target in targets {
        let entry = match target {
            FixtureTarget::ManifestFile(json_path) => validate_manifest_file(&json_path),
            FixtureTarget::FixtureDir(dir) => validate_fixture_dir(&dir, check_source_code),
        };
        entries.push(entry);
    }

    let total = entries.len();
    let invalid = entries.iter().filter(|e| !e.ok).count();
    let valid = total.saturating_sub(invalid);

    Ok(FixtureValidationReport {
        ok: invalid == 0 && total > 0,
        path: path.display().to_string(),
        total,
        valid,
        invalid,
        fixtures: entries,
    })
}

enum FixtureTarget {
    ManifestFile(PathBuf),
    FixtureDir(PathBuf),
}

fn discover_fixture_targets(path: &Path) -> Result<Vec<FixtureTarget>, String> {
    fs::symlink_metadata(path)
        .map_err(|e| format!("cannot access {}: {e}", path.display()))?;
    let meta = fs::metadata(path)
        .map_err(|e| format!("cannot resolve {}: {e}", path.display()))?;

    if meta.is_file() {
        return Ok(vec![FixtureTarget::ManifestFile(path.to_path_buf())]);
    }
    if !meta.is_dir() {
        return Err(format!(
            "expected a fixture.json file or directory at {}",
            path.display()
        ));
    }

    if path.join("fixture.json").symlink_metadata().is_ok() {
        return Ok(vec![FixtureTarget::FixtureDir(path.to_path_buf())]);
    }

    let mut subdirs = Vec::new();
    let read_dir =
        fs::read_dir(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    for entry in read_dir {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", path.display()))?;
        let child = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let is_dir_or_task = match fs::metadata(&child) {
            Ok(m) => m.is_dir(),
            Err(_) => name_str.starts_with("task_"),
        };
        if !is_dir_or_task {
            continue;
        }
        let looks_like_fixture = child.join("fixture.json").symlink_metadata().is_ok()
            || child.join("solution.rs").symlink_metadata().is_ok()
            || child.join("task.rs").symlink_metadata().is_ok()
            || name_str.starts_with("task_");
        if looks_like_fixture {
            subdirs.push(child);
        }
    }
    subdirs.sort();

    if subdirs.is_empty() {
        if path.join("solution.rs").symlink_metadata().is_ok()
            || path.join("task.rs").symlink_metadata().is_ok()
        {
            return Ok(vec![FixtureTarget::FixtureDir(path.to_path_buf())]);
        }
        return Err(format!("no fixtures found in {}", path.display()));
    }

    Ok(subdirs.into_iter().map(FixtureTarget::FixtureDir).collect())
}

fn display_name_for_path(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| path.display().to_string())
}

fn validate_manifest_file(json_path: &Path) -> FixtureValidationEntry {
    let mut errors = Vec::new();
    let name = match FixtureJsonEnvelope::from_file(json_path) {
        Ok(env) => {
            errors.extend(env.validate_paths_and_fields());
            if env.sim.id.is_empty() {
                display_name_for_path(json_path)
            } else {
                env.sim.id
            }
        }
        Err(e) => {
            errors.push(e);
            display_name_for_path(json_path)
        }
    };

    FixtureValidationEntry {
        name,
        path: json_path.display().to_string(),
        fixture_json: json_path.display().to_string(),
        source_file: None,
        has_repo: false,
        ok: errors.is_empty(),
        errors,
    }
}

fn validate_fixture_dir(dir: &Path, check_source_code: bool) -> FixtureValidationEntry {
    let mut errors = Vec::new();
    let dir_name = display_name_for_path(dir);
    let json_path = dir.join("fixture.json");

    let envelope = match fs::symlink_metadata(&json_path) {
        Ok(_) => match FixtureJsonEnvelope::from_file(&json_path) {
            Ok(env) => {
                errors.extend(env.validate_paths_and_fields());
                Some(env)
            }
            Err(e) => {
                errors.push(e);
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            errors.push(format!("missing fixture.json at {}", json_path.display()));
            None
        }
        Err(e) => {
            errors.push(format!("cannot inspect {}: {e}", json_path.display()));
            None
        }
    };

    let has_checker = envelope.as_ref().is_some_and(|e| e.checker.is_some());
    let has_vc_repos = envelope
        .as_ref()
        .is_some_and(|e| !e.sim.vc.repos.is_empty());
    let is_vc_demo = envelope
        .as_ref()
        .is_some_and(|e| !e.sim.vc.repos.is_empty() || e.sim.category == "vc_demo");

    let solution_path = dir.join("solution.rs");
    let task_path = dir.join("task.rs");
    let selected_source = if solution_path.symlink_metadata().is_ok() {
        Some(solution_path.clone())
    } else if !has_checker && is_vc_demo && task_path.symlink_metadata().is_ok() {
        Some(task_path)
    } else {
        errors.push(format!("missing solution.rs at {}", solution_path.display()));
        None
    };

    let mut source_text: Option<String> = None;
    let source_file_display = selected_source.as_ref().map(|p| p.display().to_string());
    if let Some(src_path) = selected_source.as_ref() {
        match fs::metadata(src_path) {
            Ok(meta) if meta.is_file() => match read_utf8_file(src_path) {
                Ok(text) => {
                    if text.trim().is_empty() {
                        errors.push(format!("source file is empty: {}", src_path.display()));
                    } else {
                        source_text = Some(text);
                    }
                }
                Err(e) => errors.push(e),
            },
            Ok(_) => errors.push(format!("source path is not a regular file: {}", src_path.display())),
            Err(e) => errors.push(format!("unreadable source file {}: {e}", src_path.display())),
        }
    }

    let repo_dir = dir.join("repo");
    let has_repo = if repo_dir.symlink_metadata().is_ok() {
        let repo_errors = validate_repo_dir(&repo_dir);
        let ok = repo_errors.is_empty();
        errors.extend(repo_errors);
        ok
    } else {
        let requires_repo = has_checker
            || (!has_vc_repos
                && source_text
                    .as_deref()
                    .is_some_and(|src| src.contains("cx.repo")));
        if requires_repo {
            errors.push(format!("missing required repo directory {}", repo_dir.display()));
        }
        false
    };

    if check_source_code
        && let (Some(src_path), Some(src)) = (selected_source.as_ref(), source_text.as_deref())
    {
        let profile = match (has_repo, has_vc_repos) {
            (true, false) => CapProfile::LOCAL,
            (false, true) => CapProfile::WOT,
            _ => CapProfile::ALL,
        };
        let checked = check_source(src, CheckOptions::with_profile(profile));
        if checked.has_errors() {
            let rendered = checked.render(&src_path.display().to_string());
            errors.push(format!("tine_check failed:\n{rendered}"));
        }
    }

    let name = envelope
        .as_ref()
        .filter(|e| !e.sim.id.is_empty())
        .map(|e| e.sim.id.clone())
        .unwrap_or(dir_name);

    FixtureValidationEntry {
        name,
        path: dir.display().to_string(),
        fixture_json: json_path.display().to_string(),
        source_file: source_file_display,
        has_repo,
        ok: errors.is_empty(),
        errors,
    }
}

fn validate_safe_relative_path(
    raw: &str,
    context: &str,
    allow_trailing_slash: bool,
) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{context}: path must not be empty"));
    }
    if raw.contains('\0') {
        return Err(format!("{context}: path contains NUL byte: {raw:?}"));
    }
    if raw.contains('\\') {
        return Err(format!(
            "{context}: path contains forbidden backslash `\\`: {raw:?}"
        ));
    }
    if raw.starts_with('/') {
        return Err(format!(
            "{context}: absolute path is forbidden: {raw:?}"
        ));
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "{context}: path contains parent traversal `..`: {raw:?}"
        ));
    }
    let normalized = tine_proto::normalize_relative_path(raw)
        .map_err(|e| format!("{context}: invalid relative path {raw:?}: {e}"))?;
    if normalized == "." || (!allow_trailing_slash && raw.ends_with('/')) {
        return Err(format!(
            "{context}: path must refer to a file or subpath, got {raw:?}"
        ));
    }
    Ok(normalized)
}

fn validate_vc_repo_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(format!("invalid vc repository name {name:?}"));
    }
    Ok(())
}

fn validate_repo_dir(repo_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(e) = fs::symlink_metadata(repo_dir) {
        errors.push(format!("cannot inspect {}: {e}", repo_dir.display()));
        return errors;
    }
    match fs::metadata(repo_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            errors.push(format!(
                "repo path is not a directory: {}",
                repo_dir.display()
            ));
            return errors;
        }
        Err(e) => {
            errors.push(format!(
                "broken or unreadable repo directory {}: {e}",
                repo_dir.display()
            ));
            return errors;
        }
    }

    let repo_root = match fs::canonicalize(repo_dir) {
        Ok(p) => p,
        Err(e) => {
            errors.push(format!(
                "failed to canonicalize repo directory {}: {e}",
                repo_dir.display()
            ));
            return errors;
        }
    };

    let mut stack = vec![repo_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                errors.push(format!("unreadable repo directory {}: {e}", dir.display()));
                continue;
            }
        };
        let mut child_paths = Vec::new();
        for entry in entries {
            match entry {
                Ok(ent) => child_paths.push(ent.path()),
                Err(e) => errors.push(format!(
                    "failed reading directory entry in {}: {e}",
                    dir.display()
                )),
            }
        }
        child_paths.sort();

        for child in child_paths {
            let sym_meta = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(e) => {
                    errors.push(format!("cannot inspect repo entry {}: {e}", child.display()));
                    continue;
                }
            };
            let meta = match fs::metadata(&child) {
                Ok(m) => m,
                Err(e) => {
                    errors.push(format!(
                        "broken symlink or unreadable repo entry {}: {e}",
                        child.display()
                    ));
                    continue;
                }
            };
            if sym_meta.file_type().is_symlink() {
                match fs::canonicalize(&child) {
                    Ok(target) if target.starts_with(&repo_root) => {}
                    Ok(target) => {
                        errors.push(format!(
                            "repo symlink {} escapes repo root to {}",
                            child.display(),
                            target.display()
                        ));
                        continue;
                    }
                    Err(e) => {
                        errors.push(format!(
                            "broken repo symlink {}: {e}",
                            child.display()
                        ));
                        continue;
                    }
                }
            }
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file() {
                if let Err(e) = fs::File::open(&child) {
                    errors.push(format!("unreadable repo file {}: {e}", child.display()));
                }
            } else {
                errors.push(format!(
                    "unsupported file type in repo: {}",
                    child.display()
                ));
            }
        }
    }

    errors
}

fn load_sim_fixture_and_repo(
    fixture_dir: Option<&Path>,
    explicit_repo: Option<&Path>,
    allow_exec_flag: bool,
    default_allow_exec_without_fixture: bool,
) -> Result<(SimFixture, PathBuf, Option<TempDirGuard>), String> {
    let mut sim_fixture = if let Some(dir) = fixture_dir {
        let mut parsed = FixtureJsonEnvelope::from_dir(dir)?.sim;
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
