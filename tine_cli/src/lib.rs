#![forbid(unsafe_code)]

//! `tine_cli` — Command-line interface for checking, running, replaying, inspecting snapshots,
//! and serving `eh-tine` protocol streams.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use clap::{Args, Parser, Subcommand};
use serde_json::{Value as JsonValue, json};
use tine_bc::BcModule;
use tine_check::{
    CheckOptions, Diagnostic, MemoryModuleProvider, NoopModuleProvider, check_source_with_provider,
    lint_program_with_profile, render_diagnostics, sort_diagnostics,
};
#[cfg(not(feature = "sim"))]
use tine_host::{
    DEFAULT_CLOCK_SEED, DEFAULT_RAND_SEED, LocalCaps, LocalCapsConfig, is_local_capability,
};
use tine_host::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_ENTRIES,
    FastPathManager, FsBlobStore, HostFastPathHandler, HostServer, HostServerConfig,
    MemoryBlobStore, ModuleRegistry, OverlayBlobStore, OverlayDiffEntry, OverlayFs,
    OverlayManifest, serve_nouse_stdio, serve_stdio,
};
use tine_proto::CapProfile;
use tine_snap::{
    ReplaySession, decode_and_migrate, inspect, migrate_to_latest, read_replay_jsonl,
    sign_snapshot, verify_snapshot, write_replay_jsonl,
};
use tine_std::host::{HostBackend, HostCallLog, HostRequest};
#[cfg(feature = "sim")]
use tine_std::host::{HostCallRecord, SimFixture, SimHost};
use tine_syntax::SourceMap;
use tine_vm::{HeapObj, MeteredHeap, PathTable, Value, Vm, VmLimits, VmOutcome};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Top-level `tine` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "tine",
    version,
    about = "Tine deterministic sandboxed orchestration runtime CLI"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `tine` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Parse, lint, typecheck, and borrow-check a Tine program.
    Check(CheckArgs),
    /// Execute a Tine program in `tine_vm`.
    Run(RunArgs),
    /// Deterministically replay a recorded `HostCallLog` in `tine_vm`.
    Replay(ReplayArgs),
    /// Inspect, migrate, sign, or verify binary VM snapshots.
    Snap {
        #[command(subcommand)]
        cmd: SnapCommand,
    },
    /// Serve the §2.2 / Appendix A.4 `eh-tine` protocol over stdio or `--nouse-stdio` fds 3 & 4.
    Serve(ServeArgs),
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Run `tine_check::lint_program_with_profile` only (T1 subset checks).
    #[arg(long)]
    pub lint_only: bool,
    /// Allow library modules without `pub async fn run(cx: Cx) -> Result<()>`.
    #[arg(long)]
    pub no_entrypoint: bool,
    /// Directory containing `lib::<name>` modules (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Capability profile preset (`wot`, `wot-ro`, `local`, `all`, `pure`, `none`) or comma-separated tokens.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Local `cx.repo` directory (auto-enables `CapProfile::REPO`).
    #[arg(long, value_name = "DIR")]
    pub repo: Option<PathBuf>,
    /// Output JSON `{ ok, diagnostics, bytecode_hash }` to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Fixture directory containing `fixture.json` and optional `repo/` (requires `sim` feature).
    #[arg(long, value_name = "DIR")]
    pub fixture: Option<PathBuf>,
    /// Explicit read-only `cx.repo` root (auto-enables `CapProfile::REPO`).
    #[arg(long, value_name = "DIR")]
    pub repo: Option<PathBuf>,
    /// Copy `cx.work` output directory here after execution.
    #[arg(long, value_name = "DIR")]
    pub work: Option<PathBuf>,
    /// Capability profile preset (`wot`, `wot-ro`, `local`, `all`, `pure`, `none`) or comma-separated tokens.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Maximum VM fuel budget.
    #[arg(long)]
    pub fuel: Option<u64>,
    /// Maximum VM heap memory in bytes.
    #[arg(long)]
    pub mem: Option<usize>,
    /// Grant `cx.exec.run(...)` capability.
    #[arg(long)]
    pub allow_exec: bool,
    /// Directory containing `lib::<name>` modules (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Write recorded `HostCallLog` to a deterministic JSONL file.
    #[arg(long, value_name = "LOG.JSONL")]
    pub record: Option<PathBuf>,
    /// Back `cx.work` with a content-addressed CoW overlay over `repo_dir` without mutating it.
    #[arg(long)]
    pub overlay: bool,
    /// Directory (`FsBlobStore`) for spilled CoW overlay blobs (defaults to in-memory store).
    #[arg(long, value_name = "DIR")]
    pub overlay_store: Option<PathBuf>,
    /// Write resulting CoW `OverlayManifest` and diff summary to a JSON file.
    #[arg(long, value_name = "FILE.JSON")]
    pub overlay_manifest: Option<PathBuf>,
    /// Maximum dirty overlay bytes limit when running with an overlay.
    #[arg(long, value_name = "BYTES")]
    pub overlay_max_bytes: Option<u64>,
    /// Enable the opt-in compiled pure-helper fast path (Wasmtime by default).
    #[arg(long)]
    pub fast_path: bool,
    /// Opt in to native `rustc` helper binaries instead of Wasmtime (development only).
    #[arg(long)]
    pub fast_path_native: bool,
    /// Custom private cache directory for compiled fast-path artifacts.
    #[arg(long, value_name = "DIR")]
    pub fast_path_cache: Option<PathBuf>,
    /// Always print VM metrics (`fuel`, `peak_memory_bytes`, exit status) to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Path to the recorded JSONL `HostCallLog`.
    #[arg(long, value_name = "LOG.JSONL")]
    pub log: PathBuf,
    /// Capability profile preset (`wot`, `wot-ro`, `local`, `all`, `pure`, `none`) or comma-separated tokens.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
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

#[derive(Debug, Subcommand)]
pub enum SnapCommand {
    /// Inspect snapshot metadata and counters without restoring a VM.
    Inspect(SnapInspectArgs),
    /// Migrate a snapshot (V1 -> V2 -> V3) to the latest format.
    Migrate(SnapMigrateArgs),
    /// Sign a snapshot file with HMAC-SHA256 (`hmac-sha256:...`).
    Sign(SnapSignArgs),
    /// Verify an HMAC-SHA256 tag against a snapshot file.
    Verify(SnapVerifyArgs),
}

#[derive(Debug, Args)]
pub struct SnapInspectArgs {
    /// Snapshot binary file path.
    pub file: PathBuf,
    /// Emit JSON metadata to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SnapMigrateArgs {
    /// Input snapshot binary file path (V1, V2, or V3).
    pub input: PathBuf,
    /// Output migrated V3 snapshot binary file path.
    pub output: PathBuf,
    /// Function count in the target `BcModule` (synthesizes `PathTable::all_vm(fn_count)` when upgrading from V1).
    #[arg(long)]
    pub fn_count: usize,
}

#[derive(Debug, Args)]
pub struct SnapSignArgs {
    /// Snapshot binary file path.
    pub file: PathBuf,
    /// Hex-encoded HMAC-SHA256 secret key.
    #[arg(long, value_name = "HEX")]
    pub key_hex: String,
}

#[derive(Debug, Args)]
pub struct SnapVerifyArgs {
    /// Snapshot binary file path.
    pub file: PathBuf,
    /// Hex-encoded HMAC-SHA256 secret key.
    #[arg(long, value_name = "HEX")]
    pub key_hex: String,
    /// Expected authentication tag (`hmac-sha256:...`).
    #[arg(long)]
    pub tag: String,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Maximum control frame body size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,
    /// Pre-load `lib::<name>` modules from `<DIR>/<name>.rs` into `ModuleRegistry`.
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Directory (`FsBlobStore`) for spilled CoW overlay blobs (defaults to in-memory store).
    #[arg(long, value_name = "DIR")]
    pub blob_store: Option<PathBuf>,
    /// Optional JSON file configuring [`HostServerConfig`] (including `fast_path` / `fastpath`).
    #[arg(long, value_name = "FILE.JSON")]
    pub config: Option<PathBuf>,
    /// Enable the opt-in compiled pure-helper fast path (`WasmFastPathRunner` by default).
    #[arg(long)]
    pub fast_path: bool,
    /// Opt in to native `rustc` helper binaries instead of Wasmtime (development only).
    #[arg(long)]
    pub fast_path_native: bool,
    /// Custom private cache directory for compiled fast-path artifacts.
    #[arg(long, value_name = "DIR")]
    pub fast_path_cache: Option<PathBuf>,
    /// Serve framed protocol over Erlang Port `--nouse-stdio` file descriptors (fds 3 & 4).
    #[arg(long)]
    pub nouse_stdio: bool,
}

/// Runs the CLI from process environment arguments (`std::env::args_os`).
pub fn run_from_env() -> ExitCode {
    run_from_args(std::env::args_os())
}

/// Parses and executes the CLI from an iterator of command-line arguments.
pub fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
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

/// Dispatches a parsed [`Cli`] command and returns the exit status code.
pub fn execute_cli(cli: Cli) -> Result<u8, String> {
    match cli.command {
        Command::Check(args) => cmd_check(args),
        Command::Run(args) => cmd_run(args),
        Command::Replay(args) => cmd_replay(args),
        Command::Snap { cmd } => match cmd {
            SnapCommand::Inspect(args) => cmd_snap_inspect(args),
            SnapCommand::Migrate(args) => cmd_snap_migrate(args),
            SnapCommand::Sign(args) => cmd_snap_sign(args),
            SnapCommand::Verify(args) => cmd_snap_verify(args),
        },
        Command::Serve(args) => cmd_serve(args),
    }
}

// ── Command Implementations ──────────────────────────────────────────────

fn parse_profile_arg(arg: Option<&str>) -> Result<CapProfile, String> {
    match arg {
        Some(name) => CapProfile::from_name(name),
        None => Ok(CapProfile::default()),
    }
}

fn cmd_check(args: CheckArgs) -> Result<u8, String> {
    let mut profile = parse_profile_arg(args.profile.as_deref())?;
    if args.repo.is_some() {
        profile = profile.with(CapProfile::REPO);
    }

    let src = read_utf8_file(&args.file)?;
    let file_display = args.file.display().to_string();

    if args.lint_only {
        let parsed = tine_syntax::parse(&src);
        let mut diagnostics = Vec::new();
        for err in &parsed.errors {
            diagnostics.push(Diagnostic::new("T0000", err.message.clone(), err.span));
        }
        lint_program_with_profile(&parsed.program, profile, &mut diagnostics);
        sort_diagnostics(&mut diagnostics);
        return emit_check_result(
            &file_display,
            &parsed.source_map,
            &diagnostics,
            None,
            args.json,
        );
    }

    let opts = CheckOptions {
        require_entrypoint: !args.no_entrypoint,
        profile,
    };
    let check_out = match args.lib_dir.as_deref() {
        Some(dir) => {
            let provider = load_lib_dir_provider(dir)?;
            check_source_with_provider(&src, &provider, opts)
        }
        None => check_source_with_provider(&src, &NoopModuleProvider, opts),
    };

    if check_out.has_errors() {
        return emit_check_result(
            &file_display,
            &check_out.source_map,
            &check_out.diagnostics,
            None,
            args.json,
        );
    }

    match tine_bc::compile_program(&check_out.program) {
        Ok(bc) => {
            let hash = bc.blake3_hash();
            emit_check_result(
                &file_display,
                &check_out.source_map,
                &[],
                Some(hash),
                args.json,
            )
        }
        Err(err) => {
            let diag = Diagnostic::new("T9000", err.message, err.span);
            emit_check_result(
                &file_display,
                &check_out.source_map,
                &[diag],
                None,
                args.json,
            )
        }
    }
}

fn emit_check_result(
    file_name: &str,
    source_map: &SourceMap,
    diagnostics: &[Diagnostic],
    bytecode_hash: Option<String>,
    as_json: bool,
) -> Result<u8, String> {
    let ok = diagnostics.is_empty();
    if as_json {
        let diag_json: Vec<JsonValue> = diagnostics
            .iter()
            .map(|d| {
                let (start_lc, _) = source_map.span_lines(d.span);
                let snippet = line_or_span_snippet(source_map, d.span, start_lc.line);
                json!({
                    "code": d.code,
                    "message": d.message,
                    "line": start_lc.line,
                    "col": start_lc.col,
                    "span": { "start": d.span.start, "end": d.span.end },
                    "snippet": snippet,
                    "help": d.help,
                })
            })
            .collect();
        let payload = json!({
            "ok": ok,
            "diagnostics": diag_json,
            "bytecode_hash": bytecode_hash,
        });
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize check JSON: {e}"))?;
        println!("{rendered}");
    } else if !ok {
        let rendered = render_diagnostics(diagnostics, file_name, source_map);
        eprint!("{rendered}");
    } else if let Some(hash) = bytecode_hash {
        println!("ok: {file_name} ({hash})");
    } else {
        println!("ok (lint-only): {file_name}");
    }

    Ok(if ok { 0 } else { 1 })
}

fn line_or_span_snippet(source_map: &SourceMap, span: tine_syntax::Span, line: u32) -> String {
    let raw = source_map.snippet(span);
    if !raw.is_empty() && !raw.contains('\n') {
        return raw.to_string();
    }
    source_map.line_text(line).unwrap_or(raw).to_string()
}

#[cfg(feature = "sim")]
struct OverlaySimBackend {
    sim: SimHost,
    overlay: Mutex<OverlayFs>,
    log: Mutex<Vec<HostCallRecord>>,
}

#[cfg(feature = "sim")]
impl OverlaySimBackend {
    fn take_log(&self) -> HostCallLog {
        HostCallLog {
            records: self.log.lock().expect("overlay sim log lock").clone(),
        }
    }
}

#[cfg(feature = "sim")]
impl HostBackend for OverlaySimBackend {
    fn call(&self, req: HostRequest) -> tine_std::error::Result<tine_std::json::Value> {
        let res = if req.capability == "work" {
            self.overlay
                .lock()
                .expect("overlay lock")
                .handle_fs(&req.method, &req.args)
        } else {
            self.sim.call(req.clone())
        };
        self.log
            .lock()
            .expect("overlay sim log lock")
            .push(HostCallRecord {
                capability: req.capability,
                method: req.method,
                args: req.args,
                result: res.clone(),
            });
        res
    }
}

#[cfg(not(feature = "sim"))]
struct LocalCapsBackend {
    caps: Mutex<LocalCaps>,
    overlay: Mutex<Option<OverlayFs>>,
    record_log: bool,
}

#[cfg(not(feature = "sim"))]
impl HostBackend for LocalCapsBackend {
    fn call(&self, req: HostRequest) -> tine_std::error::Result<tine_std::json::Value> {
        if req.capability == "work" {
            let mut overlay_guard = self.overlay.lock().expect("overlay lock");
            if let Some(ref mut overlay) = *overlay_guard {
                let res = overlay.handle_fs(&req.method, &req.args);
                drop(overlay_guard);
                if self.record_log {
                    self.caps
                        .lock()
                        .expect("local caps lock")
                        .record_external(req, res.clone());
                }
                return res;
            }
        }

        let mut caps = self.caps.lock().expect("local caps lock");
        if is_local_capability(&req.capability) {
            caps.dispatch(&req)
        } else {
            let err = Err(tine_std::TineError::PermissionDenied(format!(
                "capability `cx.{}` is unavailable in local `tine run` (use `tine serve` or `--features sim`)",
                req.capability
            )));
            if self.record_log {
                caps.record_external(req, err.clone());
            }
            err
        }
    }
}

fn cmd_run(args: RunArgs) -> Result<u8, String> {
    let mut profile = parse_profile_arg(args.profile.as_deref())?;
    if args.repo.is_some() || args.fixture.is_some() {
        profile = profile.with(CapProfile::REPO);
    }

    #[cfg(not(feature = "sim"))]
    if args.fixture.is_some() {
        return Err(
            "--fixture requires `tine` built with the `sim` feature (rebuild with `--features sim`)"
                .to_string(),
        );
    }

    let src = read_utf8_file(&args.file)?;
    let module = Arc::new(check_and_compile(
        &args.file,
        &src,
        args.lib_dir.as_deref(),
        profile,
    )?);

    let limits = build_vm_limits(args.fuel, args.mem);
    let mut fp_cfg = tine_host::FastPathConfig::default();
    if args.fast_path {
        fp_cfg.enabled = true;
    }
    if args.fast_path_native {
        fp_cfg.allow_native_runner = true;
    }
    if let Some(ref dir) = args.fast_path_cache {
        fp_cfg.cache_dir = dir.clone();
    }
    let fp_mgr = FastPathManager::new(fp_cfg);
    let mut fp_bundle = tine_host::SourceBundle {
        main_source: src,
        lib_sources: std::collections::BTreeMap::new(),
    };
    if let Some(dir) = args.lib_dir.as_deref() {
        let reg = ModuleRegistry::new();
        load_lib_dir_into_registry(dir, &reg)?;
        fp_bundle.lib_sources = reg.source_map();
    }
    let (pt, fn_keys) = fp_mgr.build_path_table(&module, &fp_bundle);
    let mut fp_handler = fp_mgr.handler_for_session(Arc::clone(&module), fn_keys, limits.clone());
    let fastpath_enabled = fp_mgr.config().enabled;

    let use_overlay = args.overlay
        || args.overlay_store.is_some()
        || args.overlay_manifest.is_some()
        || args.overlay_max_bytes.is_some();

    #[cfg(feature = "sim")]
    {
        run_with_sim(
            &args,
            profile,
            module,
            limits,
            pt,
            fastpath_enabled,
            &mut fp_handler,
            use_overlay,
        )
    }

    #[cfg(not(feature = "sim"))]
    {
        run_with_local_caps(
            &args,
            profile,
            module,
            limits,
            pt,
            fastpath_enabled,
            &mut fp_handler,
            use_overlay,
        )
    }
}

fn build_vm_with_fastpath<'h>(
    module: Arc<BcModule>,
    profile: CapProfile,
    allow_exec: bool,
    limits: VmLimits,
    path_table: PathTable,
    fastpath_enabled: bool,
    fp_handler: &'h mut HostFastPathHandler,
) -> Result<Vm<'h>, String> {
    let mut vm = Vm::new_with_profile(module, profile, allow_exec, limits)
        .map_err(|e| format!("Vm::new failed: {e}"))?;
    vm.set_path_table(path_table);
    if fastpath_enabled {
        vm.set_fastpath_handler(fp_handler);
    }
    Ok(vm)
}

fn build_overlay_blob_store(overlay_store: Option<&Path>) -> Arc<dyn OverlayBlobStore> {
    match overlay_store {
        Some(dir) => Arc::new(FsBlobStore::new(dir.to_path_buf())),
        None => Arc::new(MemoryBlobStore::new()),
    }
}

fn write_record_log(record_path: &Path, log: &HostCallLog) -> Result<(), String> {
    let jsonl =
        write_replay_jsonl(log).map_err(|e| format!("failed to serialize replay log: {e}"))?;
    ensure_parent_dir(record_path)?;
    fs::write(record_path, jsonl)
        .map_err(|e| format!("failed to write {}: {e}", record_path.display()))
}

fn write_overlay_manifest_file(
    manifest_path: &Path,
    manifest: &OverlayManifest,
    diff: &[OverlayDiffEntry],
) -> Result<(), String> {
    let payload = json!({
        "manifest": manifest,
        "diff": diff,
    });
    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize overlay manifest: {e}"))?;
    ensure_parent_dir(manifest_path)?;
    fs::write(manifest_path, rendered)
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))
}

fn report_vm_run_result(vm: &Vm<'_>, outcome: VmOutcome, verbose: bool) -> Result<u8, String> {
    print!("{}", vm.stdout);
    eprint!("{}", vm.stderr);

    let summary = classify_vm_outcome(outcome, &vm.heap);
    if verbose || !summary.is_ok {
        eprintln!(
            "tine run: status={} fuel={} peak_memory_bytes={}",
            summary.status_label, vm.fuel_used, vm.heap.peak_bytes
        );
    }
    Ok(if summary.is_ok { 0 } else { 1 })
}

#[cfg(feature = "sim")]
#[allow(clippy::too_many_arguments)]
fn run_with_sim(
    args: &RunArgs,
    profile: CapProfile,
    module: Arc<BcModule>,
    limits: VmLimits,
    path_table: PathTable,
    fastpath_enabled: bool,
    fp_handler: &mut HostFastPathHandler,
    use_overlay: bool,
) -> Result<u8, String> {
    let (sim_fixture, repo_dir, _temp_repo) = load_sim_fixture_and_repo(
        args.fixture.as_deref(),
        args.repo.as_deref(),
        args.allow_exec,
        false,
    )?;
    let allow_exec = sim_fixture.allow_exec;

    let sim_host = SimHost::new(&repo_dir, sim_fixture)
        .map_err(|e| format!("failed to initialize SimHost: {e}"))?;
    let mut vm = build_vm_with_fastpath(
        module,
        profile,
        allow_exec,
        limits,
        path_table,
        fastpath_enabled,
        fp_handler,
    )?;

    let outcome = if use_overlay {
        let store = build_overlay_blob_store(args.overlay_store.as_deref());
        let max_bytes = args.overlay_max_bytes.unwrap_or(DEFAULT_MAX_OVERLAY_BYTES);
        let overlay = OverlayFs::new(
            &repo_dir,
            store,
            max_bytes,
            DEFAULT_MAX_OVERLAY_ENTRIES,
            true,
        )
        .map_err(|e| format!("failed to initialize CoW overlay: {e}"))?;
        let backend = OverlaySimBackend {
            sim: sim_host,
            overlay: Mutex::new(overlay),
            log: Mutex::new(Vec::new()),
        };
        let outcome = vm.run_with_backend(&backend);

        if let Some(record_path) = args.record.as_deref() {
            write_record_log(record_path, &backend.take_log())?;
        }

        let overlay_guard = backend.overlay.lock().expect("overlay lock");
        if let Some(manifest_path) = args.overlay_manifest.as_deref() {
            let manifest = overlay_guard.manifest();
            let diff = overlay_guard
                .diff()
                .map_err(|e| format!("failed to compute overlay diff: {e}"))?;
            write_overlay_manifest_file(manifest_path, &manifest, &diff)?;
        }

        if let Some(work_out) = args.work.as_deref() {
            fs::create_dir_all(work_out)
                .map_err(|e| format!("failed to create {}: {e}", work_out.display()))?;
            overlay_guard
                .commit_to(work_out)
                .map_err(|e| format!("failed to commit overlay to {}: {e}", work_out.display()))?;
        }
        outcome
    } else {
        let outcome = vm.run_with_backend(&sim_host);

        if let Some(record_path) = args.record.as_deref() {
            write_record_log(record_path, &sim_host.take_log())?;
        }

        if let Some(work_out) = args.work.as_deref() {
            copy_dir_recursive(sim_host.work_path(), work_out)?;
        }
        outcome
    };

    report_vm_run_result(&vm, outcome, args.verbose)
}

#[cfg(not(feature = "sim"))]
#[allow(clippy::too_many_arguments)]
fn run_with_local_caps(
    args: &RunArgs,
    profile: CapProfile,
    module: Arc<BcModule>,
    limits: VmLimits,
    path_table: PathTable,
    fastpath_enabled: bool,
    fp_handler: &mut HostFastPathHandler,
    use_overlay: bool,
) -> Result<u8, String> {
    if let Some(repo) = args.repo.as_deref()
        && !repo.is_dir()
    {
        return Err(format!(
            "repo directory does not exist or is not a directory: {}",
            repo.display()
        ));
    }

    let work_tmp = if !use_overlay {
        Some(TempDirGuard::new("tine_cli_work")?)
    } else {
        None
    };

    let local_caps = LocalCaps::new(LocalCapsConfig {
        repo_root: args.repo.clone(),
        work_root: work_tmp.as_ref().map(|d| d.path().to_path_buf()),
        clock_seed: DEFAULT_CLOCK_SEED,
        rand_seed: DEFAULT_RAND_SEED,
        allow_clock: profile.has(CapProfile::CLOCK),
        allow_rand: profile.has(CapProfile::RAND),
        record_replay_log: args.record.is_some(),
    })
    .map_err(|e| format!("failed to initialize LocalCaps: {e}"))?;

    let mut _temp_overlay_base: Option<TempDirGuard> = None;
    let overlay_opt = if use_overlay {
        let base_dir = match args.repo.as_deref() {
            Some(repo) => repo.to_path_buf(),
            None => {
                let tmp = TempDirGuard::new("tine_cli_overlay_base")?;
                let path = tmp.path().to_path_buf();
                _temp_overlay_base = Some(tmp);
                path
            }
        };
        let store = build_overlay_blob_store(args.overlay_store.as_deref());
        let max_bytes = args.overlay_max_bytes.unwrap_or(DEFAULT_MAX_OVERLAY_BYTES);
        let overlay = OverlayFs::new(
            &base_dir,
            store,
            max_bytes,
            DEFAULT_MAX_OVERLAY_ENTRIES,
            true,
        )
        .map_err(|e| format!("failed to initialize CoW overlay: {e}"))?;
        Some(overlay)
    } else {
        None
    };

    let mut vm = build_vm_with_fastpath(
        module,
        profile,
        args.allow_exec,
        limits,
        path_table,
        fastpath_enabled,
        fp_handler,
    )?;

    let backend = LocalCapsBackend {
        caps: Mutex::new(local_caps),
        overlay: Mutex::new(overlay_opt),
        record_log: args.record.is_some(),
    };
    let outcome = vm.run_with_backend(&backend);

    if let Some(record_path) = args.record.as_deref() {
        let caps_guard = backend.caps.lock().expect("local caps lock");
        write_record_log(record_path, caps_guard.log())?;
    }

    if use_overlay {
        let overlay_guard = backend.overlay.lock().expect("overlay lock");
        let overlay = overlay_guard
            .as_ref()
            .ok_or_else(|| "missing CoW overlay".to_string())?;
        if let Some(manifest_path) = args.overlay_manifest.as_deref() {
            let manifest = overlay.manifest();
            let diff = overlay
                .diff()
                .map_err(|e| format!("failed to compute overlay diff: {e}"))?;
            write_overlay_manifest_file(manifest_path, &manifest, &diff)?;
        }
        if let Some(work_out) = args.work.as_deref() {
            fs::create_dir_all(work_out)
                .map_err(|e| format!("failed to create {}: {e}", work_out.display()))?;
            overlay
                .commit_to(work_out)
                .map_err(|e| format!("failed to commit overlay to {}: {e}", work_out.display()))?;
        }
    } else if let Some(work_out) = args.work.as_deref()
        && let Some(ref tmp) = work_tmp
    {
        copy_dir_recursive(tmp.path(), work_out)?;
    }

    report_vm_run_result(&vm, outcome, args.verbose)
}

fn cmd_replay(args: ReplayArgs) -> Result<u8, String> {
    let src = read_utf8_file(&args.file)?;
    let log_raw = read_utf8_file(&args.log)?;
    let log = read_replay_jsonl(&log_raw)
        .map_err(|e| format!("failed to parse {}: {e}", args.log.display()))?;

    let mut profile = parse_profile_arg(args.profile.as_deref())?;
    if args.profile.is_none() && log.records.iter().any(|r| r.capability == "repo") {
        profile = profile.with(CapProfile::REPO);
    }

    let allow_exec = args.allow_exec || log.records.iter().any(|r| r.capability == "exec");
    let limits = build_vm_limits(args.fuel, args.mem);

    let module = Arc::new(check_and_compile(
        &args.file,
        &src,
        args.lib_dir.as_deref(),
        profile,
    )?);
    let mut vm = Vm::new_with_profile(module, profile, allow_exec, limits)
        .map_err(|e| format!("Vm::new failed: {e}"))?;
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

    let summary = classify_vm_outcome(outcome, &vm.heap);
    if args.verbose || !summary.is_ok {
        eprintln!(
            "tine replay: status={} fuel={} peak_memory_bytes={}",
            summary.status_label, vm.fuel_used, vm.heap.peak_bytes
        );
    }
    Ok(if summary.is_ok { 0 } else { 1 })
}

fn cmd_snap_inspect(args: SnapInspectArgs) -> Result<u8, String> {
    let bytes = read_bytes_file(&args.file)?;
    let meta = inspect(&bytes).map_err(|e| format!("snapshot inspect failed: {e}"))?;
    let data = decode_and_migrate(&bytes, 0).map_err(|e| format!("snapshot decode failed: {e}"))?;

    if args.json {
        let payload = json!({
            "version": meta.version,
            "bytecode_hash": meta.bytecode_hash,
            "hasher_id": meta.hasher_id,
            "fuel_used": meta.fuel_used,
            "host_calls_used": data.host_calls_used,
            "heap_bytes": meta.heap_bytes,
            "frame_count": meta.frame_count,
            "finished": meta.finished,
            "pending_host_call": meta.pending_host_call,
        });
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize inspect JSON: {e}"))?;
        println!("{rendered}");
    } else {
        println!("version: {}", meta.version);
        println!("bytecode_hash: {}", meta.bytecode_hash);
        println!("hasher_id: {}", meta.hasher_id);
        println!("fuel_used: {}", meta.fuel_used);
        println!("host_calls_used: {}", data.host_calls_used);
        println!("heap_bytes: {}", meta.heap_bytes);
        println!("frame_count: {}", meta.frame_count);
        println!("finished: {}", meta.finished);
        match meta.pending_host_call {
            Some(pending) => {
                println!(
                    "pending_host_call: {}.{}",
                    pending.capability, pending.method
                );
            }
            None => println!("pending_host_call: none"),
        }
    }
    Ok(0)
}

fn cmd_snap_migrate(args: SnapMigrateArgs) -> Result<u8, String> {
    let bytes = read_bytes_file(&args.input)?;
    let migrated = migrate_to_latest(&bytes, args.fn_count)
        .map_err(|e| format!("snapshot migration failed: {e}"))?;
    ensure_parent_dir(&args.output)?;
    fs::write(&args.output, &migrated)
        .map_err(|e| format!("failed to write {}: {e}", args.output.display()))?;
    println!(
        "migrated {} -> {} (fn_count={}, bytes={})",
        args.input.display(),
        args.output.display(),
        args.fn_count,
        migrated.len()
    );
    Ok(0)
}

fn cmd_snap_sign(args: SnapSignArgs) -> Result<u8, String> {
    let bytes = read_bytes_file(&args.file)?;
    let key = decode_hex(&args.key_hex)?;
    let tag = sign_snapshot(&key, &bytes);
    println!("{tag}");
    Ok(0)
}

fn cmd_snap_verify(args: SnapVerifyArgs) -> Result<u8, String> {
    let bytes = read_bytes_file(&args.file)?;
    let key = decode_hex(&args.key_hex)?;
    if verify_snapshot(&key, &bytes, &args.tag) {
        println!("valid");
        Ok(0)
    } else {
        eprintln!("invalid snapshot authentication tag");
        Ok(1)
    }
}

fn cmd_serve(args: ServeArgs) -> Result<u8, String> {
    let mut config = if let Some(ref cfg_path) = args.config {
        let raw = read_utf8_file(cfg_path)?;
        serde_json::from_str::<HostServerConfig>(&raw)
            .map_err(|e| format!("invalid server config `{}`: {e}", cfg_path.display()))?
    } else {
        HostServerConfig::default()
    };
    config.frame_limits.max_frame_bytes = args.max_frame_bytes;
    if args.blob_store.is_some() {
        config.blob_store_dir = args.blob_store;
    }
    if args.fast_path {
        config.fastpath.enabled = true;
        config.auto_promote_fastpath = true;
    }
    if args.fast_path_native {
        config.fastpath.allow_native_runner = true;
    }
    if let Some(dir) = args.fast_path_cache {
        config.fastpath.cache_dir = dir;
    }

    let registry = ModuleRegistry::new();
    if let Some(dir) = args.lib_dir.as_deref() {
        load_lib_dir_into_registry(dir, &registry)?;
    }
    let fastpath = FastPathManager::new(config.fastpath.clone());
    let mut server = HostServer::with_modules_and_fastpath(config, registry, fastpath);

    let res = if args.nouse_stdio {
        serve_nouse_stdio(&mut server)
    } else {
        serve_stdio(&mut server)
    };
    res.map_err(|e| format!("serve error: {e}"))?;
    Ok(0)
}

// ── Shared Helpers ───────────────────────────────────────────────────────

struct VmOutcomeSummary {
    is_ok: bool,
    status_label: String,
}

fn classify_vm_outcome(outcome: VmOutcome, heap: &MeteredHeap) -> VmOutcomeSummary {
    match outcome {
        VmOutcome::Finished(val) => match decode_vm_unit_result(heap, val) {
            Ok(()) => VmOutcomeSummary {
                is_ok: true,
                status_label: "ok".to_string(),
            },
            Err(msg) => {
                eprintln!("error: {msg}");
                VmOutcomeSummary {
                    is_ok: false,
                    status_label: format!("err({msg})"),
                }
            }
        },
        VmOutcome::Panic(p) => {
            eprintln!("error: guest panicked: {}", p.message);
            VmOutcomeSummary {
                is_ok: false,
                status_label: format!("panic({})", p.message),
            }
        }
        VmOutcome::LimitExceeded(k) => {
            eprintln!("error: VM limit exceeded: {k}");
            VmOutcomeSummary {
                is_ok: false,
                status_label: format!("limit({k})"),
            }
        }
        VmOutcome::Error(e) => {
            eprintln!("error: VM internal error: {e}");
            VmOutcomeSummary {
                is_ok: false,
                status_label: format!("vm_error({e})"),
            }
        }
        VmOutcome::Cancelled => {
            eprintln!("error: VM execution cancelled");
            VmOutcomeSummary {
                is_ok: false,
                status_label: "cancelled".to_string(),
            }
        }
        VmOutcome::HostCall(req) => {
            eprintln!(
                "error: unexpected unresolved host call: {}.{}",
                req.capability, req.method
            );
            VmOutcomeSummary {
                is_ok: false,
                status_label: format!("unresolved_host_call({}.{})", req.capability, req.method),
            }
        }
    }
}

fn decode_vm_unit_result(heap: &MeteredHeap, val: Value) -> Result<(), String> {
    let Value::Heap(hid) = val else {
        return Err(format!("expected Result<()> heap object, got {val:?}"));
    };
    let obj = heap.get(hid).map_err(|e| format!("heap error: {e}"))?;
    match obj {
        HeapObj::Result(Ok(Value::Unit)) => Ok(()),
        HeapObj::Result(Ok(other)) => Err(format!("expected Ok(()), got Ok({other:?})")),
        HeapObj::Result(Err(Value::Heap(ehid))) => match heap.get(*ehid) {
            Ok(HeapObj::TineError { variant, message }) => {
                let msg = match heap.get(*message) {
                    Ok(HeapObj::String(s)) => s.clone(),
                    _ => "<non-string error>".to_string(),
                };
                Err(format!("guest returned Err({variant}({msg:?}))"))
            }
            Ok(other) => Err(format!("expected TineError in Err(..), got {other:?}")),
            Err(e) => Err(format!("heap error reading TineError: {e}")),
        },
        other => Err(format!("expected Result from run(), got {other:?}")),
    }
}

fn check_and_compile(
    file: &Path,
    src: &str,
    lib_dir: Option<&Path>,
    profile: CapProfile,
) -> Result<BcModule, String> {
    let opts = CheckOptions {
        require_entrypoint: true,
        profile,
    };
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

fn collect_lib_sources(dir: &Path) -> Result<Vec<(String, String)>, String> {
    if !dir.is_dir() {
        return Err(format!(
            "lib directory does not exist or is not a directory: {}",
            dir.display()
        ));
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read lib directory {}: {e}", dir.display()))?;
    let mut modules = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let source = read_utf8_file(&path)?;
            modules.push((stem.to_string(), source));
        }
    }
    modules.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(modules)
}

fn load_lib_dir_provider(dir: &Path) -> Result<MemoryModuleProvider, String> {
    let mut provider = MemoryModuleProvider::new();
    for (name, source) in collect_lib_sources(dir)? {
        provider.insert(name, source);
    }
    Ok(provider)
}

fn load_lib_dir_into_registry(dir: &Path, registry: &ModuleRegistry) -> Result<usize, String> {
    let modules = collect_lib_sources(dir)?;
    let count = modules.len();
    for (name, source) in modules {
        registry.register(name, "1", source);
    }
    Ok(count)
}

#[cfg(feature = "sim")]
fn load_sim_fixture_and_repo(
    fixture_dir: Option<&Path>,
    explicit_repo: Option<&Path>,
    allow_exec_flag: bool,
    default_allow_exec_without_fixture: bool,
) -> Result<(SimFixture, PathBuf, Option<TempDirGuard>), String> {
    let mut sim_fixture = if let Some(dir) = fixture_dir {
        let json_path = dir.join("fixture.json");
        let raw = read_utf8_file(&json_path)?;
        let mut parsed: SimFixture = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", json_path.display()))?;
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

    let temp_repo = TempDirGuard::new("tine_cli_repo")?;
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

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst)
        .map_err(|e| format!("failed to create directory {}: {e}", dst.display()))?;
    let entries =
        fs::read_dir(src).map_err(|e| format!("failed to read {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", src.display()))?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let ft = entry
            .file_type()
            .map_err(|e| format!("failed to stat {}: {e}", src_path.display()))?;
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed to copy {} to {}: {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
        }
    }
    Ok(())
}

fn read_utf8_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

fn read_bytes_file(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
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

fn decode_hex(hex_str: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex_str.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(format!("invalid hex key: odd length ({})", trimmed.len()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex character {:?}", other as char)),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tine_check::ModuleProvider;

    #[test]
    fn clap_parses_all_subcommands() {
        let c1 = Cli::try_parse_from([
            "tine",
            "check",
            "sol.rs",
            "--lint-only",
            "--no-entrypoint",
            "--lib-dir",
            "libs",
            "--profile",
            "local",
            "--repo",
            "repo_dir",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            c1.command,
            Command::Check(CheckArgs {
                lint_only: true,
                no_entrypoint: true,
                profile: Some(_),
                repo: Some(_),
                json: true,
                ..
            })
        ));

        let c2 = Cli::try_parse_from([
            "tine",
            "run",
            "sol.rs",
            "--fixture",
            "fx",
            "--repo",
            "r",
            "--work",
            "w",
            "--profile",
            "wot-ro",
            "--fuel",
            "5000",
            "--mem",
            "1024",
            "--allow-exec",
            "--lib-dir",
            "libs",
            "--record",
            "log.jsonl",
            "--verbose",
        ])
        .unwrap();
        assert!(matches!(
            c2.command,
            Command::Run(RunArgs {
                profile: Some(_),
                fuel: Some(5000),
                mem: Some(1024),
                allow_exec: true,
                verbose: true,
                ..
            })
        ));

        let c3 = Cli::try_parse_from([
            "tine",
            "replay",
            "sol.rs",
            "--log",
            "log.jsonl",
            "--profile",
            "local",
            "--lib-dir",
            "libs",
        ])
        .unwrap();
        assert!(matches!(
            c3.command,
            Command::Replay(ReplayArgs {
                profile: Some(_),
                ..
            })
        ));
        assert!(
            Cli::try_parse_from(["tine", "replay", "sol.rs", "--log", "log.jsonl", "--oracle"])
                .is_err()
        );

        let c4 = Cli::try_parse_from(["tine", "snap", "inspect", "a.snap", "--json"]).unwrap();
        assert!(matches!(
            c4.command,
            Command::Snap {
                cmd: SnapCommand::Inspect(SnapInspectArgs { json: true, .. })
            }
        ));

        let c5 = Cli::try_parse_from([
            "tine",
            "snap",
            "migrate",
            "in.snap",
            "out.snap",
            "--fn-count",
            "4",
        ])
        .unwrap();
        assert!(matches!(
            c5.command,
            Command::Snap {
                cmd: SnapCommand::Migrate(SnapMigrateArgs { fn_count: 4, .. })
            }
        ));

        let c6 =
            Cli::try_parse_from(["tine", "snap", "sign", "a.snap", "--key-hex", "abcd"]).unwrap();
        assert!(matches!(
            c6.command,
            Command::Snap {
                cmd: SnapCommand::Sign(_)
            }
        ));

        let c7 = Cli::try_parse_from([
            "tine",
            "snap",
            "verify",
            "a.snap",
            "--key-hex",
            "abcd",
            "--tag",
            "hmac-sha256:00",
        ])
        .unwrap();
        assert!(matches!(
            c7.command,
            Command::Snap {
                cmd: SnapCommand::Verify(_)
            }
        ));

        let c8 = Cli::try_parse_from([
            "tine",
            "serve",
            "--max-frame-bytes",
            "8192",
            "--lib-dir",
            "libs",
            "--nouse-stdio",
        ])
        .unwrap();
        assert!(matches!(
            c8.command,
            Command::Serve(ServeArgs {
                max_frame_bytes: 8192,
                nouse_stdio: true,
                ..
            })
        ));

        assert!(Cli::try_parse_from(["tine", "ifgen", "--check"]).is_err());
        assert!(Cli::try_parse_from(["tine", "oracle", "sol.rs"]).is_err());
        assert!(Cli::try_parse_from(["tine", "bench"]).is_err());
    }

    #[test]
    fn profile_arg_defaults_to_wot_and_parses_presets() {
        assert_eq!(parse_profile_arg(None).unwrap(), CapProfile::WOT);
        assert_eq!(
            parse_profile_arg(Some("wot-ro")).unwrap(),
            CapProfile::WOT_RO
        );
        assert_eq!(parse_profile_arg(Some("local")).unwrap(), CapProfile::LOCAL);
        assert!(parse_profile_arg(Some("bogus-profile")).is_err());
    }

    #[test]
    fn hex_decoding_accepts_valid_and_rejects_invalid() {
        assert_eq!(decode_hex("00ff1A").unwrap(), vec![0x00, 0xff, 0x1a]);
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn lib_dir_loads_sorted_modules_into_provider_and_registry() {
        let tmp = TempDirGuard::new("tine_cli_lib_test").unwrap();
        fs::write(tmp.path().join("beta.rs"), "pub fn b() -> i64 { 2 }").unwrap();
        fs::write(tmp.path().join("alpha.rs"), "pub fn a() -> i64 { 1 }").unwrap();
        fs::write(tmp.path().join("ignored.txt"), "not rust").unwrap();

        let provider = load_lib_dir_provider(tmp.path()).unwrap();
        assert_eq!(
            provider.load_module("alpha").unwrap().as_deref(),
            Some("pub fn a() -> i64 { 1 }")
        );
        assert_eq!(
            provider.load_module("beta").unwrap().as_deref(),
            Some("pub fn b() -> i64 { 2 }")
        );
        assert_eq!(provider.load_module("ignored").unwrap(), None);

        let reg = ModuleRegistry::new();
        let count = load_lib_dir_into_registry(tmp.path(), &reg).unwrap();
        assert_eq!(count, 2);
        assert!(reg.contains("alpha"));
        assert!(reg.contains("beta"));
    }
}
