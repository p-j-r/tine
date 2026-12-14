#![forbid(unsafe_code)]

//! `tine_cli` — Command-line interface for checking, running, replaying, inspecting snapshots,
//! and serving the Tine host protocol.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(any(not(feature = "sim"), test))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
#[cfg(feature = "sim")]
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use tine_bc::BcModule;
use tine_check::{
    CheckOptions, Diagnostic, MemoryModuleProvider, NoopModuleProvider, check_source_with_provider,
    lint_program_with_profile, render_diagnostics, sort_diagnostics,
};
#[cfg(not(feature = "sim"))]
use tine_host::{
    DEFAULT_CLOCK_SEED, DEFAULT_RAND_SEED, LocalCaps, LocalCapsConfig, is_local_capability,
};
#[cfg(feature = "sim")]
use tine_host::{
    OVERLAY_MANIFEST_VERSION, OverlayEntry, commit_manifest_to,
};
use tine_host::{
    DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_ENTRIES, FsBlobStore, HostServer,
    HostServerConfig, MemoryBlobStore, ModuleRegistry, OverlayBlobStore, OverlayDiffEntry,
    OverlayFs, OverlayManifest, serve_nouse_stdio, serve_stdio,
};
use tine_proto::CapProfile;
use tine_snap::{
    ReplayLogHeader, ReplaySession, decode_and_migrate, inspect, migrate_to_latest,
    read_replay_jsonl_with_header, sign_snapshot, verify_snapshot, write_replay_jsonl_with_header,
};
use tine_std::TineError;
use tine_std::host::{HostBackend, HostCallLog, HostRequest};
#[cfg(feature = "sim")]
use tine_std::host::{
    ClockMode, HostCallRecord, SimFixture, SimHost, SimHostConfig, SimHostSnapshot, VcMountConfig,
};
use tine_syntax::SourceMap;
use tine_vm::{HeapObj, LimitKind, MeteredHeap, Value, Vm, VmLimits, VmOutcome};

#[cfg(any(not(feature = "sim"), test))]
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

macro_rules! profile_after_help_str {
    () => {
        "\
Capability profiles (--profile):
  Presets:
    wot      (default) cx.vc (read-write), work, agents, judge, exec, transcript, clock, rand
    wot-ro   Read-only cx.vc (no commit/submit), work, agents, judge, exec, transcript, clock, rand
    local    Local read-only cx.repo, work, agents, judge, exec, transcript, clock, rand (no cx.vc)
    all      All capabilities enabled (alias: full)
    pure     Deterministic compute only (clock, rand)
    none     No host capabilities enabled

  Tokens (comma-separated, combinable with presets e.g. `pure,vc`):
    vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand"
    };
}

const PROFILE_AFTER_HELP: &str = profile_after_help_str!();

#[cfg(feature = "sim")]
const RUN_AFTER_HELP: &str = concat!(
    "Compiled features in this binary: sim=enabled\n\n",
    profile_after_help_str!()
);

#[cfg(not(feature = "sim"))]
const RUN_AFTER_HELP: &str = concat!(
    "Compiled features in this binary: sim=disabled (rebuild with `--features sim` for `tine resume`, `--vc`, `--fixture`, and `--clock real`)\n\n",
    profile_after_help_str!()
);

const SNAP_KEY_AFTER_HELP: &str = "\
Key lookup order:
  1. --key-file <PATH> (reads whitespace-trimmed hex key from file)
  2. --key-hex <HEX>   (mutually exclusive with --key-file)
  3. TINE_SNAP_KEY_HEX environment variable";

/// Top-level `tine` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "tine",
    version,
    about = "Tine sandboxed deterministic runtime and toolchain"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `tine` subcommands.
#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Parse, lint, type-check, and borrow-check a Tine program.
    Check(CheckArgs),
    /// Execute a Tine program in the sandboxed VM.
    Run(RunArgs),
    /// Resume a paused Tine execution from a snapshot file.
    Resume(ResumeArgs),
    /// Deterministically replay a recorded execution log.
    Replay(ReplayArgs),
    /// Inspect, migrate, sign, or verify VM snapshot files.
    Snap {
        #[command(subcommand)]
        cmd: SnapCommand,
    },
    /// Run the framed host protocol over stdin/stdout or fds 3 & 4.
    Serve(ServeArgs),
}

#[derive(Debug, Args)]
#[command(after_help = PROFILE_AFTER_HELP)]
pub struct CheckArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Run syntax and safety lints only, skipping type and borrow checks.
    #[arg(long)]
    pub lint_only: bool,
    /// Allow library modules without `pub async fn run(cx: Cx) -> Result<()>`.
    #[arg(long)]
    pub no_entrypoint: bool,
    /// Directory of shared helper modules imported as `lib::<name>` (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Capability profile preset (`wot`, `wot-ro`, `local`, `all`, `pure`, `none`) or comma-separated tokens.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Local read-only repository directory for `cx.repo` (enables the `repo` capability).
    #[arg(long, value_name = "DIR")]
    pub repo: Option<PathBuf>,
    /// Emit structured JSON (`{ ok, diagnostics, bytecode_hash, error? }`) to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Clock source policy for `cx.clock.now()` during `tine run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliClockMode {
    /// Deterministic virtual millisecond counter starting at `--clock-ms` (default).
    Virtual,
    /// Monotonically clamped wall-clock milliseconds (requires `--record` and conflicts with `--clock-ms`).
    Real,
}

/// Parsed `--pause-at <CAP.METHOD[:N]>` pause target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseTarget {
    pub capability: String,
    pub method: String,
    pub occurrence: u64,
}

fn parse_pause_at(raw: &str) -> Result<PauseTarget, String> {
    let trimmed = raw.trim();
    let (cap_method, occ_str) = match trimmed.split_once(':') {
        Some((cm, n_str)) => (cm, Some(n_str)),
        None => (trimmed, None),
    };
    let (cap, method) = cap_method.split_once('.').ok_or_else(|| {
        format!(
            "invalid --pause-at `{raw}`; expected <capability>.<method>[:N] (e.g. `clock.now` or `clock.now:2`)"
        )
    })?;
    if cap.is_empty()
        || method.is_empty()
        || cap.chars().any(char::is_whitespace)
        || method.chars().any(char::is_whitespace)
        || method.contains('.')
    {
        return Err(format!(
            "invalid --pause-at `{raw}`; expected <capability>.<method>[:N] (e.g. `clock.now` or `clock.now:2`)"
        ));
    }
    let occurrence = match occ_str {
        Some(s) => {
            let n: u64 = s.parse().map_err(|_| {
                format!(
                    "invalid occurrence `{s}` in --pause-at `{raw}`; expected a positive integer >= 1"
                )
            })?;
            if n == 0 {
                return Err(format!(
                    "invalid occurrence `0` in --pause-at `{raw}`; occurrence N must be >= 1"
                ));
            }
            n
        }
        None => 1,
    };
    Ok(PauseTarget {
        capability: cap.to_string(),
        method: method.to_string(),
        occurrence,
    })
}

#[derive(Debug, Args)]
#[command(after_help = RUN_AFTER_HELP)]
pub struct RunArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Mount a local folder (`<name>=<dir>`) or Git repo (`<name>=git:<dir>`) into `cx.vc` (repeatable).
    #[cfg_attr(
        feature = "sim",
        arg(
            long = "vc",
            value_name = "NAME=SPEC",
            help = "Mount a local folder (`<name>=<dir>`) or Git repo (`<name>=git:<dir>`) into `cx.vc` (repeatable)."
        )
    )]
    #[cfg_attr(
        not(feature = "sim"),
        arg(long = "vc", value_name = "NAME=SPEC", hide = true)
    )]
    pub vc: Vec<String>,
    /// Simulation fixture directory containing `fixture.json` and optional `repo/`.
    #[cfg_attr(
        feature = "sim",
        arg(
            long,
            value_name = "DIR",
            help = "Simulation fixture directory containing `fixture.json` and optional `repo/`."
        )
    )]
    #[cfg_attr(not(feature = "sim"), arg(long, value_name = "DIR", hide = true))]
    pub fixture: Option<PathBuf>,
    /// Local read-only directory for `cx.repo` (enables the `repo` capability).
    #[arg(long, value_name = "DIR")]
    pub repo: Option<PathBuf>,
    /// Copy files written to `cx.work` into this directory after execution.
    #[arg(long, value_name = "DIR")]
    pub work: Option<PathBuf>,
    /// Capability profile preset (`wot`, `wot-ro`, `local`, `all`, `pure`, `none`) or comma-separated tokens.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Maximum instruction fuel budget (default: 100000000).
    #[arg(long = "fuel-limit", alias = "fuel", value_name = "N")]
    pub fuel_limit: Option<u64>,
    /// Maximum VM heap memory in bytes (default: 67108864).
    #[arg(long = "mem-bytes", alias = "mem", value_name = "BYTES")]
    pub mem_bytes: Option<u64>,
    /// Maximum call recursion depth (default: 512).
    #[arg(long, value_name = "N")]
    pub max_depth: Option<usize>,
    /// Maximum combined stdout/stderr output in bytes (default: 4194304).
    #[arg(long, value_name = "BYTES")]
    pub max_output: Option<usize>,
    /// Maximum host calls per capability (default: 10000).
    #[arg(long, value_name = "N")]
    pub max_host_calls: Option<u64>,
    /// Wall-clock execution timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
    /// Allow `cx.exec.run(...)` command execution.
    #[arg(long)]
    pub allow_exec: bool,
    /// Directory of shared helper modules imported as `lib::<name>` (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Seed for deterministic `cx.rand` random numbers.
    #[arg(long = "seed", alias = "rand-seed", value_name = "SEED")]
    pub seed: Option<u64>,
    /// Starting timestamp in milliseconds for virtual `cx.clock.now()`.
    #[arg(long, value_name = "MS")]
    pub clock_ms: Option<u64>,
    /// Clock mode for `cx.clock.now()`.
    #[cfg_attr(
        feature = "sim",
        arg(
            long,
            value_enum,
            requires_if("real", "record"),
            help = "Clock mode for `cx.clock.now()` (default: `virtual`; `real` uses wall-clock time, requires `--record`, and conflicts with `--clock-ms`)."
        )
    )]
    #[cfg_attr(
        not(feature = "sim"),
        arg(
            long,
            value_enum,
            requires_if("real", "record"),
            help = "Clock mode for `cx.clock.now()` (default: `virtual`; `real` requires the `sim` feature)."
        )
    )]
    pub clock: Option<CliClockMode>,
    /// Pause before the N-th matching host call (`<cap>.<method>[:N]`, default `N=1`) and save a snapshot.
    #[arg(
        long,
        value_name = "CAP.METHOD[:N]",
        requires = "snapshot_out",
        value_parser = parse_pause_at
    )]
    pub pause_at: Option<PauseTarget>,
    /// Write a resumable VM snapshot to this path when `--pause-at` pauses execution.
    #[arg(long, value_name = "SNAP_FILE")]
    pub snapshot_out: Option<PathBuf>,
    /// Record host calls and provenance metadata to a deterministic JSONL replay log.
    #[arg(long, value_name = "LOG.JSONL")]
    pub record: Option<PathBuf>,
    /// Back `cx.work` with a copy-on-write overlay over the repository without modifying it on disk.
    #[arg(long)]
    pub overlay: bool,
    /// Directory for storing copy-on-write overlay blobs on disk (defaults to in-memory).
    #[arg(long, value_name = "DIR")]
    pub overlay_store: Option<PathBuf>,
    /// Write the copy-on-write overlay manifest and diff summary to a JSON file.
    #[arg(long, value_name = "FILE.JSON")]
    pub overlay_manifest: Option<PathBuf>,
    /// Maximum dirty bytes allowed in the copy-on-write overlay.
    #[arg(long, value_name = "BYTES")]
    pub overlay_max_bytes: Option<u64>,
    /// Emit structured JSON (`{ ok, paused?, stdout, stderr, error?, fuel_used, fuel_limit, peak_memory_bytes, bytecode_hash, snapshot_path?, paused_at? }`; `error` may include `error.limit_kind` and `error.hint`) to stdout.
    #[arg(long)]
    pub json: bool,
    /// Print resource usage (`used / max` limits) to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct ResumeArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Path to the snapshot file saved by `tine run --pause-at ... --snapshot-out ...`.
    pub snapshot: PathBuf,
    /// Directory of shared helper modules imported as `lib::<name>` (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Copy files written to `cx.work` into this directory after execution.
    #[arg(long, value_name = "DIR")]
    pub work: Option<PathBuf>,
    /// Override maximum instruction fuel budget.
    #[arg(long = "fuel-limit", alias = "fuel", value_name = "N")]
    pub fuel_limit: Option<u64>,
    /// Override maximum VM heap memory in bytes.
    #[arg(long = "mem-bytes", alias = "mem", value_name = "BYTES")]
    pub mem_bytes: Option<u64>,
    /// Override maximum call recursion depth.
    #[arg(long, value_name = "N")]
    pub max_depth: Option<usize>,
    /// Override maximum combined stdout/stderr output in bytes.
    #[arg(long, value_name = "BYTES")]
    pub max_output: Option<usize>,
    /// Override maximum host calls per capability.
    #[arg(long, value_name = "N")]
    pub max_host_calls: Option<u64>,
    /// Wall-clock execution timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
    /// Record host calls and provenance metadata to a deterministic JSONL replay log.
    #[arg(long, value_name = "LOG.JSONL")]
    pub record: Option<PathBuf>,
    /// Write the copy-on-write overlay manifest and diff summary to a JSON file.
    #[arg(long, value_name = "FILE.JSON")]
    pub overlay_manifest: Option<PathBuf>,
    /// Emit structured JSON (`{ ok, paused?, stdout, stderr, error?, fuel_used, fuel_limit, peak_memory_bytes, bytecode_hash, snapshot_path?, paused_at? }`; `error` may include `error.limit_kind` and `error.hint`) to stdout.
    #[arg(long)]
    pub json: bool,
    /// Print resource usage (`used / max` limits) to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
#[command(after_help = PROFILE_AFTER_HELP)]
pub struct ReplayArgs {
    /// Path to the Tine source file.
    pub file: PathBuf,
    /// Path to the recorded JSONL replay log.
    #[arg(long, value_name = "LOG.JSONL")]
    pub log: PathBuf,
    /// Capability profile override (defaults to the recorded log header when present).
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Directory of shared helper modules imported as `lib::<name>` (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Maximum instruction fuel budget (default: 100000000).
    #[arg(long = "fuel-limit", alias = "fuel", value_name = "N")]
    pub fuel_limit: Option<u64>,
    /// Maximum VM heap memory in bytes (default: 67108864).
    #[arg(long = "mem-bytes", alias = "mem", value_name = "BYTES")]
    pub mem_bytes: Option<u64>,
    /// Maximum call recursion depth (default: 512).
    #[arg(long, value_name = "N")]
    pub max_depth: Option<usize>,
    /// Maximum combined stdout/stderr output in bytes (default: 4194304).
    #[arg(long, value_name = "BYTES")]
    pub max_output: Option<usize>,
    /// Maximum host calls per capability (default: 10000).
    #[arg(long, value_name = "N")]
    pub max_host_calls: Option<u64>,
    /// Allow `cx.exec.run(...)` command execution (defaults to the recorded log header when present).
    #[arg(long)]
    pub allow_exec: bool,
    /// Fail if the replay log has no provenance header or if source, bytecode, profile, or exec permissions mismatch.
    #[arg(long)]
    pub strict: bool,
    /// Emit structured JSON (`{ ok, stdout, stderr, error?, fuel_used, fuel_limit, peak_memory_bytes, bytecode_hash }`) to stdout.
    #[arg(long)]
    pub json: bool,
    /// Print resource usage (`used / max` limits) to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Subcommand)]
pub enum SnapCommand {
    /// Inspect snapshot metadata and counters without restoring execution.
    Inspect(SnapInspectArgs),
    /// Upgrade a V1 or V2 snapshot file to the latest V3 format.
    Migrate(SnapMigrateArgs),
    /// Sign a snapshot file with an HMAC-SHA256 authentication tag.
    Sign(SnapSignArgs),
    /// Verify an HMAC-SHA256 authentication tag against a snapshot file.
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
    /// Input snapshot file path (V1, V2, or V3).
    pub input: PathBuf,
    /// Output migrated V3 snapshot file path.
    pub output: PathBuf,
    /// Total function count in the target bytecode module (used when upgrading V1 snapshots).
    #[arg(long)]
    pub fn_count: usize,
}

#[derive(Debug, Args)]
#[command(after_help = SNAP_KEY_AFTER_HELP)]
pub struct SnapSignArgs {
    /// Snapshot binary file path.
    pub file: PathBuf,
    /// Hex-encoded HMAC-SHA256 key (prefer `--key-file` or `TINE_SNAP_KEY_HEX` to avoid shell history exposure).
    #[arg(long, value_name = "HEX", conflicts_with = "key_file")]
    pub key_hex: Option<String>,
    /// Read the hex-encoded HMAC-SHA256 key from a file (whitespace trimmed).
    #[arg(long, value_name = "PATH", conflicts_with = "key_hex")]
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(after_help = SNAP_KEY_AFTER_HELP)]
pub struct SnapVerifyArgs {
    /// Snapshot binary file path.
    pub file: PathBuf,
    /// Hex-encoded HMAC-SHA256 key (prefer `--key-file` or `TINE_SNAP_KEY_HEX` to avoid shell history exposure).
    #[arg(long, value_name = "HEX", conflicts_with = "key_file")]
    pub key_hex: Option<String>,
    /// Read the hex-encoded HMAC-SHA256 key from a file (whitespace trimmed).
    #[arg(long, value_name = "PATH", conflicts_with = "key_hex")]
    pub key_file: Option<PathBuf>,
    /// Expected authentication tag (`hmac-sha256:...`).
    #[arg(long)]
    pub tag: String,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Maximum control frame body size in bytes (default: 4194304 / 4 MiB when neither `--config` nor `--max-frame-bytes` sets it).
    #[arg(long, value_name = "BYTES")]
    pub max_frame_bytes: Option<usize>,
    /// Pre-load shared helper modules from `<DIR>/<name>.rs` for `lib::<name>` imports.
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Directory for storing copy-on-write overlay blobs on disk (defaults to in-memory).
    #[arg(long, value_name = "DIR")]
    pub blob_store: Option<PathBuf>,
    /// Optional JSON server configuration file.
    #[arg(long, value_name = "FILE.JSON")]
    pub config: Option<PathBuf>,
    /// Communicate over file descriptors 3 and 4 instead of stdin/stdout (for Erlang `--nouse-stdio` Ports).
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
        Command::Resume(args) => cmd_resume(args),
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
        Some(name) => CapProfile::from_name(name).map_err(|e| {
            format!(
                "{e}. Valid presets: wot (default), wot-ro, local, all, pure, none. \
                 Valid comma-separated capability tokens: vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand"
            )
        }),
        None => Ok(CapProfile::default()),
    }
}

fn blake3_prefixed_str(text: &str) -> String {
    format!("blake3:{}", tine_std::hash::blake3_str(text))
}

fn format_tine_error_concise(err: &TineError) -> String {
    match err {
        TineError::InvalidInput(msg) => msg.clone(),
        other => other.to_string(),
    }
}

fn cmd_check(args: CheckArgs) -> Result<u8, String> {
    match cmd_check_inner(&args) {
        Ok(code) => Ok(code),
        Err(msg) if args.json => emit_check_error_json(&msg),
        Err(msg) => Err(msg),
    }
}

fn cmd_check_inner(args: &CheckArgs) -> Result<u8, String> {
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

fn emit_check_error_json(message: &str) -> Result<u8, String> {
    let payload = json!({
        "ok": false,
        "error": message,
        "diagnostics": [],
        "bytecode_hash": JsonValue::Null,
    });
    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize check JSON: {e}"))?;
    println!("{rendered}");
    Ok(1)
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
                let (start_lc, end_lc) = source_map.span_lines(d.span);
                let snippet = line_or_span_snippet(source_map, d.span, start_lc.line);
                json!({
                    "severity": "error",
                    "code": d.code,
                    "message": d.message,
                    "line": start_lc.line,
                    "col": start_lc.col,
                    "span": {
                        "start": d.span.start as usize,
                        "end": d.span.end as usize,
                        "start_line": start_lc.line,
                        "start_col": start_lc.col,
                        "end_line": end_lc.line,
                        "end_col": end_lc.col,
                    },
                    "snippet": snippet,
                    "help": d.help,
                    "suggestion": d.help,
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
            let err = Err(TineError::PermissionDenied(format!(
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

enum RunPrepError {
    Check { rendered: String },
    Message(String),
}

impl From<String> for RunPrepError {
    fn from(value: String) -> Self {
        Self::Message(value)
    }
}

struct PausedReportInfo {
    snapshot_path: PathBuf,
    capability: String,
    method: String,
    occurrence: u64,
}

#[cfg(feature = "sim")]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PausedAtMeta {
    capability: String,
    method: String,
    occurrence: u64,
}

#[cfg(feature = "sim")]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotHostSidecar {
    version: u32,
    bytecode_hash: String,
    profile: String,
    allow_exec: bool,
    use_overlay: bool,
    overlay_store_dir: Option<PathBuf>,
    overlay_manifest: Option<OverlayManifest>,
    overlay_max_bytes: u64,
    work_dir_manifest: Option<OverlayManifest>,
    paused_at: PausedAtMeta,
    sim_host: SimHostSnapshot,
    overlay_call_log: Option<HostCallLog>,
}

struct RunOutcomeReport {
    ok: bool,
    status_label: String,
    stdout: String,
    stderr: String,
    error_is_tine_error: bool,
    error_kind: Option<String>,
    error_limit_kind: Option<&'static str>,
    error_message: Option<String>,
    error_hint: Option<String>,
    fuel_used: u64,
    peak_memory_bytes: u64,
    host_calls_used: u64,
    output_bytes_used: usize,
    limits: VmLimits,
    bytecode_hash: String,
    paused_at: Option<PausedReportInfo>,
}

enum StepRunOutcome {
    Finished(VmOutcome),
    Paused(PausedReportInfo),
}

fn drive_vm_step(
    vm: &mut Vm,
    backend: &dyn HostBackend,
    pause_at: Option<&PauseTarget>,
    snapshot_out: Option<&Path>,
    deadline: Option<Instant>,
) -> StepRunOutcome {
    let mut seen_count = 0u64;
    let mut next_outcome = vm.run();
    loop {
        match next_outcome {
            VmOutcome::HostCall(req) => {
                if let Some(target) = pause_at
                    && req.capability == target.capability
                    && req.method == target.method
                {
                    seen_count += 1;
                    if seen_count == target.occurrence {
                        let snap_path = snapshot_out
                            .expect("snapshot_out validated when pause_at is set")
                            .to_path_buf();
                        return StepRunOutcome::Paused(PausedReportInfo {
                            snapshot_path: snap_path,
                            capability: req.capability,
                            method: req.method,
                            occurrence: seen_count,
                        });
                    }
                }
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return StepRunOutcome::Finished(VmOutcome::LimitExceeded(LimitKind::Time));
                }
                let reply = backend.call(req.to_host_request());
                match vm.resume_reply_step(reply, None) {
                    Ok(Some(chained)) => next_outcome = chained,
                    Ok(None) => next_outcome = vm.run(),
                    Err(err_outcome) => return StepRunOutcome::Finished(err_outcome),
                }
            }
            other => return StepRunOutcome::Finished(other),
        }
    }
}

fn finish_run_command(
    cmd_label: &str,
    result: Result<RunOutcomeReport, RunPrepError>,
    default_fuel_limit: u64,
    as_json: bool,
    verbose: bool,
) -> Result<u8, String> {
    match result {
        Ok(report) => {
            let exit_code = if report.paused_at.is_some() {
                3
            } else if report.ok {
                0
            } else {
                1
            };
            if as_json {
                emit_run_json(&report)?;
                if verbose {
                    print_verbose_run_metrics(cmd_label, &report);
                }
            } else {
                emit_run_human(cmd_label, &report, verbose);
            }
            Ok(exit_code)
        }
        Err(RunPrepError::Check { rendered }) => {
            if as_json {
                emit_run_error_json("check", &rendered, default_fuel_limit, None)?;
            } else {
                eprint!("{rendered}");
            }
            Ok(1)
        }
        Err(RunPrepError::Message(msg)) => {
            if as_json {
                emit_run_error_json("cli", &msg, default_fuel_limit, None)?;
                Ok(1)
            } else {
                Err(msg)
            }
        }
    }
}

fn cmd_run(args: RunArgs) -> Result<u8, String> {
    let default_fuel_limit = args.fuel_limit.unwrap_or_else(|| VmLimits::default().max_fuel);
    let res = run_inner(&args);
    finish_run_command("tine run", res, default_fuel_limit, args.json, args.verbose)
}

fn cmd_resume(args: ResumeArgs) -> Result<u8, String> {
    let default_fuel_limit = args.fuel_limit.unwrap_or_else(|| VmLimits::default().max_fuel);
    let res = resume_inner(&args);
    finish_run_command("tine resume", res, default_fuel_limit, args.json, args.verbose)
}

fn compute_timeout_deadline(ms: u64) -> Result<Instant, String> {
    if i64::try_from(ms).is_err() {
        return Err(format!(
            "invalid --timeout-ms `{ms}`: exceeds maximum supported timeout ({} ms)",
            i64::MAX
        ));
    }
    Instant::now()
        .checked_add(Duration::from_millis(ms))
        .ok_or_else(|| format!("invalid --timeout-ms `{ms}`: overflows host clock deadline"))
}

#[cfg(not(feature = "sim"))]
fn resume_inner(_args: &ResumeArgs) -> Result<RunOutcomeReport, RunPrepError> {
    Err(RunPrepError::Message(
        "`tine resume` requires `tine` built with the `sim` feature (rebuild with `--features sim`)"
            .to_string(),
    ))
}

#[cfg(feature = "sim")]
fn resume_inner(args: &ResumeArgs) -> Result<RunOutcomeReport, RunPrepError> {
    if let Some(ms) = args.timeout_ms {
        let _ = compute_timeout_deadline(ms)?;
    }

    let snap_bytes = read_bytes_file(&args.snapshot)?;
    let meta = inspect(&snap_bytes).map_err(|e| format!("snapshot inspect failed: {e}"))?;
    let sidecar = load_host_sidecar(&args.snapshot, &meta.bytecode_hash)?;

    let profile = parse_profile_arg(Some(&sidecar.profile))?;
    let src = read_utf8_file(&args.file)?;
    let source_hash = blake3_prefixed_str(&src);
    let module = Arc::new(check_and_compile_inner(
        &args.file,
        &src,
        args.lib_dir.as_deref(),
        profile,
    )?);
    let actual_bytecode_hash = module.blake3_hash();
    if actual_bytecode_hash != meta.bytecode_hash {
        return Err(RunPrepError::Message(format!(
            "bytecode hash mismatch: `{}` compiled to `{actual_bytecode_hash}`, snapshot requires `{}`",
            args.file.display(),
            meta.bytecode_hash
        )));
    }

    let migrated = migrate_to_latest(&snap_bytes, module.functions.len())
        .map_err(|e| format!("snapshot migration failed: {e}"))?;
    let mut vm = tine_snap::restore_vm(&migrated, Arc::clone(&module))
        .map_err(|e| format!("failed to restore VM snapshot: {e}"))?;

    let mut limits = vm.limits.clone();
    if let Some(f) = args.fuel_limit {
        limits.max_fuel = f;
    }
    if let Some(m) = args.mem_bytes {
        limits.max_memory_bytes = m;
    }
    if let Some(d) = args.max_depth {
        limits.max_recursion_depth = d;
    }
    if let Some(o) = args.max_output {
        limits.max_output_bytes = o;
    }
    if let Some(h) = args.max_host_calls {
        limits.default_max_host_calls = h;
    }
    if vm.finished {
        vm.resume_after_limit(limits)
    } else {
        vm.apply_restored_limits(limits)
    }
    .map_err(|e| format!("failed to apply resume limits: {e}"))?;

    let deadline = args
        .timeout_ms
        .map(compute_timeout_deadline)
        .transpose()?;
    vm.set_wall_time_limit_ms(args.timeout_ms);
    vm.set_deadline(deadline);

    let show_vc_not_found_hint =
        sidecar.sim_host.mounted_vcs.is_empty() && sidecar.sim_host.vc_state.is_empty();

    let sim_host = SimHost::from_snapshot(sidecar.sim_host).map_err(|e| {
        format!(
            "failed to restore simulation host: {}",
            format_tine_error_concise(&e)
        )
    })?;

    let replay_header = ReplayLogHeader::new(
        env!("CARGO_PKG_VERSION"),
        &source_hash,
        &actual_bytecode_hash,
        profile.to_string(),
        sidecar.allow_exec,
    );

    let step_outcome = if sidecar.use_overlay {
        let store_dir = sidecar
            .overlay_store_dir
            .clone()
            .unwrap_or_else(|| sidecar_blobs_dir_path(&args.snapshot));
        let store = Arc::new(FsBlobStore::new(store_dir));
        let manifest = sidecar.overlay_manifest.ok_or_else(|| {
            "missing overlay_manifest in host sidecar for overlay resume".to_string()
        })?;
        let overlay = OverlayFs::from_manifest(
            sim_host.repo_path(),
            store,
            manifest,
            sidecar.overlay_max_bytes,
            DEFAULT_MAX_OVERLAY_ENTRIES,
            true,
        )
        .map_err(|e| format!("failed to restore CoW overlay: {e}"))?;
        let init_log = sidecar
            .overlay_call_log
            .map(|l| l.records)
            .unwrap_or_else(|| sim_host.take_log().records);
        let backend = OverlaySimBackend {
            sim: sim_host,
            overlay: Mutex::new(overlay),
            log: Mutex::new(init_log),
        };
        let out = drive_vm_step(&mut vm, &backend, None, None, deadline);

        if let Some(record_path) = args.record.as_deref() {
            write_record_log(record_path, &replay_header, &backend.take_log())?;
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
        out
    } else {
        if let Some(work_manifest) = sidecar.work_dir_manifest {
            let blobs_dir = sidecar_blobs_dir_path(&args.snapshot);
            commit_manifest_to(&FsBlobStore::new(blobs_dir), &work_manifest, sim_host.work_path())
                .map_err(|e| format!("failed to restore work directory: {e}"))?;
        }
        let out = drive_vm_step(&mut vm, &sim_host, None, None, deadline);

        if let Some(record_path) = args.record.as_deref() {
            write_record_log(record_path, &replay_header, &sim_host.take_log())?;
        }
        if let Some(work_out) = args.work.as_deref() {
            copy_dir_recursive(sim_host.work_path(), work_out)?;
        }
        out
    };

    match step_outcome {
        StepRunOutcome::Finished(outcome) => Ok(classify_vm_outcome_report(
            &vm,
            outcome,
            &actual_bytecode_hash,
            show_vc_not_found_hint,
        )),
        StepRunOutcome::Paused(_) => Err(RunPrepError::Message(
            "unexpected pause during `tine resume`".to_string(),
        )),
    }
}

fn run_inner(args: &RunArgs) -> Result<RunOutcomeReport, RunPrepError> {
    if args.snapshot_out.is_some() && args.pause_at.is_none() {
        return Err(RunPrepError::Message(
            "--snapshot-out requires --pause-at <CAP.METHOD[:N]>".to_string(),
        ));
    }
    if let Some(ms) = args.timeout_ms {
        let _ = compute_timeout_deadline(ms)?;
    }

    let clock_mode = args.clock.unwrap_or(CliClockMode::Virtual);
    if clock_mode == CliClockMode::Real {
        if args.record.is_none() {
            return Err(RunPrepError::Message(
                "--clock real requires --record <FILE>".to_string(),
            ));
        }
        if args.clock_ms.is_some() {
            return Err(RunPrepError::Message(
                "--clock real conflicts with --clock-ms".to_string(),
            ));
        }
    }

    #[cfg(not(feature = "sim"))]
    {
        if !args.vc.is_empty() {
            return Err(RunPrepError::Message(
                "--vc requires `tine` built with the `sim` feature (rebuild with `--features sim`)"
                    .to_string(),
            ));
        }
        if args.fixture.is_some() {
            return Err(RunPrepError::Message(
                "--fixture requires `tine` built with the `sim` feature (rebuild with `--features sim`)"
                    .to_string(),
            ));
        }
        if clock_mode == CliClockMode::Real {
            return Err(RunPrepError::Message(
                "--clock real requires `tine` built with the `sim` feature (rebuild with `--features sim`)"
                    .to_string(),
            ));
        }
    }

    let mut profile = parse_profile_arg(args.profile.as_deref())?;
    if args.repo.is_some() || args.fixture.is_some() {
        profile = profile.with(CapProfile::REPO);
    }

    let src = read_utf8_file(&args.file)?;
    let source_hash = blake3_prefixed_str(&src);
    let module = Arc::new(check_and_compile_inner(
        &args.file,
        &src,
        args.lib_dir.as_deref(),
        profile,
    )?);
    let bytecode_hash = module.blake3_hash();

    let limits = build_vm_limits(
        args.fuel_limit,
        args.mem_bytes,
        args.max_depth,
        args.max_output,
        args.max_host_calls,
    );

    let use_overlay = args.overlay
        || args.overlay_store.is_some()
        || args.overlay_manifest.is_some()
        || args.overlay_max_bytes.is_some();

    let show_vc_not_found_hint = args.vc.is_empty() && args.fixture.is_none();

    #[cfg(feature = "sim")]
    let (vm, step_outcome) = run_with_sim(
        args,
        profile,
        clock_mode,
        Arc::clone(&module),
        limits,
        use_overlay,
        &source_hash,
        &bytecode_hash,
    )?;

    #[cfg(not(feature = "sim"))]
    let (vm, step_outcome) = run_with_local_caps(
        args,
        profile,
        Arc::clone(&module),
        limits,
        use_overlay,
        &source_hash,
        &bytecode_hash,
    )?;

    match step_outcome {
        StepRunOutcome::Finished(outcome) => Ok(classify_vm_outcome_report(
            &vm,
            outcome,
            &bytecode_hash,
            show_vc_not_found_hint,
        )),
        StepRunOutcome::Paused(paused) => Ok(build_paused_report(&vm, &bytecode_hash, paused)),
    }
}

fn build_paused_report(
    vm: &Vm,
    bytecode_hash: &str,
    paused: PausedReportInfo,
) -> RunOutcomeReport {
    RunOutcomeReport {
        ok: false,
        status_label: format!(
            "paused({}.{}:{})",
            paused.capability, paused.method, paused.occurrence
        ),
        stdout: vm.stdout.clone(),
        stderr: vm.stderr.clone(),
        error_is_tine_error: false,
        error_kind: None,
        error_limit_kind: None,
        error_message: None,
        error_hint: None,
        fuel_used: vm.fuel_used,
        peak_memory_bytes: vm.heap.peak_bytes,
        host_calls_used: vm.host_calls_used,
        output_bytes_used: vm.output_bytes_used,
        limits: vm.limits.clone(),
        bytecode_hash: bytecode_hash.to_string(),
        paused_at: Some(paused),
    }
}

fn build_vm(
    module: Arc<BcModule>,
    profile: CapProfile,
    allow_exec: bool,
    limits: VmLimits,
) -> Result<Vm, String> {
    Vm::new_with_profile(module, profile, allow_exec, limits)
        .map_err(|e| format!("failed to initialize VM: {e}"))
}

fn build_overlay_blob_store(overlay_store: Option<&Path>) -> Arc<dyn OverlayBlobStore> {
    match overlay_store {
        Some(dir) => Arc::new(FsBlobStore::new(dir.to_path_buf())),
        None => Arc::new(MemoryBlobStore::new()),
    }
}

fn write_record_log(
    record_path: &Path,
    header: &ReplayLogHeader,
    log: &HostCallLog,
) -> Result<(), String> {
    let jsonl = write_replay_jsonl_with_header(header, log)
        .map_err(|e| format!("failed to serialize replay log: {e}"))?;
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

fn emit_run_json(report: &RunOutcomeReport) -> Result<(), String> {
    let mut payload = JsonMap::new();
    payload.insert("ok".to_string(), JsonValue::Bool(report.ok));
    if report.paused_at.is_some() {
        payload.insert("paused".to_string(), JsonValue::Bool(true));
    }
    payload.insert("stdout".to_string(), JsonValue::String(report.stdout.clone()));
    payload.insert("stderr".to_string(), JsonValue::String(report.stderr.clone()));
    if let (Some(kind), Some(msg)) = (&report.error_kind, &report.error_message) {
        let mut err_obj = JsonMap::new();
        err_obj.insert("kind".to_string(), JsonValue::String(kind.clone()));
        if let Some(limit_kind) = report.error_limit_kind {
            err_obj.insert(
                "limit_kind".to_string(),
                JsonValue::String(limit_kind.to_string()),
            );
        }
        err_obj.insert("message".to_string(), JsonValue::String(msg.clone()));
        if let Some(hint) = &report.error_hint {
            err_obj.insert("hint".to_string(), JsonValue::String(hint.clone()));
        }
        payload.insert("error".to_string(), JsonValue::Object(err_obj));
    }
    payload.insert("fuel_used".to_string(), json!(report.fuel_used));
    payload.insert("fuel_limit".to_string(), json!(report.limits.max_fuel));
    payload.insert(
        "peak_memory_bytes".to_string(),
        json!(report.peak_memory_bytes),
    );
    payload.insert(
        "bytecode_hash".to_string(),
        JsonValue::String(report.bytecode_hash.clone()),
    );
    if let Some(ref paused) = report.paused_at {
        payload.insert(
            "snapshot_path".to_string(),
            JsonValue::String(paused.snapshot_path.display().to_string()),
        );
        payload.insert(
            "paused_at".to_string(),
            json!({
                "capability": paused.capability,
                "method": paused.method,
                "occurrence": paused.occurrence,
            }),
        );
    }
    let rendered = serde_json::to_string_pretty(&JsonValue::Object(payload))
        .map_err(|e| format!("failed to serialize run JSON: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn emit_run_error_json(
    kind: &str,
    message: &str,
    fuel_limit: u64,
    bytecode_hash: Option<&str>,
) -> Result<(), String> {
    let payload = json!({
        "ok": false,
        "stdout": "",
        "stderr": "",
        "error": {
            "kind": kind,
            "message": message,
        },
        "fuel_used": 0u64,
        "fuel_limit": fuel_limit,
        "peak_memory_bytes": 0u64,
        "bytecode_hash": bytecode_hash.unwrap_or(""),
    });
    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize run JSON: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn emit_run_human(cmd_label: &str, report: &RunOutcomeReport, verbose: bool) {
    print!("{}", report.stdout);
    eprint!("{}", report.stderr);

    if let Some(ref p) = report.paused_at {
        eprintln!(
            "paused at {}.{} (occurrence {}) -> {}",
            p.capability,
            p.method,
            p.occurrence,
            p.snapshot_path.display()
        );
    } else if !report.ok
        && let (Some(kind), Some(msg)) = (&report.error_kind, &report.error_message)
    {
        if report.error_is_tine_error {
            eprintln!("error: {msg} ({kind})");
        } else {
            eprintln!("error: {msg}");
        }
        if let Some(hint) = &report.error_hint {
            eprintln!("hint: {hint}");
        }
    }

    if verbose {
        print_verbose_run_metrics(cmd_label, report);
    }
}

fn print_verbose_run_metrics(cmd_label: &str, report: &RunOutcomeReport) {
    eprintln!(
        "{cmd_label}: status={} fuel={} peak_memory_bytes={}",
        report.status_label, report.fuel_used, report.peak_memory_bytes
    );
    eprintln!(
        "limits: fuel: {} / {}, peak_memory_bytes: {} / {}, host_calls: {} / {}, output_bytes: {} / {}, max_depth: {}",
        report.fuel_used,
        report.limits.max_fuel,
        report.peak_memory_bytes,
        report.limits.max_memory_bytes,
        report.host_calls_used,
        report.limits.default_max_host_calls,
        report.output_bytes_used,
        report.limits.max_output_bytes,
        report.limits.max_recursion_depth,
    );
}

#[cfg(feature = "sim")]
#[allow(clippy::too_many_arguments)]
fn run_with_sim(
    args: &RunArgs,
    profile: CapProfile,
    clock_mode: CliClockMode,
    module: Arc<BcModule>,
    limits: VmLimits,
    use_overlay: bool,
    source_hash: &str,
    bytecode_hash: &str,
) -> Result<(Vm, StepRunOutcome), String> {
    let mut vc_mounts = Vec::with_capacity(args.vc.len());
    for spec in &args.vc {
        let mount = VcMountConfig::parse_cli_spec(spec).map_err(|e| format_tine_error_concise(&e))?;
        vc_mounts.push(mount);
    }

    let (sim_fixture, repo_dir_opt) = load_sim_fixture_and_repo(
        args.fixture.as_deref(),
        args.repo.as_deref(),
        args.allow_exec,
        false,
    )?;
    let allow_exec = sim_fixture.allow_exec;

    let sim_config = SimHostConfig {
        clock_mode: match clock_mode {
            CliClockMode::Virtual => ClockMode::Virtual,
            CliClockMode::Real => ClockMode::Real,
        },
        clock_seed_ms: args.clock_ms,
        rand_seed: args.seed,
        vc_mounts,
    };

    let sim_host = match repo_dir_opt {
        Some(ref repo_dir) => SimHost::with_config(repo_dir, sim_fixture, sim_config),
        None => SimHost::new_unmounted(sim_fixture, sim_config),
    }
    .map_err(|e| format!("failed to initialize simulation host: {}", format_tine_error_concise(&e)))?;

    let replay_header = ReplayLogHeader::new(
        env!("CARGO_PKG_VERSION"),
        source_hash,
        bytecode_hash,
        profile.to_string(),
        allow_exec,
    );

    let mut vm = build_vm(module, profile, allow_exec, limits)?;
    let deadline = args
        .timeout_ms
        .map(compute_timeout_deadline)
        .transpose()?;
    vm.set_wall_time_limit_ms(args.timeout_ms);
    vm.set_deadline(deadline);

    let step_outcome = if use_overlay {
        let persistent_blobs_dir = if args.overlay_store.is_none() && args.pause_at.is_some() {
            args.snapshot_out.as_deref().map(sidecar_blobs_dir_path)
        } else {
            None
        };
        let store_path = args
            .overlay_store
            .as_deref()
            .or(persistent_blobs_dir.as_deref());
        let store = build_overlay_blob_store(store_path);
        let max_bytes = args.overlay_max_bytes.unwrap_or(DEFAULT_MAX_OVERLAY_BYTES);
        let overlay = OverlayFs::new(
            sim_host.repo_path(),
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
        let step_out = drive_vm_step(
            &mut vm,
            &backend,
            args.pause_at.as_ref(),
            args.snapshot_out.as_deref(),
            deadline,
        );

        match &step_out {
            StepRunOutcome::Paused(paused) => {
                write_vm_snapshot(&paused.snapshot_path, &vm)?;
                let overlay_manifest = backend.overlay.lock().expect("overlay lock").manifest();
                let sim_snap = backend.sim.export_snapshot().map_err(|e| {
                    format!(
                        "failed to export simulation state: {}",
                        format_tine_error_concise(&e)
                    )
                })?;
                let overlay_store_dir = args
                    .overlay_store
                    .as_deref()
                    .map(resolve_absolute_path)
                    .transpose()?;
                let sidecar = SnapshotHostSidecar {
                    version: 1,
                    bytecode_hash: bytecode_hash.to_string(),
                    profile: profile.to_string(),
                    allow_exec,
                    use_overlay: true,
                    overlay_store_dir,
                    overlay_manifest: Some(overlay_manifest),
                    overlay_max_bytes: max_bytes,
                    work_dir_manifest: None,
                    paused_at: PausedAtMeta {
                        capability: paused.capability.clone(),
                        method: paused.method.clone(),
                        occurrence: paused.occurrence,
                    },
                    sim_host: sim_snap,
                    overlay_call_log: Some(backend.take_log()),
                };
                write_host_sidecar(&paused.snapshot_path, &sidecar)?;
            }
            StepRunOutcome::Finished(_) => {
                if let Some(record_path) = args.record.as_deref() {
                    write_record_log(record_path, &replay_header, &backend.take_log())?;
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
            }
        }
        step_out
    } else {
        let step_out = drive_vm_step(
            &mut vm,
            &sim_host,
            args.pause_at.as_ref(),
            args.snapshot_out.as_deref(),
            deadline,
        );

        match &step_out {
            StepRunOutcome::Paused(paused) => {
                write_vm_snapshot(&paused.snapshot_path, &vm)?;
                let blobs_dir = sidecar_blobs_dir_path(&paused.snapshot_path);
                let work_manifest =
                    capture_dir_to_blob_store(sim_host.work_path(), &FsBlobStore::new(blobs_dir))?;
                let sim_snap = sim_host.export_snapshot().map_err(|e| {
                    format!(
                        "failed to export simulation state: {}",
                        format_tine_error_concise(&e)
                    )
                })?;
                let sidecar = SnapshotHostSidecar {
                    version: 1,
                    bytecode_hash: bytecode_hash.to_string(),
                    profile: profile.to_string(),
                    allow_exec,
                    use_overlay: false,
                    overlay_store_dir: None,
                    overlay_manifest: None,
                    overlay_max_bytes: 0,
                    work_dir_manifest: Some(work_manifest),
                    paused_at: PausedAtMeta {
                        capability: paused.capability.clone(),
                        method: paused.method.clone(),
                        occurrence: paused.occurrence,
                    },
                    sim_host: sim_snap,
                    overlay_call_log: None,
                };
                write_host_sidecar(&paused.snapshot_path, &sidecar)?;
            }
            StepRunOutcome::Finished(_) => {
                if let Some(record_path) = args.record.as_deref() {
                    write_record_log(record_path, &replay_header, &sim_host.take_log())?;
                }

                if let Some(work_out) = args.work.as_deref() {
                    copy_dir_recursive(sim_host.work_path(), work_out)?;
                }
            }
        }
        step_out
    };

    Ok((vm, step_outcome))
}

#[cfg(not(feature = "sim"))]
#[allow(clippy::too_many_arguments)]
fn run_with_local_caps(
    args: &RunArgs,
    profile: CapProfile,
    module: Arc<BcModule>,
    limits: VmLimits,
    use_overlay: bool,
    source_hash: &str,
    bytecode_hash: &str,
) -> Result<(Vm, StepRunOutcome), String> {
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
        clock_seed: args.clock_ms.unwrap_or(DEFAULT_CLOCK_SEED),
        rand_seed: args.seed.unwrap_or(DEFAULT_RAND_SEED),
        allow_clock: profile.has(CapProfile::CLOCK),
        allow_rand: profile.has(CapProfile::RAND),
        record_replay_log: args.record.is_some(),
    })
    .map_err(|e| format!("failed to initialize local host: {}", format_tine_error_concise(&e)))?;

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

    let replay_header = ReplayLogHeader::new(
        env!("CARGO_PKG_VERSION"),
        source_hash,
        bytecode_hash,
        profile.to_string(),
        args.allow_exec,
    );

    let mut vm = build_vm(module, profile, args.allow_exec, limits)?;
    let deadline = args
        .timeout_ms
        .map(compute_timeout_deadline)
        .transpose()?;
    vm.set_wall_time_limit_ms(args.timeout_ms);
    vm.set_deadline(deadline);

    let backend = LocalCapsBackend {
        caps: Mutex::new(local_caps),
        overlay: Mutex::new(overlay_opt),
        record_log: args.record.is_some(),
    };
    let step_outcome = drive_vm_step(
        &mut vm,
        &backend,
        args.pause_at.as_ref(),
        args.snapshot_out.as_deref(),
        deadline,
    );

    match &step_outcome {
        StepRunOutcome::Paused(paused) => {
            write_vm_snapshot(&paused.snapshot_path, &vm)?;
        }
        StepRunOutcome::Finished(_) => {
            if let Some(record_path) = args.record.as_deref() {
                let caps_guard = backend.caps.lock().expect("local caps lock");
                write_record_log(record_path, &replay_header, caps_guard.log())?;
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
        }
    }

    Ok((vm, step_outcome))
}

fn cmd_replay(args: ReplayArgs) -> Result<u8, String> {
    let default_fuel_limit = args
        .fuel_limit
        .unwrap_or_else(|| VmLimits::default().max_fuel);
    let res = replay_inner(&args);
    finish_run_command("tine replay", res, default_fuel_limit, args.json, args.verbose)
}

fn replay_inner(args: &ReplayArgs) -> Result<RunOutcomeReport, RunPrepError> {
    let src = read_utf8_file(&args.file)?;
    let log_raw = read_utf8_file(&args.log)?;
    let (header_opt, log) = read_replay_jsonl_with_header(&log_raw)
        .map_err(|e| format!("failed to parse {}: {e}", args.log.display()))?;

    if args.strict && header_opt.is_none() {
        return Err(RunPrepError::Message(format!(
            "replay log `{}` has no provenance header (--strict requires a provenance header)",
            args.log.display()
        )));
    }

    let profile = match args.profile.as_deref() {
        Some(p) => parse_profile_arg(Some(p))?,
        None => match header_opt.as_ref() {
            Some(hdr) => parse_profile_arg(Some(&hdr.profile)).map_err(|e| {
                format!(
                    "invalid profile `{}` in replay log header: {e}",
                    hdr.profile
                )
            })?,
            None => {
                let mut p = CapProfile::default();
                if log.records.iter().any(|r| r.capability == "repo") {
                    p = p.with(CapProfile::REPO);
                }
                p
            }
        },
    };

    let allow_exec = if args.allow_exec {
        true
    } else if let Some(hdr) = header_opt.as_ref() {
        hdr.allow_exec
    } else {
        log.records.iter().any(|r| r.capability == "exec")
    };

    let actual_source_hash = blake3_prefixed_str(&src);

    if let Some(hdr) = header_opt.as_ref() {
        match CapProfile::from_name(&hdr.profile) {
            Ok(hdr_profile) => {
                if profile != hdr_profile {
                    let msg = format!(
                        "replay profile `{profile}` differs from recorded header `{}`",
                        hdr.profile
                    );
                    if args.strict {
                        return Err(RunPrepError::Message(msg));
                    }
                    eprintln!("warning: {msg}");
                }
            }
            Err(e) => {
                let msg = format!("invalid profile `{}` in recorded header: {e}", hdr.profile);
                if args.strict {
                    return Err(RunPrepError::Message(msg));
                }
                eprintln!("warning: {msg}");
            }
        }
        if allow_exec != hdr.allow_exec {
            let msg = format!(
                "replay exec permission ({allow_exec}) differs from recorded header ({})",
                hdr.allow_exec
            );
            if args.strict {
                return Err(RunPrepError::Message(msg));
            }
            eprintln!("warning: {msg}");
        }
        if actual_source_hash != hdr.source_hash {
            let msg = format!(
                "replay source hash `{actual_source_hash}` differs from recorded header `{}`",
                hdr.source_hash
            );
            if args.strict {
                return Err(RunPrepError::Message(msg));
            }
            eprintln!("warning: {msg}");
        }
    }

    let limits = build_vm_limits(
        args.fuel_limit,
        args.mem_bytes,
        args.max_depth,
        args.max_output,
        args.max_host_calls,
    );

    let module = Arc::new(check_and_compile_inner(
        &args.file,
        &src,
        args.lib_dir.as_deref(),
        profile,
    )?);

    let actual_bytecode_hash = module.blake3_hash();
    if let Some(hdr) = header_opt.as_ref()
        && actual_bytecode_hash != hdr.bytecode_hash
    {
        let msg = format!(
            "replay bytecode hash `{actual_bytecode_hash}` differs from recorded header `{}`",
            hdr.bytecode_hash
        );
        if args.strict {
            return Err(RunPrepError::Message(msg));
        }
        eprintln!("warning: {msg}");
    }

    let mut vm = Vm::new_with_profile(module, profile, allow_exec, limits)
        .map_err(|e| format!("failed to initialize VM: {e}"))?;
    let session = ReplaySession::new(log);
    let outcome = session.run_vm(&mut vm).map_err(|e| e.to_string())?;

    if !session.is_exhausted() {
        return Err(RunPrepError::Message(format!(
            "replay log not exhausted: {} of {} record(s) remaining",
            session.remaining(),
            session.len()
        )));
    }

    Ok(classify_vm_outcome_report(
        &vm,
        outcome,
        &actual_bytecode_hash,
        false,
    ))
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

fn resolve_snap_key(key_hex: Option<&str>, key_file: Option<&Path>) -> Result<Vec<u8>, String> {
    if let Some(path) = key_file {
        let raw = read_utf8_file(path)?;
        return decode_nonempty_hex_key(&raw, &format!("key file {}", path.display()));
    }
    if let Some(hex_str) = key_hex {
        return decode_nonempty_hex_key(hex_str, "--key-hex");
    }
    match std::env::var("TINE_SNAP_KEY_HEX") {
        Ok(val) if !val.trim().is_empty() => decode_nonempty_hex_key(&val, "TINE_SNAP_KEY_HEX"),
        Ok(_) => Err("TINE_SNAP_KEY_HEX is set but empty".to_string()),
        Err(_) => Err(
            "missing snapshot signing key: pass --key-file <PATH>, --key-hex <HEX>, or set TINE_SNAP_KEY_HEX"
                .to_string(),
        ),
    }
}

fn decode_nonempty_hex_key(raw: &str, source_label: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("empty hex key in {source_label}"));
    }
    decode_hex(trimmed).map_err(|e| format!("invalid {source_label}: {e}"))
}

fn cmd_snap_sign(args: SnapSignArgs) -> Result<u8, String> {
    let bytes = read_bytes_file(&args.file)?;
    let key = resolve_snap_key(args.key_hex.as_deref(), args.key_file.as_deref())?;
    let tag = sign_snapshot(&key, &bytes);
    println!("{tag}");
    Ok(0)
}

fn cmd_snap_verify(args: SnapVerifyArgs) -> Result<u8, String> {
    let bytes = read_bytes_file(&args.file)?;
    let key = resolve_snap_key(args.key_hex.as_deref(), args.key_file.as_deref())?;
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
    if let Some(max_frame) = args.max_frame_bytes {
        config.frame_limits.max_frame_bytes = max_frame;
    }
    if args.blob_store.is_some() {
        config.blob_store_dir = args.blob_store;
    }

    let registry = ModuleRegistry::new();
    if let Some(dir) = args.lib_dir.as_deref() {
        load_lib_dir_into_registry(dir, &registry)?;
    }
    let mut server = HostServer::with_modules(config, registry);

    let res = if args.nouse_stdio {
        serve_nouse_stdio(&mut server)
    } else {
        serve_stdio(&mut server)
    };
    res.map_err(|e| format!("serve error: {e}"))?;
    Ok(0)
}

// ── Shared Helpers ───────────────────────────────────────────────────────

enum GuestUnitError {
    TineError { variant: String, message: String },
    InvalidReturn(String),
}

fn limit_kind_str(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Fuel => "fuel_exhausted",
        LimitKind::Memory => "mem_exhausted",
        LimitKind::RecursionDepth => "recursion_depth",
        LimitKind::Output => "output",
        LimitKind::HostCalls => "host_calls",
        LimitKind::Time => "timeout",
    }
}

fn classify_vm_outcome_report(
    vm: &Vm,
    outcome: VmOutcome,
    bytecode_hash: &str,
    show_vc_not_found_hint: bool,
) -> RunOutcomeReport {
    let fuel_used = vm.fuel_used;
    let peak_memory_bytes = vm.heap.peak_bytes;
    let host_calls_used = vm.host_calls_used;
    let output_bytes_used = vm.output_bytes_used;
    let limits = vm.limits.clone();
    let stdout = vm.stdout.clone();
    let stderr = vm.stderr.clone();
    let bytecode_hash = bytecode_hash.to_string();

    match outcome {
        VmOutcome::Finished(val) => match decode_vm_unit_result(&vm.heap, val) {
            Ok(()) => RunOutcomeReport {
                ok: true,
                status_label: "ok".to_string(),
                stdout,
                stderr,
                error_is_tine_error: false,
                error_kind: None,
                error_limit_kind: None,
                error_message: None,
                error_hint: None,
                fuel_used,
                peak_memory_bytes,
                host_calls_used,
                output_bytes_used,
                limits,
                bytecode_hash,
                paused_at: None,
            },
            Err(GuestUnitError::TineError { variant, message }) => {
                let error_hint = if show_vc_not_found_hint
                    && variant == "NotFound"
                    && message.contains("repository not found")
                {
                    Some(
                        "mount a repository with --vc <name>=<dir>, --vc <name>=git:<dir>, or --fixture <dir> (or use --profile local --repo <dir>)"
                            .to_string(),
                    )
                } else {
                    None
                };
                RunOutcomeReport {
                    ok: false,
                    status_label: format!("err({variant})"),
                    stdout,
                    stderr,
                    error_is_tine_error: true,
                    error_kind: Some(variant),
                    error_limit_kind: None,
                    error_message: Some(message),
                    error_hint,
                    fuel_used,
                    peak_memory_bytes,
                    host_calls_used,
                    output_bytes_used,
                    limits,
                    bytecode_hash,
                    paused_at: None,
                }
            }
            Err(GuestUnitError::InvalidReturn(msg)) => RunOutcomeReport {
                ok: false,
                status_label: format!("err({msg})"),
                stdout,
                stderr,
                error_is_tine_error: false,
                error_kind: Some("vm_error".to_string()),
                error_limit_kind: None,
                error_message: Some(msg),
                error_hint: None,
                fuel_used,
                peak_memory_bytes,
                host_calls_used,
                output_bytes_used,
                limits,
                bytecode_hash,
                paused_at: None,
            },
        },
        VmOutcome::Panic(p) => RunOutcomeReport {
            ok: false,
            status_label: format!("panic({})", p.message),
            stdout,
            stderr,
            error_is_tine_error: false,
            error_kind: Some("panic".to_string()),
            error_limit_kind: None,
            error_message: Some(format!("guest panicked: {}", p.message)),
            error_hint: None,
            fuel_used,
            peak_memory_bytes,
            host_calls_used,
            output_bytes_used,
            limits,
            bytecode_hash,
            paused_at: None,
        },
        VmOutcome::LimitExceeded(k) => {
            let msg = vm.format_limit_error(k);
            let kind_str = limit_kind_str(k);
            RunOutcomeReport {
                ok: false,
                status_label: format!("limit({k})"),
                stdout,
                stderr,
                error_is_tine_error: false,
                error_kind: Some(kind_str.to_string()),
                error_limit_kind: Some(kind_str),
                error_message: Some(msg),
                error_hint: None,
                fuel_used,
                peak_memory_bytes,
                host_calls_used,
                output_bytes_used,
                limits,
                bytecode_hash,
                paused_at: None,
            }
        }
        VmOutcome::Error(e) => RunOutcomeReport {
            ok: false,
            status_label: format!("vm_error({e})"),
            stdout,
            stderr,
            error_is_tine_error: false,
            error_kind: Some("vm_error".to_string()),
            error_limit_kind: None,
            error_message: Some(format!("VM internal error: {e}")),
            error_hint: None,
            fuel_used,
            peak_memory_bytes,
            host_calls_used,
            output_bytes_used,
            limits,
            bytecode_hash,
            paused_at: None,
        },
        VmOutcome::Cancelled => RunOutcomeReport {
            ok: false,
            status_label: "cancelled".to_string(),
            stdout,
            stderr,
            error_is_tine_error: false,
            error_kind: Some("cancelled".to_string()),
            error_limit_kind: None,
            error_message: Some("VM execution cancelled".to_string()),
            error_hint: None,
            fuel_used,
            peak_memory_bytes,
            host_calls_used,
            output_bytes_used,
            limits,
            bytecode_hash,
            paused_at: None,
        },
        VmOutcome::HostCall(req) => RunOutcomeReport {
            ok: false,
            status_label: format!("unresolved_host_call({}.{})", req.capability, req.method),
            stdout,
            stderr,
            error_is_tine_error: false,
            error_kind: Some("unresolved_host_call".to_string()),
            error_limit_kind: None,
            error_message: Some(format!(
                "unexpected unresolved host call: {}.{}",
                req.capability, req.method
            )),
            error_hint: None,
            fuel_used,
            peak_memory_bytes,
            host_calls_used,
            output_bytes_used,
            limits,
            bytecode_hash,
            paused_at: None,
        },
    }
}

fn decode_vm_unit_result(heap: &MeteredHeap, val: Value) -> Result<(), GuestUnitError> {
    let Value::Heap(hid) = val else {
        return Err(GuestUnitError::InvalidReturn(format!(
            "expected Result<()> heap object, got {val:?}"
        )));
    };
    let obj = heap
        .get(hid)
        .map_err(|e| GuestUnitError::InvalidReturn(format!("heap error: {e}")))?;
    match obj {
        HeapObj::Result(Ok(Value::Unit)) => Ok(()),
        HeapObj::Result(Ok(other)) => Err(GuestUnitError::InvalidReturn(format!(
            "expected Ok(()), got Ok({other:?})"
        ))),
        HeapObj::Result(Err(Value::Heap(ehid))) => match heap.get(*ehid) {
            Ok(HeapObj::TineError { variant, message }) => {
                let msg = match heap.get(*message) {
                    Ok(HeapObj::String(s)) => s.clone(),
                    _ => "<non-string error>".to_string(),
                };
                Err(GuestUnitError::TineError {
                    variant: variant.clone(),
                    message: msg,
                })
            }
            Ok(other) => Err(GuestUnitError::InvalidReturn(format!(
                "expected TineError in Err(..), got {other:?}"
            ))),
            Err(e) => Err(GuestUnitError::InvalidReturn(format!(
                "heap error reading TineError: {e}"
            ))),
        },
        other => Err(GuestUnitError::InvalidReturn(format!(
            "expected Result from run(), got {other:?}"
        ))),
    }
}

fn check_and_compile_inner(
    file: &Path,
    src: &str,
    lib_dir: Option<&Path>,
    profile: CapProfile,
) -> Result<BcModule, RunPrepError> {
    let opts = CheckOptions {
        require_entrypoint: true,
        profile,
    };
    let check_out = match lib_dir {
        Some(dir) => {
            let provider = load_lib_dir_provider(dir).map_err(RunPrepError::Message)?;
            check_source_with_provider(src, &provider, opts)
        }
        None => check_source_with_provider(src, &NoopModuleProvider, opts),
    };

    if check_out.has_errors() {
        let rendered = check_out.render(&file.display().to_string());
        return Err(RunPrepError::Check { rendered });
    }

    tine_bc::compile_program(&check_out.program)
        .map_err(|e| RunPrepError::Message(format!("bytecode compilation failed: {e}")))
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
fn parse_sim_fixture_json(raw: &str) -> Result<SimFixture, String> {
    let mut val: JsonValue = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("checker");
    }
    serde_json::from_value::<SimFixture>(val).map_err(|e| e.to_string())
}

#[cfg(feature = "sim")]
fn load_sim_fixture_and_repo(
    fixture_dir: Option<&Path>,
    explicit_repo: Option<&Path>,
    allow_exec_flag: bool,
    default_allow_exec_without_fixture: bool,
) -> Result<(SimFixture, Option<PathBuf>), String> {
    let mut sim_fixture = if let Some(dir) = fixture_dir {
        let json_path = dir.join("fixture.json");
        let raw = read_utf8_file(&json_path)?;
        let mut parsed = parse_sim_fixture_json(&raw)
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
        return Ok((sim_fixture, Some(repo.to_path_buf())));
    }

    if let Some(dir) = fixture_dir {
        let candidate = dir.join("repo");
        if candidate.is_dir() {
            return Ok((sim_fixture, Some(candidate)));
        }
    }

    Ok((sim_fixture, None))
}

fn build_vm_limits(
    fuel: Option<u64>,
    mem: Option<u64>,
    max_depth: Option<usize>,
    max_output: Option<usize>,
    max_host_calls: Option<u64>,
) -> VmLimits {
    let mut limits = VmLimits::default();
    if let Some(f) = fuel {
        limits.max_fuel = f;
    }
    if let Some(m) = mem {
        limits.max_memory_bytes = m;
    }
    if let Some(d) = max_depth {
        limits.max_recursion_depth = d;
    }
    if let Some(o) = max_output {
        limits.max_output_bytes = o;
    }
    if let Some(h) = max_host_calls {
        limits.default_max_host_calls = h;
    }
    limits
}

fn write_vm_snapshot(snap_path: &Path, vm: &Vm) -> Result<(), String> {
    let snap_bytes =
        tine_snap::snapshot_vm(vm).map_err(|e| format!("failed to encode VM snapshot: {e}"))?;
    ensure_parent_dir(snap_path)?;
    fs::write(snap_path, &snap_bytes)
        .map_err(|e| format!("failed to write {}: {e}", snap_path.display()))
}

#[cfg(feature = "sim")]
fn sidecar_host_json_path(snap_path: &Path) -> PathBuf {
    let mut os = snap_path.as_os_str().to_os_string();
    os.push(".host.json");
    PathBuf::from(os)
}

#[cfg(feature = "sim")]
fn sidecar_blobs_dir_path(snap_path: &Path) -> PathBuf {
    let mut os = snap_path.as_os_str().to_os_string();
    os.push(".blobs");
    PathBuf::from(os)
}

#[cfg(feature = "sim")]
fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    if matches!(out.components().next_back(), Some(Component::ParentDir)) {
                        out.push(comp);
                    } else {
                        out.pop();
                    }
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

#[cfg(feature = "sim")]
fn resolve_absolute_path(path: &Path) -> Result<PathBuf, String> {
    if path.exists() {
        return fs::canonicalize(path)
            .map_err(|e| format!("failed to canonicalize path {}: {e}", path.display()));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| format!("failed to determine current directory: {e}"))?;
        cwd.join(path)
    };
    Ok(normalize_lexical_path(&abs))
}

#[cfg(feature = "sim")]
fn resolve_loaded_overlay_store_dir(
    sidecar_path: &Path,
    store_dir: &Path,
) -> Result<PathBuf, String> {
    if store_dir.is_absolute() {
        return Ok(store_dir.to_path_buf());
    }
    let sidecar_parent = sidecar_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = sidecar_parent {
        let candidate = parent.join(store_dir);
        if candidate.exists() {
            return resolve_absolute_path(&candidate);
        }
    }
    if store_dir.exists() {
        return resolve_absolute_path(store_dir);
    }
    if let Some(parent) = sidecar_parent {
        return resolve_absolute_path(&parent.join(store_dir));
    }
    resolve_absolute_path(store_dir)
}

#[cfg(feature = "sim")]
fn load_host_sidecar(
    snap_path: &Path,
    expected_bytecode_hash: &str,
) -> Result<SnapshotHostSidecar, String> {
    let sidecar_path = sidecar_host_json_path(snap_path);
    let sidecar_raw = fs::read_to_string(&sidecar_path).map_err(|e| {
        format!(
            "failed to read host sidecar `{}`: {e} (snapshots must be created with `tine run --pause-at ... --snapshot-out ...`)",
            sidecar_path.display()
        )
    })?;
    let mut sidecar: SnapshotHostSidecar = serde_json::from_str(&sidecar_raw).map_err(|e| {
        format!(
            "invalid host sidecar `{}`: {e}",
            sidecar_path.display()
        )
    })?;
    if sidecar.version != 1 {
        return Err(format!(
            "unsupported host sidecar version {}; expected 1",
            sidecar.version
        ));
    }
    if sidecar.bytecode_hash != expected_bytecode_hash {
        return Err(format!(
            "snapshot metadata mismatch: sidecar has bytecode_hash `{}`, snapshot has `{expected_bytecode_hash}`",
            sidecar.bytecode_hash
        ));
    }
    if let Some(store_dir) = sidecar.overlay_store_dir.take() {
        sidecar.overlay_store_dir = Some(resolve_loaded_overlay_store_dir(
            &sidecar_path,
            &store_dir,
        )?);
    }
    Ok(sidecar)
}

#[cfg(feature = "sim")]
fn write_host_sidecar(snap_path: &Path, sidecar: &SnapshotHostSidecar) -> Result<(), String> {
    let sidecar_path = sidecar_host_json_path(snap_path);
    let rendered = serde_json::to_string_pretty(sidecar)
        .map_err(|e| format!("failed to serialize snapshot host sidecar: {e}"))?;
    ensure_parent_dir(&sidecar_path)?;
    fs::write(&sidecar_path, rendered)
        .map_err(|e| format!("failed to write {}: {e}", sidecar_path.display()))
}

#[cfg(feature = "sim")]
fn capture_dir_to_blob_store(
    root: &Path,
    store: &FsBlobStore,
) -> Result<OverlayManifest, String> {
    let mut entries = std::collections::BTreeMap::new();
    let mut total_bytes = 0u64;
    collect_dir_to_manifest(root, root, store, &mut entries, &mut total_bytes)?;
    Ok(OverlayManifest {
        version: OVERLAY_MANIFEST_VERSION,
        base_tree_hash: blake3_prefixed_str("TINE-TREE-V1\n"),
        total_bytes,
        entries,
    })
}

#[cfg(feature = "sim")]
fn collect_dir_to_manifest(
    base: &Path,
    dir: &Path,
    store: &FsBlobStore,
    entries: &mut std::collections::BTreeMap<String, OverlayEntry>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let mut children: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read work dir {}: {e}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to read work entry in {}: {e}", dir.display()))?;
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if ft.is_symlink() {
            return Err(format!(
                "refusing symlink in work directory: {}",
                path.display()
            ));
        }
        let rel = path
            .strip_prefix(base)
            .map_err(|e| format!("failed to relativize {}: {e}", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        if ft.is_dir() {
            entries.insert(rel, OverlayEntry::Dir);
            collect_dir_to_manifest(base, &path, store, entries, total_bytes)?;
        } else if ft.is_file() {
            let bytes = fs::read(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let len = bytes.len() as u64;
            let hash = store
                .put(&bytes)
                .map_err(|e| format!("failed to store blob for `{rel}`: {e}"))?;
            *total_bytes = total_bytes
                .checked_add(len)
                .ok_or_else(|| "work directory size overflow".to_string())?;
            entries.insert(rel, OverlayEntry::File { hash, len });
        }
    }
    Ok(())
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

#[cfg(any(not(feature = "sim"), test))]
struct TempDirGuard {
    path: PathBuf,
}

#[cfg(any(not(feature = "sim"), test))]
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

#[cfg(any(not(feature = "sim"), test))]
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
            "--vc",
            "demo=./d",
            "--vc",
            "upstream=git:./g",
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
            "--max-depth",
            "64",
            "--max-output",
            "2048",
            "--max-host-calls",
            "12",
            "--allow-exec",
            "--lib-dir",
            "libs",
            "--rand-seed",
            "99",
            "--clock-ms",
            "1234",
            "--clock",
            "virtual",
            "--record",
            "log.jsonl",
            "--json",
            "--verbose",
        ])
        .unwrap();
        assert!(matches!(
            c2.command,
            Command::Run(RunArgs {
                profile: Some(_),
                fuel_limit: Some(5000),
                mem_bytes: Some(1024),
                max_depth: Some(64),
                max_output: Some(2048),
                max_host_calls: Some(12),
                allow_exec: true,
                seed: Some(99),
                clock_ms: Some(1234),
                clock: Some(CliClockMode::Virtual),
                json: true,
                verbose: true,
                ..
            })
        ));
        if let Command::Run(ref run_args) = c2.command {
            assert_eq!(run_args.vc, vec!["demo=./d", "upstream=git:./g"]);
        }

        // Canonical `--seed`, `--fuel-limit`, `--mem-bytes`, `--timeout-ms`, `--pause-at`, `--snapshot-out`, and `resume`
        let c2_canon = Cli::try_parse_from([
            "tine",
            "run",
            "sol.rs",
            "--seed",
            "123",
            "--fuel-limit",
            "9000",
            "--mem-bytes",
            "65536",
            "--timeout-ms",
            "250",
            "--pause-at",
            "clock.now:2",
            "--snapshot-out",
            "out.snap",
        ])
        .unwrap();
        assert!(matches!(
            c2_canon.command,
            Command::Run(RunArgs {
                seed: Some(123),
                fuel_limit: Some(9000),
                mem_bytes: Some(65536),
                timeout_ms: Some(250),
                pause_at: Some(PauseTarget {
                    occurrence: 2,
                    ..
                }),
                snapshot_out: Some(_),
                ..
            })
        ));
        assert!(Cli::try_parse_from(["tine", "run", "sol.rs", "--pause-at", "clock.now"]).is_err());
        assert!(
            Cli::try_parse_from([
                "tine",
                "run",
                "sol.rs",
                "--pause-at",
                "clock.now:0",
                "--snapshot-out",
                "out.snap",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "tine",
                "run",
                "sol.rs",
                "--pause-at",
                "bad",
                "--snapshot-out",
                "out.snap",
            ])
            .is_err()
        );

        let c_res = Cli::try_parse_from([
            "tine",
            "resume",
            "sol.rs",
            "out.snap",
            "--fuel-limit",
            "50000",
            "--mem-bytes",
            "131072",
            "--timeout-ms",
            "500",
            "--work",
            "work_out",
            "--json",
            "--verbose",
        ])
        .unwrap();
        assert!(matches!(
            c_res.command,
            Command::Resume(ResumeArgs {
                fuel_limit: Some(50000),
                mem_bytes: Some(131072),
                timeout_ms: Some(500),
                work: Some(_),
                json: true,
                verbose: true,
                ..
            })
        ));

        // `--clock real` requires `--record` at clap parse time
        assert!(Cli::try_parse_from(["tine", "run", "sol.rs", "--clock", "real"]).is_err());
        assert!(
            Cli::try_parse_from([
                "tine",
                "run",
                "sol.rs",
                "--clock",
                "real",
                "--record",
                "log.jsonl"
            ])
            .is_ok()
        );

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
            "--fuel-limit",
            "5000",
            "--mem-bytes",
            "1024",
            "--max-depth",
            "128",
            "--strict",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            c3.command,
            Command::Replay(ReplayArgs {
                profile: Some(_),
                fuel_limit: Some(5000),
                mem_bytes: Some(1024),
                max_depth: Some(128),
                strict: true,
                json: true,
                ..
            })
        ));
        let c3_alias = Cli::try_parse_from([
            "tine",
            "replay",
            "sol.rs",
            "--log",
            "log.jsonl",
            "--fuel",
            "4000",
            "--mem",
            "2048",
        ])
        .unwrap();
        assert!(matches!(
            c3_alias.command,
            Command::Replay(ReplayArgs {
                fuel_limit: Some(4000),
                mem_bytes: Some(2048),
                json: false,
                ..
            })
        ));
        // Determinism flags are rejected on `tine replay`
        assert!(
            Cli::try_parse_from([
                "tine",
                "replay",
                "sol.rs",
                "--log",
                "log.jsonl",
                "--rand-seed",
                "1"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "tine",
                "replay",
                "sol.rs",
                "--log",
                "log.jsonl",
                "--clock-ms",
                "1"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "tine",
                "replay",
                "sol.rs",
                "--log",
                "log.jsonl",
                "--clock",
                "virtual"
            ])
            .is_err()
        );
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
                cmd: SnapCommand::Sign(SnapSignArgs {
                    key_hex: Some(_),
                    key_file: None,
                    ..
                })
            }
        ));

        let c6_file =
            Cli::try_parse_from(["tine", "snap", "sign", "a.snap", "--key-file", "k.hex"])
                .unwrap();
        assert!(matches!(
            c6_file.command,
            Command::Snap {
                cmd: SnapCommand::Sign(SnapSignArgs {
                    key_hex: None,
                    key_file: Some(_),
                    ..
                })
            }
        ));

        // `--key-hex` and `--key-file` are mutually exclusive
        assert!(
            Cli::try_parse_from([
                "tine",
                "snap",
                "sign",
                "a.snap",
                "--key-hex",
                "abcd",
                "--key-file",
                "k.hex",
            ])
            .is_err()
        );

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
        assert!(
            Cli::try_parse_from([
                "tine",
                "snap",
                "verify",
                "a.snap",
                "--key-hex",
                "abcd",
                "--key-file",
                "k.hex",
                "--tag",
                "hmac-sha256:00",
            ])
            .is_err()
        );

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
                max_frame_bytes: Some(8192),
                nouse_stdio: true,
                ..
            })
        ));
        let c8_default = Cli::try_parse_from(["tine", "serve"]).unwrap();
        assert!(matches!(
            c8_default.command,
            Command::Serve(ServeArgs {
                max_frame_bytes: None,
                nouse_stdio: false,
                ..
            })
        ));

        assert!(Cli::try_parse_from(["tine", "ifgen", "--check"]).is_err());
        assert!(Cli::try_parse_from(["tine", "oracle", "sol.rs"]).is_err());
        assert!(Cli::try_parse_from(["tine", "bench"]).is_err());
    }

    #[test]
    fn profile_arg_defaults_to_wot_and_parses_presets_with_helpful_errors() {
        assert_eq!(parse_profile_arg(None).unwrap(), CapProfile::WOT);
        assert_eq!(
            parse_profile_arg(Some("wot-ro")).unwrap(),
            CapProfile::WOT_RO
        );
        assert_eq!(parse_profile_arg(Some("local")).unwrap(), CapProfile::LOCAL);
        let err = parse_profile_arg(Some("bogus-profile")).unwrap_err();
        assert!(err.contains("wot"), "err: {err}");
        assert!(err.contains("wot-ro"), "err: {err}");
        assert!(err.contains("vc-write"), "err: {err}");
    }

    #[test]
    fn hex_decoding_accepts_valid_and_rejects_invalid() {
        assert_eq!(decode_hex("00ff1A").unwrap(), vec![0x00, 0xff, 0x1a]);
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(decode_nonempty_hex_key("   \n", "test").is_err());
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

    #[cfg(feature = "sim")]
    #[test]
    fn fixture_json_allows_checker_and_denies_unknown_fields() {
        let with_checker = r#"{
            "id": "demo",
            "checker": { "stdout_contains": ["ok"] }
        }"#;
        let parsed = parse_sim_fixture_json(with_checker).unwrap();
        assert_eq!(parsed.id, "demo");

        let with_typo = r#"{
            "id": "demo",
            "unknown_typo_field": 123
        }"#;
        let err = parse_sim_fixture_json(with_typo).unwrap_err();
        assert!(err.contains("unknown field"), "err: {err}");
    }

    #[test]
    fn timeout_deadline_rejects_overflow_and_accepts_bounds() {
        assert!(compute_timeout_deadline(0).is_ok());
        assert!(compute_timeout_deadline(1_000).is_ok());
        let overflow_err = compute_timeout_deadline(u64::MAX).unwrap_err();
        assert!(overflow_err.contains("timeout"), "err: {overflow_err}");
        let above_i64_max = (i64::MAX as u64) + 1;
        assert!(compute_timeout_deadline(above_i64_max).is_err());
    }

    #[cfg(feature = "sim")]
    #[test]
    fn resolve_loaded_overlay_store_handles_relative_and_absolute_paths() {
        let tmp = TempDirGuard::new("tine_cli_sidecar_paths").unwrap();
        let snap_dir = tmp.path().join("snaps");
        fs::create_dir_all(&snap_dir).unwrap();
        let snap_path = snap_dir.join("mid.snap");
        let rel_store = snap_dir.join("rel_blobs");
        fs::create_dir_all(&rel_store).unwrap();

        let sidecar_path = sidecar_host_json_path(&snap_path);
        let resolved_rel =
            resolve_loaded_overlay_store_dir(&sidecar_path, Path::new("rel_blobs")).unwrap();
        assert_eq!(resolved_rel, fs::canonicalize(&rel_store).unwrap());

        let abs_dir = tmp.path().join("abs_blobs");
        let resolved_abs = resolve_loaded_overlay_store_dir(&sidecar_path, &abs_dir).unwrap();
        assert_eq!(resolved_abs, abs_dir);

        let uncreated_rel = resolve_absolute_path(Path::new("nested/../future_blobs")).unwrap();
        assert!(uncreated_rel.is_absolute());
        assert!(uncreated_rel.ends_with("future_blobs"));
    }
}
