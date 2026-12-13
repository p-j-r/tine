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

use clap::{Args, Parser, Subcommand, ValueEnum};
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
use tine_host::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_ENTRIES,
    FastPathManager, FastPathStats, FsBlobStore, HostFastPathHandler, HostServer,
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
    ClockMode, HostCallRecord, SimFixture, SimHost, SimHostConfig, VcMountConfig,
};
use tine_syntax::SourceMap;
use tine_vm::{HeapObj, LimitKind, MeteredHeap, PathTable, Value, Vm, VmLimits, VmOutcome};

#[cfg(any(not(feature = "sim"), test))]
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const PROFILE_AFTER_HELP: &str = "\
Capability profiles (--profile):
  Presets:
    wot      (default) cx.vc (read-write), work, agents, judge, exec, transcript, clock, rand
    wot-ro   Read-only cx.vc (no commit/submit), work, agents, judge, exec, transcript, clock, rand
    local    Local read-only cx.repo, work, agents, judge, exec, transcript, clock, rand (no cx.vc)
    all      All capabilities enabled (alias: full)
    pure     Deterministic compute only (clock, rand)
    none     No host capabilities enabled

  Tokens (comma-separated, combinable with presets e.g. `pure,vc`):
    vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand";

#[cfg(all(feature = "sim", feature = "wasm-fastpath"))]
const RUN_AFTER_HELP: &str = "\
Compiled features in this binary: sim=enabled, wasm-fastpath=enabled

Capability profiles (--profile):
  Presets:
    wot      (default) cx.vc (read-write), work, agents, judge, exec, transcript, clock, rand
    wot-ro   Read-only cx.vc (no commit/submit), work, agents, judge, exec, transcript, clock, rand
    local    Local read-only cx.repo, work, agents, judge, exec, transcript, clock, rand (no cx.vc)
    all      All capabilities enabled (alias: full)
    pure     Deterministic compute only (clock, rand)
    none     No host capabilities enabled

  Tokens (comma-separated, combinable with presets e.g. `pure,vc`):
    vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand";

#[cfg(all(feature = "sim", not(feature = "wasm-fastpath")))]
const RUN_AFTER_HELP: &str = "\
Compiled features in this binary: sim=enabled, wasm-fastpath=disabled (--fast-path requires `--features wasm-fastpath` or `--fast-path-native`)

Capability profiles (--profile):
  Presets:
    wot      (default) cx.vc (read-write), work, agents, judge, exec, transcript, clock, rand
    wot-ro   Read-only cx.vc (no commit/submit), work, agents, judge, exec, transcript, clock, rand
    local    Local read-only cx.repo, work, agents, judge, exec, transcript, clock, rand (no cx.vc)
    all      All capabilities enabled (alias: full)
    pure     Deterministic compute only (clock, rand)
    none     No host capabilities enabled

  Tokens (comma-separated, combinable with presets e.g. `pure,vc`):
    vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand";

#[cfg(all(not(feature = "sim"), feature = "wasm-fastpath"))]
const RUN_AFTER_HELP: &str = "\
Compiled features in this binary: sim=disabled (rebuild with `--features sim` for `--vc`, `--fixture`, and `--clock real`), wasm-fastpath=enabled

Capability profiles (--profile):
  Presets:
    wot      (default) cx.vc (read-write), work, agents, judge, exec, transcript, clock, rand
    wot-ro   Read-only cx.vc (no commit/submit), work, agents, judge, exec, transcript, clock, rand
    local    Local read-only cx.repo, work, agents, judge, exec, transcript, clock, rand (no cx.vc)
    all      All capabilities enabled (alias: full)
    pure     Deterministic compute only (clock, rand)
    none     No host capabilities enabled

  Tokens (comma-separated, combinable with presets e.g. `pure,vc`):
    vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand";

#[cfg(all(not(feature = "sim"), not(feature = "wasm-fastpath")))]
const RUN_AFTER_HELP: &str = "\
Compiled features in this binary: sim=disabled (rebuild with `--features sim` for `--vc`, `--fixture`, and `--clock real`), wasm-fastpath=disabled (--fast-path requires `--features wasm-fastpath` or `--fast-path-native`)

Capability profiles (--profile):
  Presets:
    wot      (default) cx.vc (read-write), work, agents, judge, exec, transcript, clock, rand
    wot-ro   Read-only cx.vc (no commit/submit), work, agents, judge, exec, transcript, clock, rand
    local    Local read-only cx.repo, work, agents, judge, exec, transcript, clock, rand (no cx.vc)
    all      All capabilities enabled (alias: full)
    pure     Deterministic compute only (clock, rand)
    none     No host capabilities enabled

  Tokens (comma-separated, combinable with presets e.g. `pure,vc`):
    vc, vc-write, repo, work, agents, judge, exec, transcript, clock, rand";

#[cfg(feature = "wasm-fastpath")]
const SERVE_AFTER_HELP: &str =
    "Compiled features in this binary: wasm-fastpath=enabled (Wasmtime fast-path sandbox available).";

#[cfg(not(feature = "wasm-fastpath"))]
const SERVE_AFTER_HELP: &str =
    "Compiled features in this binary: wasm-fastpath=disabled (--fast-path requires `--features wasm-fastpath` or `--fast-path-native`).";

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
    /// Emit structured JSON (`{ ok, diagnostics, bytecode_hash }`) to stdout.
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
    #[arg(long)]
    pub fuel: Option<u64>,
    /// Maximum VM heap memory in bytes (default: 67108864).
    #[arg(long)]
    pub mem: Option<usize>,
    /// Maximum call recursion depth (default: 512).
    #[arg(long, value_name = "N")]
    pub max_depth: Option<usize>,
    /// Maximum combined stdout/stderr output in bytes (default: 4194304).
    #[arg(long, value_name = "BYTES")]
    pub max_output: Option<usize>,
    /// Maximum host calls per capability (default: 10000).
    #[arg(long, value_name = "N")]
    pub max_host_calls: Option<u64>,
    /// Allow `cx.exec.run(...)` command execution.
    #[arg(long)]
    pub allow_exec: bool,
    /// Directory of shared helper modules imported as `lib::<name>` (`<DIR>/<name>.rs`).
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Seed for deterministic `cx.rand` random numbers.
    #[arg(long, value_name = "SEED")]
    pub rand_seed: Option<u64>,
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
    /// Enable the compiled pure-helper fast path.
    #[cfg_attr(
        feature = "wasm-fastpath",
        arg(
            long,
            help = "Enable the compiled pure-helper fast path (Wasmtime sandbox)."
        )
    )]
    #[cfg_attr(
        not(feature = "wasm-fastpath"),
        arg(
            long,
            help = "Enable the compiled pure-helper fast path (requires `wasm-fastpath` feature or `--fast-path-native`)."
        )
    )]
    pub fast_path: bool,
    /// Compile pure helpers to native binaries via `rustc` instead of Wasmtime (development only; unsandboxed).
    #[arg(long)]
    pub fast_path_native: bool,
    /// Private cache directory for compiled fast-path artifacts.
    #[arg(long, value_name = "DIR")]
    pub fast_path_cache: Option<PathBuf>,
    /// Emit structured JSON (`{ ok, stdout, stderr, error?, fuel, peak_memory_bytes }`) to stdout.
    #[arg(long)]
    pub json: bool,
    /// Print resource usage (`used / max` limits) and fast-path diagnostics to stderr.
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
    #[arg(long)]
    pub fuel: Option<u64>,
    /// Maximum VM heap memory in bytes (default: 67108864).
    #[arg(long)]
    pub mem: Option<usize>,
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
#[command(after_help = SERVE_AFTER_HELP)]
pub struct ServeArgs {
    /// Maximum control frame body size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,
    /// Pre-load shared helper modules from `<DIR>/<name>.rs` for `lib::<name>` imports.
    #[arg(long, value_name = "DIR")]
    pub lib_dir: Option<PathBuf>,
    /// Directory for storing copy-on-write overlay blobs on disk (defaults to in-memory).
    #[arg(long, value_name = "DIR")]
    pub blob_store: Option<PathBuf>,
    /// Optional JSON server configuration file.
    #[arg(long, value_name = "FILE.JSON")]
    pub config: Option<PathBuf>,
    /// Enable the compiled pure-helper fast path.
    #[cfg_attr(
        feature = "wasm-fastpath",
        arg(
            long,
            help = "Enable the compiled pure-helper fast path (Wasmtime sandbox)."
        )
    )]
    #[cfg_attr(
        not(feature = "wasm-fastpath"),
        arg(
            long,
            help = "Enable the compiled pure-helper fast path (requires `wasm-fastpath` feature or `--fast-path-native`)."
        )
    )]
    pub fast_path: bool,
    /// Compile pure helpers to native binaries via `rustc` instead of Wasmtime (development only; unsandboxed).
    #[arg(long)]
    pub fast_path_native: bool,
    /// Private cache directory for compiled fast-path artifacts.
    #[arg(long, value_name = "DIR")]
    pub fast_path_cache: Option<PathBuf>,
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

struct FastPathRunReport {
    enabled: bool,
    runner_id: String,
    warnings: Vec<String>,
    stats: FastPathStats,
    bug_reports: usize,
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
    fastpath_report: Option<FastPathRunReport>,
}

fn validate_fastpath_config(cfg: &tine_host::FastPathConfig) -> Result<(), String> {
    #[cfg(not(feature = "wasm-fastpath"))]
    if cfg.enabled && !cfg.allow_native_runner {
        return Err(
            "--fast-path requires `tine` built with the `wasm-fastpath` feature \
             (rebuild with `--features wasm-fastpath`, or pass `--fast-path-native` for unsandboxed development runs)"
                .to_string(),
        );
    }
    #[cfg(feature = "wasm-fastpath")]
    let _ = cfg;
    Ok(())
}

fn cmd_run(args: RunArgs) -> Result<u8, String> {
    match run_inner(&args) {
        Ok(report) => {
            if args.json {
                emit_run_json(&report)?;
                if args.verbose {
                    print_verbose_run_metrics("tine run", &report);
                }
            } else {
                emit_run_human("tine run", &report, args.verbose);
            }
            Ok(if report.ok { 0 } else { 1 })
        }
        Err(RunPrepError::Check { rendered }) => {
            if args.json {
                emit_run_error_json("check", &rendered)?;
            } else {
                eprint!("{rendered}");
            }
            Ok(1)
        }
        Err(RunPrepError::Message(msg)) => {
            if args.json {
                emit_run_error_json("cli", &msg)?;
                Ok(1)
            } else {
                Err(msg)
            }
        }
    }
}

fn run_inner(args: &RunArgs) -> Result<RunOutcomeReport, RunPrepError> {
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
    validate_fastpath_config(&fp_cfg)?;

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
        args.fuel,
        args.mem,
        args.max_depth,
        args.max_output,
        args.max_host_calls,
    );

    let (fp_mgr, pt, fn_keys) = if fp_cfg.enabled {
        let mgr = FastPathManager::new(fp_cfg)?;
        let mut bundle = tine_host::SourceBundle {
            main_source: src,
            lib_sources: std::collections::BTreeMap::new(),
        };
        if let Some(dir) = args.lib_dir.as_deref() {
            let reg = ModuleRegistry::new();
            load_lib_dir_into_registry(dir, &reg)?;
            bundle.lib_sources = reg.source_map();
        }
        let (pt, fn_keys) = mgr.build_path_table(&module, &bundle);
        (Some(mgr), pt, fn_keys)
    } else {
        (
            None,
            PathTable::all_vm(module.functions.len()),
            std::collections::HashMap::new(),
        )
    };

    let fastpath_enabled = fp_mgr.as_ref().is_some_and(|m| m.config().enabled);
    let mut fp_handler = fp_mgr
        .as_ref()
        .map(|m| m.handler_for_session(Arc::clone(&module), fn_keys, limits.clone()));

    let use_overlay = args.overlay
        || args.overlay_store.is_some()
        || args.overlay_manifest.is_some()
        || args.overlay_max_bytes.is_some();

    let show_vc_not_found_hint = args.vc.is_empty() && args.fixture.is_none();

    #[cfg(feature = "sim")]
    let (vm_summary, fastpath_report) = {
        let (vm, outcome) = run_with_sim(
            args,
            profile,
            clock_mode,
            Arc::clone(&module),
            limits,
            pt,
            fastpath_enabled,
            fp_handler.as_mut(),
            use_overlay,
            &source_hash,
            &bytecode_hash,
        )?;
        let fp_rep = if args.fast_path || args.fast_path_native {
            fp_mgr
                .as_ref()
                .map(|mgr| build_fastpath_report(mgr, &vm))
        } else {
            None
        };
        (
            classify_vm_outcome_report(&vm, outcome, show_vc_not_found_hint),
            fp_rep,
        )
    };

    #[cfg(not(feature = "sim"))]
    let (vm_summary, fastpath_report) = {
        let (vm, outcome) = run_with_local_caps(
            args,
            profile,
            Arc::clone(&module),
            limits,
            pt,
            fastpath_enabled,
            fp_handler.as_mut(),
            use_overlay,
            &source_hash,
            &bytecode_hash,
        )?;
        let fp_rep = if args.fast_path || args.fast_path_native {
            fp_mgr
                .as_ref()
                .map(|mgr| build_fastpath_report(mgr, &vm))
        } else {
            None
        };
        (
            classify_vm_outcome_report(&vm, outcome, show_vc_not_found_hint),
            fp_rep,
        )
    };

    let mut report = vm_summary;
    report.fastpath_report = fastpath_report;
    Ok(report)
}

fn build_fastpath_report(fp_mgr: &FastPathManager, vm: &Vm<'_>) -> FastPathRunReport {
    fp_mgr.record_non_promoted_stats(&vm.fn_fuel_stats, vm.fuel_used);
    FastPathRunReport {
        enabled: fp_mgr.config().enabled,
        runner_id: fp_mgr.runner_id().to_string(),
        warnings: fp_mgr.warnings().to_vec(),
        stats: fp_mgr.stats(),
        bug_reports: fp_mgr.bug_reports().len(),
    }
}

fn build_vm_with_fastpath<'h>(
    module: Arc<BcModule>,
    profile: CapProfile,
    allow_exec: bool,
    limits: VmLimits,
    path_table: PathTable,
    fastpath_enabled: bool,
    fp_handler: Option<&'h mut HostFastPathHandler>,
) -> Result<Vm<'h>, String> {
    let mut vm = Vm::new_with_profile(module, profile, allow_exec, limits)
        .map_err(|e| format!("failed to initialize VM: {e}"))?;
    vm.set_path_table(path_table);
    if fastpath_enabled && let Some(handler) = fp_handler {
        vm.set_fastpath_handler(handler);
    }
    Ok(vm)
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
    payload.insert("fuel".to_string(), json!(report.fuel_used));
    payload.insert(
        "peak_memory_bytes".to_string(),
        json!(report.peak_memory_bytes),
    );
    let rendered = serde_json::to_string_pretty(&JsonValue::Object(payload))
        .map_err(|e| format!("failed to serialize run JSON: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn emit_run_error_json(kind: &str, message: &str) -> Result<(), String> {
    let payload = json!({
        "ok": false,
        "stdout": "",
        "stderr": "",
        "error": {
            "kind": kind,
            "message": message,
        },
        "fuel": 0u64,
        "peak_memory_bytes": 0u64,
    });
    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize run JSON: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn emit_run_human(cmd_label: &str, report: &RunOutcomeReport, verbose: bool) {
    print!("{}", report.stdout);
    eprint!("{}", report.stderr);

    if !report.ok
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
    if let Some(fp) = &report.fastpath_report {
        eprintln!(
            "fastpath: enabled={} runner={} {} bug_reports={}",
            fp.enabled,
            fp.runner_id,
            fp.stats.format_summary(),
            fp.bug_reports,
        );
        for w in &fp.warnings {
            eprintln!("fastpath warning: {w}");
        }
    }
}

#[cfg(feature = "sim")]
#[allow(clippy::too_many_arguments)]
fn run_with_sim<'h>(
    args: &RunArgs,
    profile: CapProfile,
    clock_mode: CliClockMode,
    module: Arc<BcModule>,
    limits: VmLimits,
    path_table: PathTable,
    fastpath_enabled: bool,
    fp_handler: Option<&'h mut HostFastPathHandler>,
    use_overlay: bool,
    source_hash: &str,
    bytecode_hash: &str,
) -> Result<(Vm<'h>, VmOutcome), String> {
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
        rand_seed: args.rand_seed,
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
        let outcome = vm.run_with_backend(&backend);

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
        outcome
    } else {
        let outcome = vm.run_with_backend(&sim_host);

        if let Some(record_path) = args.record.as_deref() {
            write_record_log(record_path, &replay_header, &sim_host.take_log())?;
        }

        if let Some(work_out) = args.work.as_deref() {
            copy_dir_recursive(sim_host.work_path(), work_out)?;
        }
        outcome
    };

    Ok((vm, outcome))
}

#[cfg(not(feature = "sim"))]
#[allow(clippy::too_many_arguments)]
fn run_with_local_caps<'h>(
    args: &RunArgs,
    profile: CapProfile,
    module: Arc<BcModule>,
    limits: VmLimits,
    path_table: PathTable,
    fastpath_enabled: bool,
    fp_handler: Option<&'h mut HostFastPathHandler>,
    use_overlay: bool,
    source_hash: &str,
    bytecode_hash: &str,
) -> Result<(Vm<'h>, VmOutcome), String> {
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
        rand_seed: args.rand_seed.unwrap_or(DEFAULT_RAND_SEED),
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

    Ok((vm, outcome))
}

fn cmd_replay(args: ReplayArgs) -> Result<u8, String> {
    let src = read_utf8_file(&args.file)?;
    let log_raw = read_utf8_file(&args.log)?;
    let (header_opt, log) = read_replay_jsonl_with_header(&log_raw)
        .map_err(|e| format!("failed to parse {}: {e}", args.log.display()))?;

    if args.strict && header_opt.is_none() {
        return Err(format!(
            "replay log `{}` has no provenance header (--strict requires a provenance header)",
            args.log.display()
        ));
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
                        return Err(msg);
                    }
                    eprintln!("warning: {msg}");
                }
            }
            Err(e) => {
                let msg = format!("invalid profile `{}` in recorded header: {e}", hdr.profile);
                if args.strict {
                    return Err(msg);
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
                return Err(msg);
            }
            eprintln!("warning: {msg}");
        }
        if actual_source_hash != hdr.source_hash {
            let msg = format!(
                "replay source hash `{actual_source_hash}` differs from recorded header `{}`",
                hdr.source_hash
            );
            if args.strict {
                return Err(msg);
            }
            eprintln!("warning: {msg}");
        }
    }

    let limits = build_vm_limits(
        args.fuel,
        args.mem,
        args.max_depth,
        args.max_output,
        args.max_host_calls,
    );

    let module = match check_and_compile_inner(&args.file, &src, args.lib_dir.as_deref(), profile)
    {
        Ok(m) => Arc::new(m),
        Err(RunPrepError::Check { rendered }) => {
            eprint!("{rendered}");
            return Ok(1);
        }
        Err(RunPrepError::Message(msg)) => return Err(msg),
    };

    if let Some(hdr) = header_opt.as_ref() {
        let actual_bytecode_hash = module.blake3_hash();
        if actual_bytecode_hash != hdr.bytecode_hash {
            let msg = format!(
                "replay bytecode hash `{actual_bytecode_hash}` differs from recorded header `{}`",
                hdr.bytecode_hash
            );
            if args.strict {
                return Err(msg);
            }
            eprintln!("warning: {msg}");
        }
    }

    let mut vm = Vm::new_with_profile(module, profile, allow_exec, limits)
        .map_err(|e| format!("failed to initialize VM: {e}"))?;
    let session = ReplaySession::new(log);
    let outcome = session.run_vm(&mut vm).map_err(|e| e.to_string())?;

    if !session.is_exhausted() {
        return Err(format!(
            "replay log not exhausted: {} of {} record(s) remaining",
            session.remaining(),
            session.len()
        ));
    }

    let report = classify_vm_outcome_report(&vm, outcome, false);
    emit_run_human("tine replay", &report, args.verbose);
    Ok(if report.ok { 0 } else { 1 })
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
    validate_fastpath_config(&config.fastpath)?;

    let registry = ModuleRegistry::new();
    if let Some(dir) = args.lib_dir.as_deref() {
        load_lib_dir_into_registry(dir, &registry)?;
    }
    let fastpath = FastPathManager::new(config.fastpath.clone())?;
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

enum GuestUnitError {
    TineError { variant: String, message: String },
    InvalidReturn(String),
}

fn limit_kind_str(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Fuel => "fuel",
        LimitKind::Memory => "memory",
        LimitKind::RecursionDepth => "recursion_depth",
        LimitKind::Output => "output",
        LimitKind::HostCalls => "host_calls",
        LimitKind::Time => "time",
    }
}

fn classify_vm_outcome_report(
    vm: &Vm<'_>,
    outcome: VmOutcome,
    show_vc_not_found_hint: bool,
) -> RunOutcomeReport {
    let fuel_used = vm.fuel_used;
    let peak_memory_bytes = vm.heap.peak_bytes;
    let host_calls_used = vm.host_calls_used;
    let output_bytes_used = vm.output_bytes_used;
    let limits = vm.limits.clone();
    let stdout = vm.stdout.clone();
    let stderr = vm.stderr.clone();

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
                fastpath_report: None,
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
                    fastpath_report: None,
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
                fastpath_report: None,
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
            fastpath_report: None,
        },
        VmOutcome::LimitExceeded(k) => {
            let msg = vm.format_limit_error(k);
            RunOutcomeReport {
                ok: false,
                status_label: format!("limit({k})"),
                stdout,
                stderr,
                error_is_tine_error: false,
                error_kind: Some("limit".to_string()),
                error_limit_kind: Some(limit_kind_str(k)),
                error_message: Some(msg),
                error_hint: None,
                fuel_used,
                peak_memory_bytes,
                host_calls_used,
                output_bytes_used,
                limits,
                fastpath_report: None,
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
            fastpath_report: None,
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
            fastpath_report: None,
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
            fastpath_report: None,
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
    mem: Option<usize>,
    max_depth: Option<usize>,
    max_output: Option<usize>,
    max_host_calls: Option<u64>,
) -> VmLimits {
    let mut limits = VmLimits::default();
    if let Some(f) = fuel {
        limits.max_fuel = f;
    }
    if let Some(m) = mem {
        limits.max_memory_bytes = m as u64;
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
                fuel: Some(5000),
                mem: Some(1024),
                max_depth: Some(64),
                max_output: Some(2048),
                max_host_calls: Some(12),
                allow_exec: true,
                rand_seed: Some(99),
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
            "--max-depth",
            "128",
            "--strict",
        ])
        .unwrap();
        assert!(matches!(
            c3.command,
            Command::Replay(ReplayArgs {
                profile: Some(_),
                max_depth: Some(128),
                strict: true,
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
}
