//! T7 §4.5 compiled pure-helper fast path with content-addressed caching,
//! frozen `PathTable`s, `rustc --edition 2024 -C overflow-checks=yes` compilation,
//! 20-call shadow verification, permanent blacklisting, and structured bug reports.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tine_bc::{BcEnumDesc, BcFunction, BcModule, BcStructDesc, FnIdx};
use tine_check::hir::{CapTyKind, CheckedTy};
use tine_std::json::Value as TineJsonValue;
use tine_syntax::ast::{Item, ModDef};
use tine_vm::{
    FastPathError, FastPathHandler, FnExecMode, FnFuelStats, LimitKind, PathTable, Vm, VmLimits,
    VmOutcome, json_to_typed_value, value_to_json,
};

/// Default single-call fuel threshold for promoting a pure helper (`§4.5`).
pub const DEFAULT_MIN_CALL_FUEL: u64 = 10_000_000;
/// Default run-fuel share threshold for promoting a pure helper (`§4.5`).
pub const DEFAULT_MIN_RUN_SHARE: f64 = 0.50;
/// Default number of initial calls verified via shadow execution (`§4.5`).
pub const DEFAULT_SHADOW_CALLS: usize = 20;
/// Default wall-clock timeout (ms) for a single compiled helper call.
pub const DEFAULT_FASTPATH_TIMEOUT_MS: u64 = 5_000;
/// Default linear memory cap (bytes) for a compiled helper call.
pub const DEFAULT_FASTPATH_MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// Default fuel limit per compiled helper call.
pub const DEFAULT_FASTPATH_FUEL_LIMIT: u64 = 50_000_000;

/// Workspace `tine_std` version included in fast-path cache keys.
pub const TINE_STD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the default per-user private cache directory for compiled fast-path artifacts.
pub fn default_fastpath_cache_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Caches")
                .join("tine")
                .join("fastpath");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("tine").join("fastpath");
        }
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".cache")
                .join("tine")
                .join("fastpath");
        }
    }
    #[cfg(windows)]
    {
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("tine").join("fastpath");
        }
    }
    let user_tag = env::var("USER")
        .or_else(|_| env::var("USERNAME"))
        .unwrap_or_else(|_| "user".to_string());
    let sanitized: String = user_tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    std::env::temp_dir().join(format!("tine_fastpath_cache_{sanitized}"))
}

/// Configuration for the T7 compiled fast path (`§4.5`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FastPathConfig {
    pub enabled: bool,
    /// Opt-in development fallback to native `RustcFastPathRunner` instead of Wasmtime.
    pub allow_native_runner: bool,
    pub timeout_ms: u64,
    pub max_memory_bytes: u64,
    pub fuel_limit: u64,
    pub min_call_fuel: u64,
    pub min_run_share: f64,
    pub shadow_calls: usize,
    pub cache_dir: PathBuf,
}

impl Default for FastPathConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_native_runner: false,
            timeout_ms: DEFAULT_FASTPATH_TIMEOUT_MS,
            max_memory_bytes: DEFAULT_FASTPATH_MAX_MEMORY_BYTES,
            fuel_limit: DEFAULT_FASTPATH_FUEL_LIMIT,
            min_call_fuel: DEFAULT_MIN_CALL_FUEL,
            min_run_share: DEFAULT_MIN_RUN_SHARE,
            shadow_calls: DEFAULT_SHADOW_CALLS,
            cache_dir: default_fastpath_cache_dir(),
        }
    }
}

/// Pure function selected for compiled fast-path promotion from VM fuel stats.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FastPathCandidate {
    pub fn_idx: FnIdx,
    pub fn_name: String,
    pub calls: u64,
    pub total_fuel: u64,
    pub max_single_call_fuel: u64,
    pub run_share: f64,
}

/// Selects `is_pure_fastpath_eligible` functions exceeding `min_call_fuel` or `min_run_share`.
pub fn detect_candidates(
    stats: &[FnFuelStats],
    total_run_fuel: u64,
    config: &FastPathConfig,
) -> Vec<FastPathCandidate> {
    if !config.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    for stat in stats {
        if !stat.is_pure_fastpath_eligible || stat.calls == 0 {
            continue;
        }
        let run_share = if total_run_fuel == 0 {
            0.0
        } else {
            stat.total_fuel as f64 / total_run_fuel as f64
        };
        if stat.max_single_call_fuel >= config.min_call_fuel || run_share >= config.min_run_share {
            out.push(FastPathCandidate {
                fn_idx: stat.fn_idx,
                fn_name: stat.name.clone(),
                calls: stat.calls,
                total_fuel: stat.total_fuel,
                max_single_call_fuel: stat.max_single_call_fuel,
                run_share,
            });
        }
    }
    out
}

/// Returns the host `rustc --version` string (cached).
pub fn rustc_version_string() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        Command::new("rustc")
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "rustc-unknown".to_string())
    })
}

/// Computes the content-addressed fast-path cache key:
/// `BLAKE3(fn_source + sorted_callees_source + tine_std_version + rustc_version)`.
pub fn compute_cache_key(
    fn_source: &str,
    callees_source: &[&str],
    tine_std_version: &str,
    rustc_version: &str,
) -> String {
    let mut sorted_callees: Vec<&str> = callees_source.to_vec();
    sorted_callees.sort_unstable();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tine-fastpath-v1\0");
    update_len_prefixed(&mut hasher, fn_source.as_bytes());
    hasher.update(&(sorted_callees.len() as u64).to_be_bytes());
    for c in sorted_callees {
        update_len_prefixed(&mut hasher, c.as_bytes());
    }
    update_len_prefixed(&mut hasher, tine_std_version.as_bytes());
    update_len_prefixed(&mut hasher, rustc_version.as_bytes());
    format!("blake3:{}", hasher.finalize().to_hex())
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Complete source texts for a Tine run (root program + loaded `lib::<mod>` modules).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceBundle {
    pub main_source: String,
    pub lib_sources: BTreeMap<String, String>,
}

/// Extracts `(fn_source, sorted_transitive_callees_source)` for `fn_idx` from `module` + `bundle`.
pub fn extract_fn_and_callee_sources(
    module: &BcModule,
    bundle: &SourceBundle,
    fn_idx: FnIdx,
) -> Option<(String, Vec<String>)> {
    let root_fn = module.functions.get(fn_idx as usize)?;
    let fn_source = slice_fn_source(root_fn, bundle);

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(fn_idx);
    for &callee in &root_fn.callees {
        if visited.insert(callee) {
            queue.push_back(callee);
        }
    }

    let mut callees_source = Vec::new();
    while let Some(cid) = queue.pop_front() {
        if let Some(cf) = module.functions.get(cid as usize) {
            let src = slice_fn_source(cf, bundle);
            if !src.is_empty() {
                callees_source.push(src);
            }
            for &next in &cf.callees {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    callees_source.sort();
    Some((fn_source, callees_source))
}

fn slice_fn_source(func: &BcFunction, bundle: &SourceBundle) -> String {
    if func.source_span.is_empty() || func.name.starts_with("__") {
        return String::new();
    }
    if let Some(rest) = func.name.strip_prefix("lib::")
        && let Some((mod_name, _)) = rest.split_once("::")
        && let Some(lib_src) = bundle.lib_sources.get(mod_name)
    {
        return func.source_span.slice(lib_src).to_string();
    }
    func.source_span.slice(&bundle.main_source).to_string()
}

/// Specification passed to [`CompiledHelperRunner::compile_helper`].
#[derive(Debug, Clone)]
pub struct CompiledHelperSpec {
    pub cache_key: String,
    pub fn_idx: FnIdx,
    pub fn_name: String,
    pub param_tys: Vec<CheckedTy>,
    pub ret_ty: CheckedTy,
    pub module: BcModule,
    pub bundle: SourceBundle,
}

/// Metadata for a compiled helper artifact produced by a [`CompiledHelperRunner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledArtifact {
    pub cache_key: String,
    pub fn_name: String,
    pub runner_id: String,
    pub artifact_path: PathBuf,
}

/// Execution backend trait for compiled pure helper modules (`rustc` native or Wasmtime).
pub trait CompiledHelperRunner: Send + Sync {
    fn runner_id(&self) -> &str;
    fn is_cached(&self, cache_key: &str) -> bool;
    fn compile_helper(&self, spec: &CompiledHelperSpec)
        -> Result<CompiledArtifact, FastPathError>;
    fn call_compiled(
        &self,
        cache_key: &str,
        args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError>;

    /// Executes a compiled helper with remaining VM fuel/memory limits, returning
    /// `(value, fuel_consumed)`.
    fn call_compiled_with_budget(
        &self,
        cache_key: &str,
        args: &[TineJsonValue],
        remaining_fuel: u64,
        remaining_memory_bytes: u64,
    ) -> Result<(TineJsonValue, u64), FastPathError> {
        let _ = (remaining_fuel, remaining_memory_bytes);
        self.call_compiled(cache_key, args).map(|v| (v, 0))
    }
}

// ── Private Cache Validation & BLAKE3 Integrity Index ────────────────────

#[cfg(unix)]
fn current_effective_uid() -> Result<u32, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    static UID: OnceLock<Result<u32, String>> = OnceLock::new();
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
    UID.get_or_init(|| {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
            let probe_path = tmp_dir.join(format!(".tine_uid_probe_{pid}_{seq}"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&probe_path)
            {
                Ok(file) => {
                    let uid_res = file
                        .metadata()
                        .map(|m| m.uid())
                        .map_err(|e| format!("failed reading uid metadata: {e}"));
                    drop(file);
                    let _ = fs::remove_file(&probe_path);
                    return uid_res;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("failed probing effective uid: {e}")),
            }
        }
        Err("failed probing effective uid: exhausted unique probe names".to_string())
    })
    .clone()
}

/// Validates an existing private cache directory or creates it with `0700` permissions.
/// Rejects symlinks, directories owned by another user, and group/world-writable dirs.
pub fn validate_or_create_private_cache_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let my_uid = current_effective_uid()?;
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "fastpath cache directory `{}` must not be a symlink",
                        dir.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "fastpath cache path `{}` exists and is not a directory",
                        dir.display()
                    ));
                }
                if meta.uid() != my_uid {
                    return Err(format!(
                        "fastpath cache directory `{}` is owned by uid {} (expected {my_uid})",
                        dir.display(),
                        meta.uid()
                    ));
                }
                let mode = meta.mode() & 0o777;
                if (mode & 0o022) != 0 {
                    return Err(format!(
                        "fastpath cache directory `{}` has unsafe group/world write permissions ({mode:04o})",
                        dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(dir).map_err(|err| {
                    format!(
                        "failed creating private fastpath cache directory `{}`: {err}",
                        dir.display()
                    )
                })?;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    format!(
                        "failed setting 0700 mode on `{}`: {err}",
                        dir.display()
                    )
                })?;
                let meta = fs::symlink_metadata(dir).map_err(|err| {
                    format!("failed verifying cache directory `{}`: {err}", dir.display())
                })?;
                if meta.uid() != my_uid || (meta.mode() & 0o022) != 0 {
                    return Err(format!(
                        "created cache directory `{}` failed ownership/mode verification",
                        dir.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "failed inspecting fastpath cache directory `{}`: {e}",
                    dir.display()
                ));
            }
        }
        for sub in ["bins", "wasm", "src"] {
            let sub_path = dir.join(sub);
            if let Ok(meta) = fs::symlink_metadata(&sub_path) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "fastpath cache subdirectory `{}` is invalid",
                        sub_path.display()
                    ));
                }
                if meta.uid() != my_uid || (meta.mode() & 0o022) != 0 {
                    return Err(format!(
                        "fastpath cache subdirectory `{}` has unsafe ownership or permissions",
                        sub_path.display()
                    ));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "fastpath cache path `{}` is not a safe directory",
                        dir.display()
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(dir)
                .map_err(|err| format!("failed creating cache dir `{}`: {err}", dir.display())),
            Err(e) => Err(format!("failed inspecting cache dir `{}`: {e}", dir.display())),
        }
    }
}

fn ensure_private_subdir(cache_dir: &Path, sub: &str) -> Result<PathBuf, FastPathError> {
    validate_or_create_private_cache_dir(cache_dir).map_err(FastPathError::Runtime)?;
    let path = cache_dir.join(sub);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(FastPathError::Runtime(format!(
                        "cache subdirectory `{}` is not a directory",
                        path.display()
                    )));
                }
                let uid = current_effective_uid().map_err(FastPathError::Runtime)?;
                if meta.uid() != uid || (meta.mode() & 0o022) != 0 {
                    return Err(FastPathError::Runtime(format!(
                        "cache subdirectory `{}` failed safety check",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder
                    .create(&path)
                    .map_err(|err| FastPathError::Runtime(format!("create `{}`: {err}", path.display())))?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .map_err(|err| FastPathError::Runtime(format!("chmod `{}`: {err}", path.display())))?;
            }
            Err(e) => {
                return Err(FastPathError::Runtime(format!(
                    "inspect `{}` failed: {e}",
                    path.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&path)
            .map_err(|e| FastPathError::Runtime(format!("create `{}`: {e}", path.display())))?;
    }
    Ok(path)
}

fn index_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn index_entry_key(runner_id: &str, cache_key: &str) -> String {
    format!("{runner_id}:{cache_key}")
}

fn compute_blake3_tag(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

fn load_index_unlocked(cache_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let index_path = cache_dir.join("index.json");
    match fs::symlink_metadata(&index_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("failed reading index metadata: {e}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("index.json is not a regular file".to_string());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let uid = current_effective_uid()?;
                if meta.uid() != uid || (meta.mode() & 0o022) != 0 {
                    return Err("index.json has unsafe ownership or permissions".to_string());
                }
            }
        }
    }
    let raw = fs::read_to_string(&index_path)
        .map_err(|e| format!("failed reading index.json: {e}"))?;
    serde_json::from_str::<BTreeMap<String, String>>(&raw)
        .map_err(|e| format!("corrupt index.json: {e}"))
}

fn record_index_entry(
    cache_dir: &Path,
    runner_id: &str,
    cache_key: &str,
    digest: String,
) -> Result<(), FastPathError> {
    static INDEX_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    validate_or_create_private_cache_dir(cache_dir).map_err(FastPathError::Runtime)?;
    let _guard = index_lock().lock().expect("index lock");
    let mut map = load_index_unlocked(cache_dir).unwrap_or_default();
    map.insert(index_entry_key(runner_id, cache_key), digest);

    let json = serde_json::to_string_pretty(&map)
        .map_err(|e| FastPathError::Runtime(format!("serialize index.json: {e}")))?;

    let pid = std::process::id();
    let mut tmp_opt = None;
    for _ in 0..64 {
        let seq = INDEX_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = cache_dir.join(format!(".index.json.tmp.{pid}.{seq}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_opt = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(FastPathError::Runtime(format!("create temp index.json: {e}")));
            }
        }
    }
    let (tmp_path, mut tmp_file) = tmp_opt.ok_or_else(|| {
        FastPathError::Runtime("create temp index.json: exhausted temp names".to_string())
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(FastPathError::Runtime(format!("chmod index.json: {e}")));
        }
    }
    if let Err(e) = tmp_file
        .write_all(json.as_bytes())
        .and_then(|()| tmp_file.flush())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(FastPathError::Runtime(format!("write index.json: {e}")));
    }
    drop(tmp_file);
    if let Err(e) = fs::rename(&tmp_path, cache_dir.join("index.json")) {
        let _ = fs::remove_file(&tmp_path);
        return Err(FastPathError::Runtime(format!("persist index.json: {e}")));
    }
    Ok(())
}

fn verify_cached_artifact(
    cache_dir: &Path,
    runner_id: &str,
    cache_key: &str,
    artifact_path: &Path,
    mismatches: &Mutex<Vec<String>>,
) -> bool {
    if validate_or_create_private_cache_dir(cache_dir).is_err() {
        return false;
    }
    let meta = match fs::symlink_metadata(artifact_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(e) => {
            record_mismatch(
                mismatches,
                format!(
                    "failed inspecting cached artifact `{}` for `{cache_key}`: {e}",
                    artifact_path.display()
                ),
            );
            return false;
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        let _ = fs::remove_file(artifact_path);
        record_mismatch(
            mismatches,
            format!(
                "untrusted symlink or non-file at `{}` for `{cache_key}`; removed",
                artifact_path.display()
            ),
        );
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(uid) = current_effective_uid() else {
            return false;
        };
        if meta.uid() != uid || (meta.mode() & 0o022) != 0 {
            let _ = fs::remove_file(artifact_path);
            record_mismatch(
                mismatches,
                format!(
                    "cached artifact `{}` has unsafe ownership/permissions; removed",
                    artifact_path.display()
                ),
            );
            return false;
        }
    }

    let bytes = match fs::read(artifact_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(artifact_path);
            record_mismatch(
                mismatches,
                format!(
                    "failed reading cached artifact `{}` for `{cache_key}`: {e}",
                    artifact_path.display()
                ),
            );
            return false;
        }
    };
    let actual_digest = compute_blake3_tag(&bytes);

    let _guard = index_lock().lock().expect("index lock");
    let index = match load_index_unlocked(cache_dir) {
        Ok(map) => map,
        Err(reason) => {
            let _ = fs::remove_file(artifact_path);
            record_mismatch(
                mismatches,
                format!(
                    "cache index invalid ({reason}) while verifying `{}` (`{cache_key}`); removed artifact",
                    artifact_path.display()
                ),
            );
            return false;
        }
    };

    let key = index_entry_key(runner_id, cache_key);
    match index.get(&key) {
        Some(expected) if *expected == actual_digest => true,
        Some(expected) => {
            let _ = fs::remove_file(artifact_path);
            record_mismatch(
                mismatches,
                format!(
                    "BLAKE3 mismatch for `{cache_key}` at `{}`: expected {expected}, got {actual_digest}; removed and marking uncached",
                    artifact_path.display()
                ),
            );
            false
        }
        None => {
            let _ = fs::remove_file(artifact_path);
            record_mismatch(
                mismatches,
                format!(
                    "unindexed artifact at `{}` for `{cache_key}` ({actual_digest}); removed and marking uncached",
                    artifact_path.display()
                ),
            );
            false
        }
    }
}

fn record_mismatch(mismatches: &Mutex<Vec<String>>, msg: String) {
    eprintln!("tine fastpath integrity warning: {msg}");
    mismatches.lock().expect("mismatches lock").push(msg);
}

// ── OS Sandbox Command Builders (Compiler & Native Helper) ───────────────

#[cfg(target_os = "macos")]
fn macos_compile_sbpl() -> &'static str {
    "(version 1)(allow default)(deny network*)"
}

#[cfg(target_os = "macos")]
fn macos_helper_sbpl() -> &'static str {
    "(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (literal \"/dev/null\"))"
}

#[cfg(target_os = "linux")]
fn linux_prlimit_path() -> Option<&'static Path> {
    static PRLIMIT: OnceLock<Option<PathBuf>> = OnceLock::new();
    PRLIMIT
        .get_or_init(|| {
            for cand in ["/usr/bin/prlimit", "/bin/prlimit"] {
                let p = Path::new(cand);
                if p.is_file() {
                    return Some(p.to_path_buf());
                }
            }
            None
        })
        .as_deref()
}

#[cfg(target_os = "linux")]
fn linux_unshare_works() -> bool {
    static WORKS: OnceLock<bool> = OnceLock::new();
    *WORKS.get_or_init(|| {
        Path::new("/usr/bin/unshare").is_file()
            && Command::new("/usr/bin/unshare")
                .args(["-r", "-n", "true"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
    })
}

fn build_sandboxed_rustc_command() -> Command {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let mut cmd = Command::new("/usr/bin/sandbox-exec");
            cmd.arg("-p").arg(macos_compile_sbpl()).arg("rustc");
            return cmd;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux_unshare_works() {
            let mut cmd = Command::new("/usr/bin/unshare");
            cmd.args(["-r", "-n", "--", "rustc"]);
            return cmd;
        }
    }
    Command::new("rustc")
}

fn build_sandboxed_helper_command(
    bin_path: &Path,
    timeout_ms: u64,
    max_memory_bytes: u64,
) -> Command {
    #[cfg(target_os = "macos")]
    {
        let _ = (timeout_ms, max_memory_bytes);
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let mut cmd = Command::new("/usr/bin/sandbox-exec");
            cmd.arg("-p").arg(macos_helper_sbpl()).arg(bin_path);
            return cmd;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let cpu_secs = timeout_ms.div_ceil(1000).max(1);
        let mem_bytes = max_memory_bytes.max(64 * 1024 * 1024);
        if linux_unshare_works() {
            let mut cmd = Command::new("/usr/bin/unshare");
            cmd.args(["-r", "-n", "--"]);
            if let Some(prlimit) = linux_prlimit_path() {
                cmd.arg(prlimit)
                    .arg(format!("--cpu={cpu_secs}"))
                    .arg(format!("--as={mem_bytes}"))
                    .arg("--nproc=64")
                    .arg("--");
            }
            cmd.arg(bin_path);
            return cmd;
        }
        if let Some(prlimit) = linux_prlimit_path() {
            let mut cmd = Command::new(prlimit);
            cmd.arg(format!("--cpu={cpu_secs}"))
                .arg(format!("--as={mem_bytes}"))
                .arg("--nproc=64")
                .arg("--")
                .arg(bin_path);
            return cmd;
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (timeout_ms, max_memory_bytes);

    Command::new(bin_path)
}

struct HelperProcess {
    child: Child,
    stdin: ChildStdin,
    line_rx: mpsc::Receiver<std::io::Result<Option<String>>>,
    _reader_thread: JoinHandle<()>,
}

impl HelperProcess {
    fn spawn(
        bin_path: &Path,
        timeout_ms: u64,
        max_memory_bytes: u64,
    ) -> Result<Self, FastPathError> {
        let mut cmd = build_sandboxed_helper_command(bin_path, timeout_ms, max_memory_bytes);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                FastPathError::Runtime(format!(
                    "failed to spawn compiled fastpath helper '{}': {e}",
                    bin_path.display()
                ))
            })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            FastPathError::Runtime("compiled fastpath helper missing stdin".into())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            FastPathError::Runtime("compiled fastpath helper missing stdout".into())
        })?;
        let (tx, rx) = mpsc::channel();
        let reader_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Ok(None));
                        break;
                    }
                    Ok(_) => {
                        if tx.send(Ok(Some(line))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            line_rx: rx,
            _reader_thread: reader_thread,
        })
    }

    fn call(
        &mut self,
        args: &[TineJsonValue],
        timeout: Duration,
    ) -> Result<TineJsonValue, FastPathError> {
        let payload = TineJsonValue::Array(args.to_vec());
        let line = tine_std::json::to_string(&payload);
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| {
                FastPathError::Runtime(format!("failed writing to fastpath helper: {e}"))
            })?;

        let resp_line = match self.line_rx.recv_timeout(timeout) {
            Ok(Ok(Some(l))) => l,
            Ok(Ok(None)) => {
                // Check if helper was terminated by SIGXCPU / resource limit on Unix.
                #[cfg(unix)]
                if let Ok(Some(status)) = self.child.try_wait() {
                    use std::os::unix::process::ExitStatusExt;
                    if matches!(status.signal(), Some(24) | Some(9)) {
                        return Err(FastPathError::Limit(LimitKind::Fuel));
                    }
                }
                return Err(FastPathError::Runtime(
                    "compiled fastpath helper exited unexpectedly".into(),
                ));
            }
            Ok(Err(e)) => {
                return Err(FastPathError::Runtime(format!(
                    "failed reading from fastpath helper: {e}"
                )));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(FastPathError::Limit(LimitKind::Fuel));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(FastPathError::Runtime(
                    "compiled fastpath helper exited unexpectedly".into(),
                ));
            }
        };

        let resp = tine_std::json::parse(resp_line.trim()).map_err(|e| {
            FastPathError::Runtime(format!("invalid JSON reply from fastpath helper: {e}"))
        })?;
        if let Some(msg) = resp.get("panic").and_then(|v| v.as_str()) {
            return Err(FastPathError::Panic(msg.to_string()));
        }
        if let Some(msg) = resp.get("runtime").and_then(|v| v.as_str()) {
            return Err(FastPathError::Runtime(msg.to_string()));
        }
        if let Some(ok_val) = resp.get("ok") {
            return Ok(ok_val.clone());
        }
        Err(FastPathError::Runtime(format!(
            "malformed reply from fastpath helper: {}",
            resp_line.trim()
        )))
    }
}

impl Drop for HelperProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Real `rustc --edition 2024 -C overflow-checks=yes` compiler & sandboxed pooled runner
/// (opt-in development fallback when `allow_native_runner` is set).
pub struct RustcFastPathRunner {
    cache_dir: PathBuf,
    timeout_ms: u64,
    max_memory_bytes: u64,
    tine_std_rlib: Mutex<Option<(PathBuf, Vec<PathBuf>)>>,
    specs: RwLock<HashMap<String, CompiledHelperSpec>>,
    workers: Mutex<HashMap<String, HelperProcess>>,
    mismatches: Mutex<Vec<String>>,
    compile_lock: Mutex<()>,
}

impl RustcFastPathRunner {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self::with_limits(
            cache_dir,
            DEFAULT_FASTPATH_TIMEOUT_MS,
            DEFAULT_FASTPATH_MAX_MEMORY_BYTES,
        )
    }

    pub fn with_limits(
        cache_dir: impl Into<PathBuf>,
        timeout_ms: u64,
        max_memory_bytes: u64,
    ) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            timeout_ms: timeout_ms.max(10),
            max_memory_bytes,
            tine_std_rlib: Mutex::new(None),
            specs: RwLock::new(HashMap::new()),
            workers: Mutex::new(HashMap::new()),
            mismatches: Mutex::new(Vec::new()),
            compile_lock: Mutex::new(()),
        }
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn mismatches(&self) -> Vec<String> {
        self.mismatches.lock().expect("mismatches lock").clone()
    }

    fn bin_path_for(&self, cache_key: &str) -> PathBuf {
        let safe = sanitize_key(cache_key);
        #[cfg(windows)]
        let name = format!("{safe}.exe");
        #[cfg(not(windows))]
        let name = safe;
        self.cache_dir.join("bins").join(name)
    }

    fn src_path_for(&self, cache_key: &str) -> PathBuf {
        let safe = sanitize_key(cache_key);
        self.cache_dir.join("src").join(format!("{safe}.rs"))
    }

    fn resolve_tine_std(&self) -> Result<(PathBuf, Vec<PathBuf>), FastPathError> {
        let mut guard = self.tine_std_rlib.lock().expect("tine_std lock");
        if let Some(ref found) = *guard {
            return Ok(found.clone());
        }
        let found = locate_tine_std_native(&self.cache_dir).map_err(FastPathError::Runtime)?;
        *guard = Some(found.clone());
        Ok(found)
    }

    fn effective_timeout(&self, remaining_fuel: u64) -> Duration {
        let ms = if remaining_fuel <= 500_000 {
            self.timeout_ms.min(200)
        } else {
            self.timeout_ms
        };
        Duration::from_millis(ms.max(10))
    }
}

impl CompiledHelperRunner for RustcFastPathRunner {
    fn runner_id(&self) -> &str {
        "rustc-native-v1"
    }

    fn is_cached(&self, cache_key: &str) -> bool {
        let bin_path = self.bin_path_for(cache_key);
        verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            cache_key,
            &bin_path,
            &self.mismatches,
        )
    }

    fn compile_helper(
        &self,
        spec: &CompiledHelperSpec,
    ) -> Result<CompiledArtifact, FastPathError> {
        self.specs
            .write()
            .expect("specs lock")
            .insert(spec.cache_key.clone(), spec.clone());

        let bin_path = self.bin_path_for(&spec.cache_key);
        if verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            &spec.cache_key,
            &bin_path,
            &self.mismatches,
        ) {
            return Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: self.runner_id().to_string(),
                artifact_path: bin_path,
            });
        }

        let _compile_guard = self.compile_lock.lock().expect("compile lock");
        if verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            &spec.cache_key,
            &bin_path,
            &self.mismatches,
        ) {
            return Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: self.runner_id().to_string(),
                artifact_path: bin_path,
            });
        }

        // Drop any stale pooled worker for this key before replacing binary.
        self.workers.lock().expect("workers lock").remove(&spec.cache_key);

        let (rlib_path, dep_dirs) = self.resolve_tine_std()?;
        let _src_dir = ensure_private_subdir(&self.cache_dir, "src")?;
        let _bin_dir = ensure_private_subdir(&self.cache_dir, "bins")?;
        let src_path = self.src_path_for(&spec.cache_key);

        let generated_rs = generate_fastpath_rust_source(spec)?;
        fs::write(&src_path, &generated_rs).map_err(|e| {
            FastPathError::Runtime(format!("failed writing fastpath helper source: {e}"))
        })?;

        let tmp_bin = bin_path.with_extension("tmp");
        let mut cmd = build_sandboxed_rustc_command();
        cmd.arg("--edition")
            .arg("2024")
            .arg("-C")
            .arg("overflow-checks=yes")
            .arg("-O")
            .arg("--extern")
            .arg(format!("tine_std={}", rlib_path.display()));
        for dir in &dep_dirs {
            cmd.arg("-L").arg(format!("dependency={}", dir.display()));
        }
        let output = cmd
            .arg(&src_path)
            .arg("-o")
            .arg(&tmp_bin)
            .output()
            .map_err(|e| FastPathError::Runtime(format!("failed to invoke rustc: {e}")))?;

        if !output.status.success() {
            let _ = fs::remove_file(&tmp_bin);
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(FastPathError::Runtime(format!(
                "rustc failed compiling fastpath helper `{}`: {stderr}",
                spec.fn_name
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o700)).map_err(|e| {
                FastPathError::Runtime(format!("failed setting permissions on binary: {e}"))
            })?;
        }
        let bin_bytes = fs::read(&tmp_bin).map_err(|e| {
            FastPathError::Runtime(format!("failed reading compiled fastpath binary: {e}"))
        })?;
        let digest = compute_blake3_tag(&bin_bytes);

        fs::rename(&tmp_bin, &bin_path).map_err(|e| {
            FastPathError::Runtime(format!("failed installing compiled fastpath binary: {e}"))
        })?;
        record_index_entry(&self.cache_dir, self.runner_id(), &spec.cache_key, digest)?;

        Ok(CompiledArtifact {
            cache_key: spec.cache_key.clone(),
            fn_name: spec.fn_name.clone(),
            runner_id: self.runner_id().to_string(),
            artifact_path: bin_path,
        })
    }

    fn call_compiled(
        &self,
        cache_key: &str,
        args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError> {
        self.call_compiled_with_budget(
            cache_key,
            args,
            u64::MAX,
            self.max_memory_bytes,
        )
        .map(|(v, _)| v)
    }

    fn call_compiled_with_budget(
        &self,
        cache_key: &str,
        args: &[TineJsonValue],
        remaining_fuel: u64,
        remaining_memory_bytes: u64,
    ) -> Result<(TineJsonValue, u64), FastPathError> {
        let bin_path = self.bin_path_for(cache_key);
        if !verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            cache_key,
            &bin_path,
            &self.mismatches,
        ) {
            self.workers.lock().expect("workers lock").remove(cache_key);
            let spec = self.specs.read().expect("specs lock").get(cache_key).cloned();
            if let Some(spec) = spec {
                self.compile_helper(&spec)?;
            } else {
                return Err(FastPathError::Runtime(format!(
                    "compiled fastpath helper `{cache_key}` missing or failed integrity check"
                )));
            }
        }

        let effective_timeout = self.effective_timeout(remaining_fuel);
        let mem_cap = self.max_memory_bytes.min(remaining_memory_bytes);
        let mut workers = self.workers.lock().expect("workers lock");
        if !workers.contains_key(cache_key) {
            let proc = HelperProcess::spawn(&bin_path, self.timeout_ms, mem_cap)?;
            workers.insert(cache_key.to_string(), proc);
        }

        let res = workers
            .get_mut(cache_key)
            .expect("worker inserted")
            .call(args, effective_timeout);
        match res {
            Ok(val) => Ok((val, 1)),
            Err(FastPathError::Panic(p)) => Err(FastPathError::Panic(p)),
            Err(FastPathError::Limit(l)) => {
                workers.remove(cache_key);
                Err(FastPathError::Limit(l))
            }
            Err(FastPathError::Runtime(msg)) => {
                if msg.contains("exited unexpectedly") || msg.contains("failed writing") {
                    workers.remove(cache_key);
                    let mut fresh = HelperProcess::spawn(&bin_path, self.timeout_ms, mem_cap)?;
                    match fresh.call(args, effective_timeout) {
                        Ok(val) => {
                            workers.insert(cache_key.to_string(), fresh);
                            Ok((val, 1))
                        }
                        Err(FastPathError::Limit(l)) => Err(FastPathError::Limit(l)),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(FastPathError::Runtime(msg))
                }
            }
        }
    }
}

/// Wasmtime-backed sandboxed compiled helper runner (`--features wasm-fastpath`, §4.5).
#[cfg(feature = "wasm-fastpath")]
struct WasmStoreData {
    limits: wasmtime::StoreLimits,
    oom_hit: bool,
    panic_msg: Option<String>,
}

#[cfg(feature = "wasm-fastpath")]
impl wasmtime::ResourceLimiter for WasmStoreData {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let allowed = self.limits.memory_growing(current, desired, maximum)?;
        if !allowed {
            self.oom_hit = true;
        }
        Ok(allowed)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.limits.table_growing(current, desired, maximum)
    }
}

#[cfg(feature = "wasm-fastpath")]
pub struct WasmFastPathRunner {
    cache_dir: PathBuf,
    memory_limit_bytes: u64,
    fuel_limit: u64,
    engine: wasmtime::Engine,
    wasm_std: Mutex<Option<(PathBuf, Vec<PathBuf>)>>,
    specs: RwLock<HashMap<String, CompiledHelperSpec>>,
    modules: RwLock<HashMap<String, wasmtime::Module>>,
    mismatches: Mutex<Vec<String>>,
    compile_lock: Mutex<()>,
}

#[cfg(feature = "wasm-fastpath")]
impl WasmFastPathRunner {
    pub fn new(cache_dir: impl Into<PathBuf>, memory_limit_bytes: u64, fuel_limit: u64) -> Self {
        let mut cfg = wasmtime::Config::new();
        cfg.consume_fuel(true);
        let engine = wasmtime::Engine::new(&cfg).expect("valid Wasmtime engine config");
        Self {
            cache_dir: cache_dir.into(),
            memory_limit_bytes,
            fuel_limit,
            engine,
            wasm_std: Mutex::new(None),
            specs: RwLock::new(HashMap::new()),
            modules: RwLock::new(HashMap::new()),
            mismatches: Mutex::new(Vec::new()),
            compile_lock: Mutex::new(()),
        }
    }

    pub fn memory_limit_bytes(&self) -> u64 {
        self.memory_limit_bytes
    }

    pub fn fuel_limit(&self) -> u64 {
        self.fuel_limit
    }

    pub fn mismatches(&self) -> Vec<String> {
        self.mismatches.lock().expect("mismatches lock").clone()
    }

    fn wasm_path_for(&self, cache_key: &str) -> PathBuf {
        self.cache_dir
            .join("wasm")
            .join(format!("{}.wasm", sanitize_key(cache_key)))
    }

    fn src_path_for(&self, cache_key: &str) -> PathBuf {
        self.cache_dir
            .join("src")
            .join(format!("{}_wasm.rs", sanitize_key(cache_key)))
    }

    fn resolve_wasm_std(&self) -> Result<(PathBuf, Vec<PathBuf>), FastPathError> {
        let mut guard = self.wasm_std.lock().expect("wasm_std lock");
        if let Some(ref found) = *guard {
            return Ok(found.clone());
        }
        let found = prebuilt_wasm_tine_std(&self.cache_dir).map_err(FastPathError::Runtime)?;
        *guard = Some(found.clone());
        Ok(found)
    }

    fn load_verified_module(&self, cache_key: &str) -> Result<wasmtime::Module, FastPathError> {
        let wasm_path = self.wasm_path_for(cache_key);
        if !verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            cache_key,
            &wasm_path,
            &self.mismatches,
        ) {
            self.modules.write().expect("modules lock").remove(cache_key);
            let spec = self.specs.read().expect("specs lock").get(cache_key).cloned();
            if let Some(spec) = spec {
                self.compile_helper(&spec)?;
            } else {
                return Err(FastPathError::Runtime(format!(
                    "compiled wasm helper `{cache_key}` missing or failed integrity check"
                )));
            }
        }
        let cached_mod = self.modules.read().expect("modules lock").get(cache_key).cloned();
        if let Some(m) = cached_mod {
            return Ok(m);
        }
        let bytes = fs::read(&wasm_path).map_err(|e| {
            FastPathError::Runtime(format!("failed reading wasm module `{}`: {e}", wasm_path.display()))
        })?;
        let module = wasmtime::Module::from_binary(&self.engine, &bytes).map_err(|e| {
            FastPathError::Runtime(format!("failed loading wasm module: {e}"))
        })?;
        self.modules
            .write()
            .expect("modules lock")
            .insert(cache_key.to_string(), module.clone());
        Ok(module)
    }
}

#[cfg(feature = "wasm-fastpath")]
impl CompiledHelperRunner for WasmFastPathRunner {
    fn runner_id(&self) -> &str {
        "wasm32-wasmtime-v1"
    }

    fn is_cached(&self, cache_key: &str) -> bool {
        let wasm_path = self.wasm_path_for(cache_key);
        verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            cache_key,
            &wasm_path,
            &self.mismatches,
        )
    }

    fn compile_helper(
        &self,
        spec: &CompiledHelperSpec,
    ) -> Result<CompiledArtifact, FastPathError> {
        self.specs
            .write()
            .expect("specs lock")
            .insert(spec.cache_key.clone(), spec.clone());

        let wasm_path = self.wasm_path_for(&spec.cache_key);
        if verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            &spec.cache_key,
            &wasm_path,
            &self.mismatches,
        ) {
            return Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: self.runner_id().to_string(),
                artifact_path: wasm_path,
            });
        }

        let _compile_guard = self.compile_lock.lock().expect("compile lock");
        if verify_cached_artifact(
            &self.cache_dir,
            self.runner_id(),
            &spec.cache_key,
            &wasm_path,
            &self.mismatches,
        ) {
            return Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: self.runner_id().to_string(),
                artifact_path: wasm_path,
            });
        }

        let (rlib_path, dep_dirs) = self.resolve_wasm_std()?;
        let _src_dir = ensure_private_subdir(&self.cache_dir, "src")?;
        let _wasm_dir = ensure_private_subdir(&self.cache_dir, "wasm")?;
        let src_path = self.src_path_for(&spec.cache_key);

        let generated_rs = generate_fastpath_wasm_source(spec)?;
        fs::write(&src_path, &generated_rs).map_err(|e| {
            FastPathError::Runtime(format!("failed writing wasm fastpath helper source: {e}"))
        })?;

        let tmp_wasm = wasm_path.with_extension("wasm.tmp");
        let mut cmd = build_sandboxed_rustc_command();
        cmd.arg("--target")
            .arg("wasm32-unknown-unknown")
            .arg("--crate-type")
            .arg("cdylib")
            .arg("--edition")
            .arg("2024")
            .arg("-C")
            .arg("overflow-checks=yes")
            .arg("-O")
            .arg("--extern")
            .arg(format!("tine_std={}", rlib_path.display()));
        for dir in &dep_dirs {
            cmd.arg("-L").arg(format!("dependency={}", dir.display()));
        }
        let output = cmd
            .arg(&src_path)
            .arg("-o")
            .arg(&tmp_wasm)
            .output()
            .map_err(|e| FastPathError::Runtime(format!("failed to invoke rustc: {e}")))?;

        if !output.status.success() {
            let _ = fs::remove_file(&tmp_wasm);
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(FastPathError::Runtime(format!(
                "rustc wasm32 compilation failed for `{}`: {stderr}",
                spec.fn_name
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_wasm, fs::Permissions::from_mode(0o600)).map_err(|e| {
                FastPathError::Runtime(format!("failed setting permissions on wasm module: {e}"))
            })?;
        }
        let wasm_bytes = fs::read(&tmp_wasm).map_err(|e| {
            FastPathError::Runtime(format!("failed reading compiled wasm module: {e}"))
        })?;
        let digest = compute_blake3_tag(&wasm_bytes);
        let loaded_mod = wasmtime::Module::from_binary(&self.engine, &wasm_bytes).map_err(|e| {
            let _ = fs::remove_file(&tmp_wasm);
            FastPathError::Runtime(format!("wasmtime failed validating wasm module: {e}"))
        })?;

        fs::rename(&tmp_wasm, &wasm_path).map_err(|e| {
            FastPathError::Runtime(format!("failed installing compiled wasm module: {e}"))
        })?;
        record_index_entry(&self.cache_dir, self.runner_id(), &spec.cache_key, digest)?;
        self.modules
            .write()
            .expect("modules lock")
            .insert(spec.cache_key.clone(), loaded_mod);

        Ok(CompiledArtifact {
            cache_key: spec.cache_key.clone(),
            fn_name: spec.fn_name.clone(),
            runner_id: self.runner_id().to_string(),
            artifact_path: wasm_path,
        })
    }

    fn call_compiled(
        &self,
        cache_key: &str,
        args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError> {
        self.call_compiled_with_budget(
            cache_key,
            args,
            self.fuel_limit,
            self.memory_limit_bytes,
        )
        .map(|(v, _)| v)
    }

    fn call_compiled_with_budget(
        &self,
        cache_key: &str,
        args: &[TineJsonValue],
        remaining_fuel: u64,
        remaining_memory_bytes: u64,
    ) -> Result<(TineJsonValue, u64), FastPathError> {
        let module = self.load_verified_module(cache_key)?;

        let fuel_budget = remaining_fuel.min(self.fuel_limit).max(1);
        let mem_budget = usize::try_from(self.memory_limit_bytes.min(remaining_memory_bytes))
            .unwrap_or(usize::MAX);
        let limits = wasmtime::StoreLimitsBuilder::new()
            .memory_size(mem_budget)
            .build();

        let mut store = wasmtime::Store::new(
            &self.engine,
            WasmStoreData {
                limits,
                oom_hit: false,
                panic_msg: None,
            },
        );
        store.limiter(|data| data);
        store
            .set_fuel(fuel_budget)
            .map_err(|e| FastPathError::Runtime(format!("wasmtime set_fuel: {e}")))?;

        let mut linker = wasmtime::Linker::new(&self.engine);
        linker
            .func_wrap(
                "env",
                "tine_record_panic",
                |mut caller: wasmtime::Caller<'_, WasmStoreData>, ptr: i32, len: i32| {
                    if let Some(wasmtime::Extern::Memory(mem)) = caller.get_export("memory")
                        && let (Ok(uptr), Ok(ulen)) = (usize::try_from(ptr), usize::try_from(len))
                    {
                        let mut buf = vec![0u8; ulen];
                        if mem.read(&caller, uptr, &mut buf).is_ok()
                            && let Ok(msg) = String::from_utf8(buf)
                        {
                            caller.data_mut().panic_msg = Some(msg);
                        }
                    }
                },
            )
            .map_err(|e| FastPathError::Runtime(format!("wasmtime linker func_wrap: {e}")))?;

        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| {
                if store.data().oom_hit {
                    FastPathError::Limit(LimitKind::Memory)
                } else if matches!(e.downcast_ref::<wasmtime::Trap>(), Some(wasmtime::Trap::OutOfFuel)) {
                    FastPathError::Limit(LimitKind::Fuel)
                } else {
                    FastPathError::Runtime(format!("wasmtime instantiate failed: {e}"))
                }
            })?;

        let memory = instance.get_memory(&mut store, "memory").ok_or_else(|| {
            FastPathError::Runtime("wasm module missing `memory` export".into())
        })?;
        let tine_alloc = instance
            .get_typed_func::<i32, i32>(&mut store, "tine_alloc")
            .map_err(|e| FastPathError::Runtime(format!("missing `tine_alloc`: {e}")))?;
        let tine_invoke = instance
            .get_typed_func::<(i32, i32), i64>(&mut store, "tine_invoke")
            .map_err(|e| FastPathError::Runtime(format!("missing `tine_invoke`: {e}")))?;

        let payload = tine_std::json::to_string(&TineJsonValue::Array(args.to_vec()));
        let input_bytes = payload.as_bytes();
        let in_len_i32 = i32::try_from(input_bytes.len()).map_err(|_| {
            FastPathError::Limit(LimitKind::Memory)
        })?;

        let map_call_err = |store: &wasmtime::Store<WasmStoreData>, e: wasmtime::Error| -> FastPathError {
            if let Some(msg) = store.data().panic_msg.clone() {
                return FastPathError::Panic(msg);
            }
            if store.data().oom_hit {
                return FastPathError::Limit(LimitKind::Memory);
            }
            if matches!(e.downcast_ref::<wasmtime::Trap>(), Some(wasmtime::Trap::OutOfFuel)) {
                return FastPathError::Limit(LimitKind::Fuel);
            }
            FastPathError::Runtime(format!("wasm execution trapped: {e}"))
        };

        let in_ptr = tine_alloc
            .call(&mut store, in_len_i32)
            .map_err(|e| map_call_err(&store, e))?;
        let in_ptr_usize = usize::try_from(in_ptr).map_err(|_| {
            FastPathError::Runtime("negative pointer from wasm tine_alloc".into())
        })?;
        memory
            .write(&mut store, in_ptr_usize, input_bytes)
            .map_err(|e| FastPathError::Runtime(format!("wasm memory write failed: {e}")))?;

        let packed = tine_invoke
            .call(&mut store, (in_ptr, in_len_i32))
            .map_err(|e| map_call_err(&store, e))?;

        let rem_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = fuel_budget.saturating_sub(rem_fuel);

        let packed_u64 = packed as u64;
        let out_ptr = ((packed_u64 >> 32) & 0xffff_ffff) as usize;
        let out_len = (packed_u64 & 0xffff_ffff) as usize;
        let mut out_bytes = vec![0u8; out_len];
        memory
            .read(&store, out_ptr, &mut out_bytes)
            .map_err(|e| FastPathError::Runtime(format!("wasm memory read failed: {e}")))?;
        let resp_str = String::from_utf8(out_bytes).map_err(|e| {
            FastPathError::Runtime(format!("non-UTF-8 reply from wasm helper: {e}"))
        })?;
        let resp = tine_std::json::parse(resp_str.trim()).map_err(|e| {
            FastPathError::Runtime(format!("invalid JSON reply from wasm helper: {e}"))
        })?;

        if let Some(msg) = resp.get("panic").and_then(|v| v.as_str()) {
            return Err(FastPathError::Panic(msg.to_string()));
        }
        if let Some(msg) = resp.get("runtime").and_then(|v| v.as_str()) {
            return Err(FastPathError::Runtime(msg.to_string()));
        }
        if let Some(ok_val) = resp.get("ok") {
            return Ok((ok_val.clone(), fuel_consumed));
        }
        Err(FastPathError::Runtime(format!(
            "malformed reply from wasm helper: {resp_str}"
        )))
    }
}

fn sanitize_key(key: &str) -> String {
    key.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

fn prebuild_tine_std_for_target(
    target: Option<&str>,
    target_dir: &Path,
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let manifest_root = option_env!("CARGO_MANIFEST_DIR")
        .and_then(|m| Path::new(m).parent())
        .filter(|ws| ws.join("tine_std").join("Cargo.toml").is_file())
        .ok_or_else(|| {
            "could not locate tine workspace root to prebuild tine_std".to_string()
        })?;

    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(manifest_root).args([
        "build",
        "-p",
        "tine_std",
        "--no-default-features",
        "--message-format=json",
    ]);
    if let Some(t) = target {
        cmd.arg("--target").arg(t);
    }
    cmd.arg("--target-dir").arg(target_dir);

    let output = cmd
        .output()
        .map_err(|e| format!("failed invoking cargo for tine_std: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cargo build tine_std failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut rlib_path: Option<PathBuf> = None;
    let mut dep_dirs_set = BTreeSet::new();
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val["reason"].as_str() != Some("compiler-artifact") {
            continue;
        }
        let is_tine_std = val["target"]["name"].as_str() == Some("tine_std");
        if let Some(files) = val["filenames"].as_array() {
            for f in files {
                let Some(s) = f.as_str() else {
                    continue;
                };
                if s.ends_with(".rlib")
                    || s.ends_with(".rmeta")
                    || s.ends_with(".so")
                    || s.ends_with(".dylib")
                    || s.ends_with(".dll")
                {
                    let p = PathBuf::from(s);
                    if let Some(parent) = p.parent() {
                        dep_dirs_set.insert(parent.to_path_buf());
                    }
                    if is_tine_std && s.ends_with(".rlib") {
                        rlib_path = Some(p);
                    }
                }
            }
        }
    }

    let rlib = rlib_path.ok_or_else(|| {
        "cargo build succeeded but did not emit a .rlib for tine_std".to_string()
    })?;
    let dep_dirs: Vec<PathBuf> = dep_dirs_set.into_iter().collect();
    if dep_dirs.is_empty() {
        return Err("cargo build did not emit any dependency dirs".to_string());
    }
    Ok((rlib, dep_dirs))
}

fn std_target_dir(cache_dir: &Path, ws_subdir: &str, cache_subdir: &str) -> PathBuf {
    option_env!("CARGO_MANIFEST_DIR")
        .and_then(|m| Path::new(m).parent())
        .filter(|ws| ws.join("tine_std").join("Cargo.toml").is_file())
        .map(|ws| ws.join("target").join(ws_subdir))
        .unwrap_or_else(|| cache_dir.join(cache_subdir))
}

fn locate_tine_std_native(cache_dir: &Path) -> Result<(PathBuf, Vec<PathBuf>), String> {
    static NATIVE_STD: OnceLock<Result<(PathBuf, Vec<PathBuf>), String>> = OnceLock::new();
    NATIVE_STD
        .get_or_init(|| {
            let target_dir = std_target_dir(cache_dir, "fastpath-native-std", "std-native");
            prebuild_tine_std_for_target(None, &target_dir)
        })
        .clone()
}

#[cfg(feature = "wasm-fastpath")]
fn prebuilt_wasm_tine_std(cache_dir: &Path) -> Result<(PathBuf, Vec<PathBuf>), String> {
    static WASM_STD: OnceLock<Result<(PathBuf, Vec<PathBuf>), String>> = OnceLock::new();
    WASM_STD
        .get_or_init(|| {
            let target_dir = std_target_dir(cache_dir, "fastpath-wasm-std", "std-wasm");
            prebuild_tine_std_for_target(Some("wasm32-unknown-unknown"), &target_dir)
        })
        .clone()
}

// ── Rust Source Generation for Compiled Pure Helpers ─────────────────────

fn generate_fastpath_rt_module(spec: &CompiledHelperSpec) -> Result<String, FastPathError> {
    let mut out = String::new();
    out.push_str(
        "#![allow(dead_code, unused_imports, unused_variables, unused_mut, non_snake_case, unreachable_code, clippy::all)]\n",
    );

    if !spec.bundle.lib_sources.is_empty() {
        out.push_str("pub mod lib {\n");
        for (mod_name, mod_src) in &spec.bundle.lib_sources {
            let rewritten = rewrite_lib_source_for_rustc(mod_src);
            let _ = writeln!(out, "pub mod {mod_name} {{\n{rewritten}\n}}");
        }
        out.push_str("}\n");
    }

    let cleaned_main = prepare_main_source_for_rustc(&spec.bundle.main_source);
    out.push_str(&cleaned_main);
    out.push('\n');

    // Build JSON <-> Rust codecs for `param_tys` and `ret_ty` inside `mod __tine_fp_rt`.
    let mut codecs = CodecEmitter::new(&spec.module);
    let mut param_ids = Vec::with_capacity(spec.param_tys.len());
    for pty in &spec.param_tys {
        param_ids.push(codecs.ensure_ty(pty)?);
    }
    let ret_id = codecs.ensure_ty(&spec.ret_ty)?;
    let codec_fns = codecs.emit_all()?;

    let callable_path = format_callable_fn_path(&spec.fn_name);
    let mut call_args = Vec::with_capacity(param_ids.len());

    out.push_str("mod __tine_fp_rt {\n");
    out.push_str("    #[allow(unused_imports)]\n");
    out.push_str("    use super::*;\n\n");
    out.push_str(&codec_fns);
    out.push_str("    pub fn invoke(input: &::tine_std::json::Value) -> ::std::result::Result<::tine_std::json::Value, String> {\n");
    out.push_str("        let arr = input.as_array().ok_or_else(|| \"expected JSON array of args\".to_string())?;\n");
    let _ = writeln!(
        out,
        "        if arr.len() != {} {{ return Err(format!(\"expected {} args, got {{}}\", arr.len())); }}",
        param_ids.len(),
        param_ids.len()
    );
    for (idx, cid) in param_ids.iter().enumerate() {
        let _ = writeln!(
            out,
            "        let arg_{idx} = __from_json_{cid}(&arr[{idx}])?;"
        );
        call_args.push(format!("arg_{idx}"));
    }
    let _ = writeln!(
        out,
        "        let res = {callable_path}({});",
        call_args.join(", ")
    );
    let _ = writeln!(out, "        Ok(__to_json_{ret_id}(&res))");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    Ok(out)
}

fn generate_fastpath_rust_source(spec: &CompiledHelperSpec) -> Result<String, FastPathError> {
    let mut out = generate_fastpath_rt_module(spec)?;
    out.push_str(
        r#"fn main() {
    use ::std::io::{BufRead, Write};
    let panic_msg = ::std::sync::Arc::new(::std::sync::Mutex::new(::std::option::Option::<String>::None));
    let hook_msg = ::std::sync::Arc::clone(&panic_msg);
    ::std::panic::set_hook(::std::boxed::Box::new(move |info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "explicit panic".to_string()
        };
        if let Ok(mut guard) = hook_msg.lock() {
            *guard = Some(msg);
        }
    }));
    let stdin = ::std::io::stdin();
    let mut stdout = ::std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut g) = panic_msg.lock() {
            *g = None;
        }
        let input = match ::tine_std::json::parse(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let mut obj = ::tine_std::collections::BTreeMap::new();
                obj.insert("runtime".to_string(), ::tine_std::json::Value::String(e.to_string()));
                let s = ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj));
                let _ = stdout.write_all(s.as_bytes());
                let _ = stdout.write_all(b"\n");
                let _ = stdout.flush();
                continue;
            }
        };
        let res = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
            __tine_fp_rt::invoke(&input)
        }));
        match res {
            Ok(Ok(val)) => {
                let mut obj = ::tine_std::collections::BTreeMap::new();
                obj.insert("ok".to_string(), val);
                let s = ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj));
                let _ = stdout.write_all(s.as_bytes());
                let _ = stdout.write_all(b"\n");
            }
            Ok(Err(rt_err)) => {
                let mut obj = ::tine_std::collections::BTreeMap::new();
                obj.insert("runtime".to_string(), ::tine_std::json::Value::String(rt_err));
                let s = ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj));
                let _ = stdout.write_all(s.as_bytes());
                let _ = stdout.write_all(b"\n");
            }
            Err(_) => {
                let msg = panic_msg
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
                    .unwrap_or_else(|| "panic".to_string());
                let mut obj = ::tine_std::collections::BTreeMap::new();
                obj.insert("panic".to_string(), ::tine_std::json::Value::String(msg));
                let s = ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj));
                let _ = stdout.write_all(s.as_bytes());
                let _ = stdout.write_all(b"\n");
            }
        }
        let _ = stdout.flush();
    }
}
"#,
    );

    Ok(out)
}

#[cfg(feature = "wasm-fastpath")]
fn generate_fastpath_wasm_source(spec: &CompiledHelperSpec) -> Result<String, FastPathError> {
    let mut out = generate_fastpath_rt_module(spec)?;
    out.push_str(
        r#"#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn tine_record_panic(ptr: i32, len: i32);
}

#[unsafe(no_mangle)]
pub extern "C" fn tine_alloc(len: i32) -> i32 {
    if len <= 0 {
        return 0;
    }
    let mut buf = ::std::vec![0u8; len as usize];
    let ptr = buf.as_mut_ptr();
    ::std::mem::forget(buf);
    ptr as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn tine_invoke(ptr: i32, len: i32) -> i64 {
    ::std::panic::set_hook(::std::boxed::Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "explicit panic".to_string()
        };
        let bytes = msg.as_bytes();
        unsafe { tine_record_panic(bytes.as_ptr() as i32, bytes.len() as i32) };
    }));
    let input_bytes = if len <= 0 {
        &[][..]
    } else {
        unsafe { ::std::slice::from_raw_parts(ptr as *const u8, len as usize) }
    };
    let reply = match ::std::str::from_utf8(input_bytes) {
        Err(e) => {
            let mut obj = ::tine_std::collections::BTreeMap::new();
            obj.insert("runtime".to_string(), ::tine_std::json::Value::String(e.to_string()));
            ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj))
        }
        Ok(s) => match ::tine_std::json::parse(s) {
            Err(e) => {
                let mut obj = ::tine_std::collections::BTreeMap::new();
                obj.insert("runtime".to_string(), ::tine_std::json::Value::String(e.to_string()));
                ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj))
            }
            Ok(val) => match __tine_fp_rt::invoke(&val) {
                Ok(out_v) => {
                    let mut obj = ::tine_std::collections::BTreeMap::new();
                    obj.insert("ok".to_string(), out_v);
                    ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj))
                }
                Err(rt_err) => {
                    let mut obj = ::tine_std::collections::BTreeMap::new();
                    obj.insert("runtime".to_string(), ::tine_std::json::Value::String(rt_err));
                    ::tine_std::json::to_string(&::tine_std::json::Value::Object(obj))
                }
            },
        },
    };
    let mut out_bytes = reply.into_bytes();
    let out_ptr = out_bytes.as_mut_ptr() as u32 as u64;
    let out_len = out_bytes.len() as u32 as u64;
    ::std::mem::forget(out_bytes);
    ((out_ptr << 32) | out_len) as i64
}
"#,
    );
    Ok(out)
}

fn prepare_main_source_for_rustc(src: &str) -> String {
    let parsed = tine_syntax::parse(src);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for item in &parsed.program.items {
        if let Item::Fn(f) = item
            && f.name == "main"
        {
            edits.push((
                f.name_span.start as usize,
                f.name_span.end as usize,
                "__tine_user_main".to_string(),
            ));
        }
    }
    apply_span_edits(src, edits)
}

fn rewrite_lib_source_for_rustc(src: &str) -> String {
    // Inside `pub mod lib { pub mod <name> { ... } }`, rewrite `use lib::` -> `use crate::lib::`.
    let parsed = tine_syntax::parse(src);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    collect_lib_use_edits(&parsed.program.items, src, &mut edits);
    apply_span_edits(src, edits)
}

fn collect_lib_use_edits(items: &[Item], src: &str, edits: &mut Vec<(usize, usize, String)>) {
    for item in items {
        match item {
            Item::Use(u) => {
                let slice = u.span.slice(src);
                if let Some(rel) = slice.find("lib::") {
                    let abs = u.span.start as usize + rel;
                    edits.push((abs, abs + 3, "crate::lib".to_string()));
                }
            }
            Item::Mod(ModDef {
                items: Some(sub), ..
            }) => collect_lib_use_edits(sub, src, edits),
            _ => {}
        }
    }
}

fn apply_span_edits(src: &str, mut edits: Vec<(usize, usize, String)>) -> String {
    if edits.is_empty() {
        return src.to_string();
    }
    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut out = src.to_string();
    for (start, end, repl) in edits {
        if start <= end && end <= out.len() {
            out.replace_range(start..end, &repl);
        }
    }
    out
}

fn format_callable_fn_path(fn_name: &str) -> String {
    let base = if let Some(rest) = fn_name.strip_prefix("lib::") {
        format!("crate::lib::{rest}")
    } else {
        format!("super::{fn_name}")
    };
    insert_turbofish(&base)
}

fn insert_turbofish(path: &str) -> String {
    // Convert `foo<i64>` or `Pair<i64>::sum` into turbofish `foo::<i64>` / `Pair::<i64>::sum`.
    let mut out = String::with_capacity(path.len() + 4);
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let has_colon_colon = out.ends_with("::");
            if !has_colon_colon {
                out.push_str("::");
            }
            out.push('<');
            // Skip nested angle brackets until matching '>'
            let mut depth = 1usize;
            i += 1;
            while i < bytes.len() && depth > 0 {
                let c = bytes[i] as char;
                if c == '<' {
                    depth += 1;
                } else if c == '>' {
                    depth -= 1;
                }
                out.push(c);
                i += 1;
            }
        } else {
            let ch = path[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

struct CodecEmitter<'a> {
    module: &'a BcModule,
    ids: BTreeMap<CheckedTy, usize>,
    order: Vec<CheckedTy>,
}

impl<'a> CodecEmitter<'a> {
    fn new(module: &'a BcModule) -> Self {
        Self {
            module,
            ids: BTreeMap::new(),
            order: Vec::new(),
        }
    }

    fn ensure_ty(&mut self, ty: &CheckedTy) -> Result<usize, FastPathError> {
        if let Some(&id) = self.ids.get(ty) {
            return Ok(id);
        }
        let id = self.order.len();
        self.ids.insert(ty.clone(), id);
        self.order.push(ty.clone());

        match ty {
            CheckedTy::Box(inner)
            | CheckedTy::Option(inner)
            | CheckedTy::Vec(inner)
            | CheckedTy::Array { elem: inner, .. }
            | CheckedTy::BTreeSet(inner)
            | CheckedTy::HashSet(inner) => {
                self.ensure_ty(inner)?;
            }
            CheckedTy::Result { ok, err } => {
                self.ensure_ty(ok)?;
                self.ensure_ty(err)?;
            }
            CheckedTy::Tuple(elems) => {
                for e in elems {
                    self.ensure_ty(e)?;
                }
            }
            CheckedTy::BTreeMap { key, val } | CheckedTy::HashMap { key, val } => {
                self.ensure_ty(key)?;
                self.ensure_ty(val)?;
            }
            CheckedTy::Struct(sid) => {
                let desc = self.module.structs.get(sid.0).ok_or_else(|| {
                    FastPathError::Runtime(format!("unknown struct id {} in fastpath", sid.0))
                })?;
                for ft in &desc.field_tys {
                    self.ensure_ty(ft)?;
                }
            }
            CheckedTy::Enum(eid) => {
                let desc = self.module.enums.get(eid.0).ok_or_else(|| {
                    FastPathError::Runtime(format!("unknown enum id {} in fastpath", eid.0))
                })?;
                for v in &desc.variants {
                    for ft in &v.field_tys {
                        self.ensure_ty(ft)?;
                    }
                }
            }
            CheckedTy::DiffLine => {
                self.ensure_ty(&CheckedTy::DiffTag)?;
            }
            CheckedTy::Captures => {
                self.ensure_ty(&CheckedTy::RegexMatch)?;
            }
            CheckedTy::Cap(CapTyKind::Task) => {
                self.ensure_ty(&CheckedTy::Cap(CapTyKind::Grant))?;
            }
            CheckedTy::Cap(CapTyKind::Verdicts) => {
                self.ensure_ty(&CheckedTy::Cap(CapTyKind::Verdict))?;
            }
            CheckedTy::Cap(CapTyKind::CommitReq) => {
                self.ensure_ty(&CheckedTy::Cap(CapTyKind::VcEdit))?;
            }
            _ => {}
        }
        Ok(id)
    }

    fn rust_ty_str(&self, ty: &CheckedTy) -> Result<String, FastPathError> {
        Ok(match ty {
            CheckedTy::Unit => "()".to_string(),
            CheckedTy::Bool => "bool".to_string(),
            CheckedTy::Char => "char".to_string(),
            CheckedTy::I8 => "i8".to_string(),
            CheckedTy::I16 => "i16".to_string(),
            CheckedTy::I32 => "i32".to_string(),
            CheckedTy::I64 => "i64".to_string(),
            CheckedTy::I128 => "i128".to_string(),
            CheckedTy::Isize => "isize".to_string(),
            CheckedTy::U8 => "u8".to_string(),
            CheckedTy::U16 => "u16".to_string(),
            CheckedTy::U32 => "u32".to_string(),
            CheckedTy::U64 => "u64".to_string(),
            CheckedTy::U128 => "u128".to_string(),
            CheckedTy::Usize => "usize".to_string(),
            CheckedTy::F32 => "f32".to_string(),
            CheckedTy::F64 => "f64".to_string(),
            CheckedTy::String => "String".to_string(),
            CheckedTy::Ordering => "::std::cmp::Ordering".to_string(),
            CheckedTy::DiffTag => "::tine_std::diff::DiffTag".to_string(),
            CheckedTy::DiffLine => "::tine_std::diff::DiffLine".to_string(),
            CheckedTy::RegexMatch => "::tine_std::regex::Match".to_string(),
            CheckedTy::Captures => "::tine_std::regex::Captures".to_string(),
            CheckedTy::TineError => "::tine_std::error::TineError".to_string(),
            CheckedTy::JsonValue => "::tine_std::json::Value".to_string(),
            CheckedTy::Box(inner) => format!("::std::boxed::Box<{}>", self.rust_ty_str(inner)?),
            CheckedTy::Option(inner) => format!("::std::option::Option<{}>", self.rust_ty_str(inner)?),
            CheckedTy::Result { ok, err } => format!(
                "::std::result::Result<{}, {}>",
                self.rust_ty_str(ok)?,
                self.rust_ty_str(err)?
            ),
            CheckedTy::Vec(inner) => format!("::std::vec::Vec<{}>", self.rust_ty_str(inner)?),
            CheckedTy::Array { elem, len } => format!("[{}; {len}]", self.rust_ty_str(elem)?),
            CheckedTy::Tuple(elems) => {
                if elems.is_empty() {
                    "()".to_string()
                } else if elems.len() == 1 {
                    format!("({},)", self.rust_ty_str(&elems[0])?)
                } else {
                    let parts: Result<Vec<_>, _> =
                        elems.iter().map(|e| self.rust_ty_str(e)).collect();
                    format!("({})", parts?.join(", "))
                }
            }
            CheckedTy::BTreeSet(inner) => {
                format!("::tine_std::collections::BTreeSet<{}>", self.rust_ty_str(inner)?)
            }
            CheckedTy::HashSet(inner) => {
                format!("::tine_std::collections::HashSet<{}>", self.rust_ty_str(inner)?)
            }
            CheckedTy::BTreeMap { key, val } => format!(
                "::tine_std::collections::BTreeMap<{}, {}>",
                self.rust_ty_str(key)?,
                self.rust_ty_str(val)?
            ),
            CheckedTy::HashMap { key, val } => format!(
                "::tine_std::collections::HashMap<{}, {}>",
                self.rust_ty_str(key)?,
                self.rust_ty_str(val)?
            ),
            CheckedTy::Struct(sid) => {
                let desc = &self.module.structs[sid.0];
                format_type_path(&desc.name)
            }
            CheckedTy::Enum(eid) => {
                let desc = &self.module.enums[eid.0];
                format_type_path(&desc.name)
            }
            CheckedTy::Cap(kind) if !kind.is_capability_handle() => {
                format!("::tine_std::cx::{}", kind.as_str())
            }
            other => {
                return Err(FastPathError::Runtime(format!(
                    "unsupported fastpath type {other:?}"
                )));
            }
        })
    }

    fn emit_all(&self) -> Result<String, FastPathError> {
        let mut out = String::new();
        for (id, ty) in self.order.iter().enumerate() {
            let rty = self.rust_ty_str(ty)?;
            self.emit_to_json(&mut out, id, ty, &rty)?;
            self.emit_from_json(&mut out, id, ty, &rty)?;
        }
        Ok(out)
    }

    fn emit_to_json(
        &self,
        out: &mut String,
        id: usize,
        ty: &CheckedTy,
        rty: &str,
    ) -> Result<(), FastPathError> {
        let _ = writeln!(
            out,
            "    fn __to_json_{id}(val: &{rty}) -> ::tine_std::json::Value {{"
        );
        match ty {
            CheckedTy::Unit => out.push_str("        ::tine_std::json::Value::Null\n"),
            CheckedTy::Bool => out.push_str("        ::tine_std::json::Value::Bool(*val)\n"),
            CheckedTy::Char => {
                out.push_str("        ::tine_std::json::Value::String(val.to_string())\n")
            }
            CheckedTy::I8
            | CheckedTy::I16
            | CheckedTy::I32
            | CheckedTy::U8
            | CheckedTy::U16
            | CheckedTy::U32 => {
                out.push_str("        ::tine_std::json::Value::Int(*val as i64)\n")
            }
            CheckedTy::I64 => out.push_str("        ::tine_std::json::Value::Int(*val)\n"),
            CheckedTy::Isize => {
                out.push_str("        ::tine_std::json::Value::Int(*val as i64)\n")
            }
            CheckedTy::I128 => out.push_str(
                "        if let Ok(i) = i64::try_from(*val) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.to_string()) }\n",
            ),
            CheckedTy::U64 | CheckedTy::Usize => out.push_str(
                "        if let Ok(i) = i64::try_from(*val) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.to_string()) }\n",
            ),
            CheckedTy::U128 => out.push_str(
                "        if let Ok(i) = i64::try_from(*val) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.to_string()) }\n",
            ),
            CheckedTy::F32 => out.push_str("        ::tine_std::json::Value::Float(*val as f64)\n"),
            CheckedTy::F64 => out.push_str("        ::tine_std::json::Value::Float(*val)\n"),
            CheckedTy::String => {
                out.push_str("        ::tine_std::json::Value::String(val.clone())\n")
            }
            CheckedTy::JsonValue => out.push_str("        val.clone()\n"),
            CheckedTy::Ordering => out.push_str(
                "        ::tine_std::json::Value::String(match val { ::std::cmp::Ordering::Less => \"Less\", ::std::cmp::Ordering::Equal => \"Equal\", ::std::cmp::Ordering::Greater => \"Greater\" }.to_string())\n",
            ),
            CheckedTy::DiffTag => out.push_str(
                "        ::tine_std::json::Value::String(match val { ::tine_std::diff::DiffTag::Equal => \"Equal\", ::tine_std::diff::DiffTag::Delete => \"Delete\", ::tine_std::diff::DiffTag::Insert => \"Insert\" }.to_string())\n",
            ),
            CheckedTy::DiffLine => {
                let tag_id = self.ids[&CheckedTy::DiffTag];
                let _ = writeln!(
                    out,
                    "        let mut m = ::tine_std::collections::BTreeMap::new();\n        m.insert(\"tag\".to_string(), __to_json_{tag_id}(&val.tag));\n        m.insert(\"value\".to_string(), ::tine_std::json::Value::String(val.value.clone()));\n        ::tine_std::json::Value::Object(m)"
                );
            }
            CheckedTy::RegexMatch => out.push_str(
                "        let mut m = ::tine_std::collections::BTreeMap::new();\n        m.insert(\"start\".to_string(), ::tine_std::json::Value::Int(val.start as i64));\n        m.insert(\"end\".to_string(), ::tine_std::json::Value::Int(val.end as i64));\n        m.insert(\"text\".to_string(), ::tine_std::json::Value::String(val.text.clone()));\n        ::tine_std::json::Value::Object(m)\n",
            ),
            CheckedTy::Captures => {
                let m_id = self.ids[&CheckedTy::RegexMatch];
                let _ = writeln!(
                    out,
                    "        let mut arr = ::std::vec::Vec::with_capacity(val.len());\n        for i in 0..val.len() {{\n            match val.get(i) {{\n                None => arr.push(::tine_std::json::Value::Null),\n                Some(m) => arr.push(__to_json_{m_id}(m)),\n            }}\n        }}\n        ::tine_std::json::Value::Array(arr)"
                );
            }
            CheckedTy::TineError => out.push_str(
                r#"        let (variant, msg) = match val {
            ::tine_std::error::TineError::Io(m) => ("Io", m),
            ::tine_std::error::TineError::PermissionDenied(m) => ("PermissionDenied", m),
            ::tine_std::error::TineError::NotFound(m) => ("NotFound", m),
            ::tine_std::error::TineError::InvalidInput(m) => ("InvalidInput", m),
            ::tine_std::error::TineError::Json(m) => ("Json", m),
            ::tine_std::error::TineError::Regex(m) => ("Regex", m),
            ::tine_std::error::TineError::Csv(m) => ("Csv", m),
            ::tine_std::error::TineError::Patch(m) => ("Patch", m),
            ::tine_std::error::TineError::Host(m) => ("Host", m),
            ::tine_std::error::TineError::Limit(m) => ("Limit", m),
            ::tine_std::error::TineError::Conflict(m) => ("Conflict", m),
            ::tine_std::error::TineError::Rejected(m) => ("Rejected", m),
            ::tine_std::error::TineError::TooLarge(m) => ("TooLarge", m),
            ::tine_std::error::TineError::Unavailable(m) => ("Unavailable", m),
            ::tine_std::error::TineError::Other(m) => ("Other", m),
            ::tine_std::error::TineError::Custom(m) => ("Custom", m),
        };
        let mut obj = ::tine_std::collections::BTreeMap::new();
        obj.insert("variant".to_string(), ::tine_std::json::Value::String(variant.to_string()));
        obj.insert("message".to_string(), ::tine_std::json::Value::String(msg.clone()));
        ::tine_std::json::Value::Object(obj)
"#,
            ),
            CheckedTy::Box(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(out, "        __to_json_{iid}(val.as_ref())");
            }
            CheckedTy::Option(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(
                    out,
                    "        match val {{ None => ::tine_std::json::Value::Null, Some(x) => __to_json_{iid}(x) }}"
                );
            }
            CheckedTy::Result { ok, err } => {
                let oid = self.ids[ok];
                let eid = self.ids[err];
                let _ = writeln!(
                    out,
                    "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        match val {{ Ok(v) => {{ obj.insert(\"Ok\".to_string(), __to_json_{oid}(v)); }} Err(e) => {{ obj.insert(\"Err\".to_string(), __to_json_{eid}(e)); }} }}\n        ::tine_std::json::Value::Object(obj)"
                );
            }
            CheckedTy::Vec(inner)
            | CheckedTy::Array { elem: inner, .. }
            | CheckedTy::BTreeSet(inner)
            | CheckedTy::HashSet(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(
                    out,
                    "        ::tine_std::json::Value::Array(val.iter().map(|x| __to_json_{iid}(x)).collect())"
                );
            }
            CheckedTy::Tuple(elems) => {
                out.push_str("        ::tine_std::json::Value::Array(vec![\n");
                for (i, ety) in elems.iter().enumerate() {
                    let eid = self.ids[ety];
                    let _ = writeln!(out, "            __to_json_{eid}(&val.{i}),");
                }
                out.push_str("        ])\n");
            }
            CheckedTy::BTreeMap { key, val: val_ty } | CheckedTy::HashMap { key, val: val_ty } => {
                let kid = self.ids[key];
                let vid = self.ids[val_ty];
                if matches!(key.as_ref(), CheckedTy::String) {
                    let _ = writeln!(
                        out,
                        "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        for (k, v) in val.iter() {{ obj.insert(k.clone(), __to_json_{vid}(v)); }}\n        ::tine_std::json::Value::Object(obj)"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "        let mut arr = ::std::vec::Vec::new();\n        for (k, v) in val.iter() {{ arr.push(::tine_std::json::Value::Array(vec![__to_json_{kid}(k), __to_json_{vid}(v)])); }}\n        ::tine_std::json::Value::Array(arr)"
                    );
                }
            }
            CheckedTy::Struct(sid) => {
                let desc = &self.module.structs[sid.0];
                self.emit_struct_to_json(out, desc);
            }
            CheckedTy::Enum(eid) => {
                let desc = &self.module.enums[eid.0];
                self.emit_enum_to_json(out, desc);
            }
            CheckedTy::Cap(kind) => {
                self.emit_cap_struct_to_json(out, *kind);
            }
            _ => unreachable!(),
        }
        out.push_str("    }\n\n");
        Ok(())
    }

    fn emit_struct_to_json(&self, out: &mut String, desc: &BcStructDesc) {
        if desc.is_unit {
            out.push_str("        ::tine_std::json::Value::Null\n");
        } else if desc.is_tuple {
            out.push_str("        ::tine_std::json::Value::Array(vec![\n");
            for (i, fty) in desc.field_tys.iter().enumerate() {
                let fid = self.ids[fty];
                let _ = writeln!(out, "            __to_json_{fid}(&val.{i}),");
            }
            out.push_str("        ])\n");
        } else {
            out.push_str("        let mut obj = ::tine_std::collections::BTreeMap::new();\n");
            for (fname, fty) in desc.field_names.iter().zip(desc.field_tys.iter()) {
                let fid = self.ids[fty];
                let _ = writeln!(
                    out,
                    "        obj.insert({fname:?}.to_string(), __to_json_{fid}(&val.{fname}));"
                );
            }
            out.push_str("        ::tine_std::json::Value::Object(obj)\n");
        }
    }

    fn emit_enum_to_json(&self, out: &mut String, desc: &BcEnumDesc) {
        let ep = format_type_path(&desc.name);
        let ep_base = strip_generic_suffix(&ep);
        out.push_str("        match val {\n");
        for v in &desc.variants {
            let vname = &v.name;
            if v.is_unit {
                let _ = writeln!(
                    out,
                    "            {ep_base}::{vname} => ::tine_std::json::Value::String({vname:?}.to_string()),"
                );
            } else if v.is_tuple {
                let bindings: Vec<String> =
                    (0..v.field_tys.len()).map(|i| format!("f_{i}")).collect();
                let _ = write!(
                    out,
                    "            {ep_base}::{vname}({}) => {{\n                let mut outer = ::tine_std::collections::BTreeMap::new();\n",
                    bindings.join(", ")
                );
                if v.field_tys.len() == 1 {
                    let fid = self.ids[&v.field_tys[0]];
                    let _ = writeln!(
                        out,
                        "                outer.insert({vname:?}.to_string(), __to_json_{fid}(f_0));"
                    );
                } else {
                    out.push_str("                let arr = ::tine_std::json::Value::Array(vec![\n");
                    for (i, fty) in v.field_tys.iter().enumerate() {
                        let fid = self.ids[fty];
                        let _ = writeln!(out, "                    __to_json_{fid}(f_{i}),");
                    }
                    out.push_str("                ]);\n");
                    let _ = writeln!(out, "                outer.insert({vname:?}.to_string(), arr);");
                }
                out.push_str("                ::tine_std::json::Value::Object(outer)\n            }\n");
            } else {
                let pat = v.field_names.join(", ");
                let _ = write!(
                    out,
                    "            {ep_base}::{vname} {{ {pat} }} => {{\n                let mut fobj = ::tine_std::collections::BTreeMap::new();\n"
                );
                for (fname, fty) in v.field_names.iter().zip(v.field_tys.iter()) {
                    let fid = self.ids[fty];
                    let _ = writeln!(
                        out,
                        "                fobj.insert({fname:?}.to_string(), __to_json_{fid}({fname}));"
                    );
                }
                let _ = writeln!(
                    out,
                    "                let mut outer = ::tine_std::collections::BTreeMap::new();\n                outer.insert({vname:?}.to_string(), ::tine_std::json::Value::Object(fobj));\n                ::tine_std::json::Value::Object(outer)\n            }}"
                );
            }
        }
        out.push_str("        }\n");
    }

    fn emit_cap_struct_to_json(&self, out: &mut String, kind: CapTyKind) {
        match kind {
            CapTyKind::Grant => out.push_str(
                r#"        let mut obj = ::tine_std::collections::BTreeMap::new();
        match val {
            ::tine_std::cx::Grant::Dir { capability, root, writable } => {
                obj.insert("kind".to_string(), ::tine_std::json::Value::String("dir".to_string()));
                obj.insert("capability".to_string(), ::tine_std::json::Value::String(capability.clone()));
                obj.insert("root".to_string(), ::tine_std::json::Value::String(root.clone()));
                obj.insert("writable".to_string(), ::tine_std::json::Value::Bool(*writable));
            }
            ::tine_std::cx::Grant::File { capability, path, writable } => {
                obj.insert("kind".to_string(), ::tine_std::json::Value::String("file".to_string()));
                obj.insert("capability".to_string(), ::tine_std::json::Value::String(capability.clone()));
                obj.insert("path".to_string(), ::tine_std::json::Value::String(path.clone()));
                obj.insert("writable".to_string(), ::tine_std::json::Value::Bool(*writable));
            }
            ::tine_std::cx::Grant::Vc { repo, rev, root, writable } => {
                obj.insert("kind".to_string(), ::tine_std::json::Value::String("vc".to_string()));
                obj.insert("repo".to_string(), ::tine_std::json::Value::String(repo.clone()));
                obj.insert("rev".to_string(), match rev { Some(r) => ::tine_std::json::Value::String(r.clone()), None => ::tine_std::json::Value::Null });
                obj.insert("root".to_string(), ::tine_std::json::Value::String(root.clone()));
                obj.insert("writable".to_string(), ::tine_std::json::Value::Bool(*writable));
            }
        }
        ::tine_std::json::Value::Object(obj)
"#,
            ),
            CapTyKind::Report => out.push_str("        val.to_json_value()\n"),
            CapTyKind::Metadata => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"is_file\".to_string(), ::tine_std::json::Value::Bool(val.is_file));\n        obj.insert(\"is_dir\".to_string(), ::tine_std::json::Value::Bool(val.is_dir));\n        obj.insert(\"len\".to_string(), if let Ok(i) = i64::try_from(val.len) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.len.to_string()) });\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::DirEntry => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"name\".to_string(), ::tine_std::json::Value::String(val.name.clone()));\n        obj.insert(\"path\".to_string(), ::tine_std::json::Value::String(val.path.clone()));\n        obj.insert(\"is_file\".to_string(), ::tine_std::json::Value::Bool(val.is_file));\n        obj.insert(\"is_dir\".to_string(), ::tine_std::json::Value::Bool(val.is_dir));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::VcDirEntry => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"name\".to_string(), ::tine_std::json::Value::String(val.name.clone()));\n        obj.insert(\"kind\".to_string(), ::tine_std::json::Value::String(val.kind.clone()));\n        obj.insert(\"size\".to_string(), if let Ok(i) = i64::try_from(val.size) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.size.to_string()) });\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::VcMetadata => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"kind\".to_string(), ::tine_std::json::Value::String(val.kind.clone()));\n        obj.insert(\"size\".to_string(), if let Ok(i) = i64::try_from(val.size) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.size.to_string()) });\n        obj.insert(\"executable\".to_string(), ::tine_std::json::Value::Bool(val.executable));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::SearchHit => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"path\".to_string(), ::tine_std::json::Value::String(val.path.clone()));\n        obj.insert(\"line_no\".to_string(), ::tine_std::json::Value::Int(val.line_no as i64));\n        obj.insert(\"text\".to_string(), ::tine_std::json::Value::String(val.text.clone()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::LogEntry => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"seq\".to_string(), if let Ok(i) = i64::try_from(val.seq) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.seq.to_string()) });\n        obj.insert(\"rev\".to_string(), ::tine_std::json::Value::String(val.rev.clone()));\n        obj.insert(\"by\".to_string(), ::tine_std::json::Value::String(val.by.clone()));\n        obj.insert(\"desc\".to_string(), ::tine_std::json::Value::String(val.desc.clone()));\n        obj.insert(\"ts\".to_string(), if let Ok(i) = i64::try_from(val.ts) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.ts.to_string()) });\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::BlameLine => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"line_no\".to_string(), ::tine_std::json::Value::Int(val.line_no as i64));\n        obj.insert(\"main_seq\".to_string(), if let Ok(i) = i64::try_from(val.main_seq) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.main_seq.to_string()) });\n        obj.insert(\"rev\".to_string(), ::tine_std::json::Value::String(val.rev.clone()));\n        obj.insert(\"by\".to_string(), ::tine_std::json::Value::String(val.by.clone()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::Diagnostic => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"path\".to_string(), ::tine_std::json::Value::String(val.path.clone()));\n        obj.insert(\"start_line\".to_string(), ::tine_std::json::Value::Int(val.start_line as i64));\n        obj.insert(\"end_line\".to_string(), ::tine_std::json::Value::Int(val.end_line as i64));\n        obj.insert(\"severity\".to_string(), ::tine_std::json::Value::String(val.severity.clone()));\n        obj.insert(\"rule_id\".to_string(), ::tine_std::json::Value::String(val.rule_id.clone()));\n        obj.insert(\"message\".to_string(), ::tine_std::json::Value::String(val.message.clone()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::VcEdit => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"path\".to_string(), ::tine_std::json::Value::String(val.path.clone()));\n        obj.insert(\"content\".to_string(), match &val.content { Some(bs) => ::tine_std::json::Value::Array(bs.iter().map(|b| ::tine_std::json::Value::Int(*b as i64)).collect()), None => ::tine_std::json::Value::Null });\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::CommitReq => {
                let eid = self.ids[&CheckedTy::Cap(CapTyKind::VcEdit)];
                let _ = writeln!(
                    out,
                    "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"base_rev\".to_string(), ::tine_std::json::Value::String(val.base_rev.clone()));\n        obj.insert(\"change_id\".to_string(), ::tine_std::json::Value::String(val.change_id.clone()));\n        obj.insert(\"expected_change_rev\".to_string(), ::tine_std::json::Value::String(val.expected_change_rev.clone()));\n        obj.insert(\"edits\".to_string(), ::tine_std::json::Value::Array(val.edits.iter().map(|x| __to_json_{eid}(x)).collect()));\n        obj.insert(\"description\".to_string(), ::tine_std::json::Value::String(val.description.clone()));\n        ::tine_std::json::Value::Object(obj)"
                );
            }
            CapTyKind::RevisionRef => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"change_id\".to_string(), ::tine_std::json::Value::String(val.change_id.clone()));\n        obj.insert(\"rev_id\".to_string(), ::tine_std::json::Value::String(val.rev_id.clone()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::CheckRun => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"passed\".to_string(), ::tine_std::json::Value::Bool(val.passed));\n        obj.insert(\"action_result_ids\".to_string(), ::tine_std::json::Value::Array(val.action_result_ids.iter().map(|s| ::tine_std::json::Value::String(s.clone())).collect()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::SubmitStatus => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"state\".to_string(), ::tine_std::json::Value::String(val.state.clone()));\n        obj.insert(\"main_seq\".to_string(), match val.main_seq { Some(m) => if let Ok(i) = i64::try_from(m) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(m.to_string()) }, None => ::tine_std::json::Value::Null });\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::ChangeStatus => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"status\".to_string(), ::tine_std::json::Value::String(val.status.clone()));\n        obj.insert(\"rev_id\".to_string(), ::tine_std::json::Value::String(val.rev_id.clone()));\n        obj.insert(\"conflicts\".to_string(), ::tine_std::json::Value::Array(val.conflicts.iter().map(|s| ::tine_std::json::Value::String(s.clone())).collect()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::ExecResult => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"exit_code\".to_string(), ::tine_std::json::Value::Int(val.exit_code as i64));\n        obj.insert(\"stdout\".to_string(), ::tine_std::json::Value::String(val.stdout.clone()));\n        obj.insert(\"stderr\".to_string(), ::tine_std::json::Value::String(val.stderr.clone()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::Verdict => out.push_str(
                "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"question\".to_string(), ::tine_std::json::Value::String(val.question.clone()));\n        obj.insert(\"answer\".to_string(), ::tine_std::json::Value::Bool(val.answer));\n        obj.insert(\"reason\".to_string(), ::tine_std::json::Value::String(val.reason.clone()));\n        ::tine_std::json::Value::Object(obj)\n",
            ),
            CapTyKind::Verdicts => {
                let vid = self.ids[&CheckedTy::Cap(CapTyKind::Verdict)];
                let _ = writeln!(
                    out,
                    "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"verdicts\".to_string(), ::tine_std::json::Value::Array(val.verdicts.iter().map(|x| __to_json_{vid}(x)).collect()));\n        ::tine_std::json::Value::Object(obj)"
                );
            }
            CapTyKind::Task => {
                let gid = self.ids[&CheckedTy::Cap(CapTyKind::Grant)];
                let _ = writeln!(
                    out,
                    "        let mut obj = ::tine_std::collections::BTreeMap::new();\n        obj.insert(\"prompt\".to_string(), ::tine_std::json::Value::String(val.prompt.clone()));\n        obj.insert(\"budget_microusd\".to_string(), match val.budget_microusd {{ Some(b) => if let Ok(i) = i64::try_from(b) {{ ::tine_std::json::Value::Int(i) }} else {{ ::tine_std::json::Value::String(b.to_string()) }}, None => ::tine_std::json::Value::Null }});\n        obj.insert(\"grants\".to_string(), ::tine_std::json::Value::Array(val.grants.iter().map(|x| __to_json_{gid}(x)).collect()));\n        obj.insert(\"profile\".to_string(), match &val.profile {{ Some(p) => ::tine_std::json::Value::String(p.clone()), None => ::tine_std::json::Value::Null }});\n        ::tine_std::json::Value::Object(obj)"
                );
            }
            _ => unreachable!(),
        }
    }

    fn emit_from_json(
        &self,
        out: &mut String,
        id: usize,
        ty: &CheckedTy,
        rty: &str,
    ) -> Result<(), FastPathError> {
        let _ = writeln!(
            out,
            "    fn __from_json_{id}(v: &::tine_std::json::Value) -> ::std::result::Result<{rty}, String> {{"
        );
        match ty {
            CheckedTy::Unit => out.push_str(
                "        if v.is_null() { Ok(()) } else { Err(\"expected null for ()\".into()) }\n",
            ),
            CheckedTy::Bool => out.push_str(
                "        v.as_bool().ok_or_else(|| \"expected bool\".to_string())\n",
            ),
            CheckedTy::Char => out.push_str(
                "        let s = v.as_str().ok_or_else(|| \"expected char string\".to_string())?;\n        let mut cs = s.chars();\n        let ch = cs.next().ok_or_else(|| \"empty char string\".to_string())?;\n        if cs.next().is_some() {{ return Err(\"expected single char\".into()); }}\n        Ok(ch)\n",
            ),
            CheckedTy::I8 => out.push_str(
                "        let i = v.as_i64().ok_or_else(|| \"expected i8\".to_string())?;\n        i8::try_from(i).map_err(|_| \"i8 overflow\".to_string())\n",
            ),
            CheckedTy::I16 => out.push_str(
                "        let i = v.as_i64().ok_or_else(|| \"expected i16\".to_string())?;\n        i16::try_from(i).map_err(|_| \"i16 overflow\".to_string())\n",
            ),
            CheckedTy::I32 => out.push_str(
                "        let i = v.as_i64().ok_or_else(|| \"expected i32\".to_string())?;\n        i32::try_from(i).map_err(|_| \"i32 overflow\".to_string())\n",
            ),
            CheckedTy::I64 => out.push_str(
                "        v.as_i64().ok_or_else(|| \"expected i64\".to_string())\n",
            ),
            CheckedTy::I128 => out.push_str(
                "        if let Some(i) = v.as_i64() { Ok(i as i128) } else if let Some(s) = v.as_str() { s.parse::<i128>().map_err(|_| \"expected i128\".to_string()) } else { Err(\"expected i128\".to_string()) }\n",
            ),
            CheckedTy::Isize => out.push_str(
                "        let i = v.as_i64().ok_or_else(|| \"expected isize\".to_string())?;\n        isize::try_from(i).map_err(|_| \"isize overflow\".to_string())\n",
            ),
            CheckedTy::U8 => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u8\".to_string())?;\n        u8::try_from(u).map_err(|_| \"u8 overflow\".to_string())\n",
            ),
            CheckedTy::U16 => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u16\".to_string())?;\n        u16::try_from(u).map_err(|_| \"u16 overflow\".to_string())\n",
            ),
            CheckedTy::U32 => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u32\".to_string())?;\n        u32::try_from(u).map_err(|_| \"u32 overflow\".to_string())\n",
            ),
            CheckedTy::U64 => out.push_str(
                "        v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u64\".to_string())\n",
            ),
            CheckedTy::U128 => out.push_str(
                "        if let Some(s) = v.as_str() { s.parse::<u128>().map_err(|_| \"expected u128\".to_string()) } else { v.as_u64().map(u128::from).ok_or_else(|| \"expected u128\".to_string()) }\n",
            ),
            CheckedTy::Usize => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected usize\".to_string())?;\n        usize::try_from(u).map_err(|_| \"usize overflow\".to_string())\n",
            ),
            CheckedTy::F32 => out.push_str(
                "        v.as_f64().map(|f| f as f32).ok_or_else(|| \"expected f32\".to_string())\n",
            ),
            CheckedTy::F64 => out.push_str(
                "        v.as_f64().ok_or_else(|| \"expected f64\".to_string())\n",
            ),
            CheckedTy::String => out.push_str(
                "        v.as_str().map(ToString::to_string).ok_or_else(|| \"expected string\".to_string())\n",
            ),
            CheckedTy::JsonValue => out.push_str("        Ok(v.clone())\n"),
            CheckedTy::Ordering => out.push_str(
                "        match v.as_str() { Some(\"Less\") => Ok(::std::cmp::Ordering::Less), Some(\"Equal\") => Ok(::std::cmp::Ordering::Equal), Some(\"Greater\") => Ok(::std::cmp::Ordering::Greater), _ => Err(\"expected Ordering\".into()) }\n",
            ),
            CheckedTy::DiffTag => out.push_str(
                "        match v.as_str() { Some(\"Equal\") => Ok(::tine_std::diff::DiffTag::Equal), Some(\"Delete\") => Ok(::tine_std::diff::DiffTag::Delete), Some(\"Insert\") => Ok(::tine_std::diff::DiffTag::Insert), _ => Err(\"expected DiffTag\".into()) }\n",
            ),
            CheckedTy::DiffLine => {
                let tag_id = self.ids[&CheckedTy::DiffTag];
                let _ = writeln!(
                    out,
                    "        let obj = v.as_object().ok_or_else(|| \"expected object for DiffLine\".to_string())?;\n        let tag = __from_json_{tag_id}(obj.get(\"tag\").unwrap_or(&::tine_std::json::Value::Null))?;\n        let value = obj.get(\"value\").and_then(|x| x.as_str()).unwrap_or(\"\").to_string();\n        Ok(::tine_std::diff::DiffLine {{ tag, value }})"
                );
            }
            CheckedTy::RegexMatch => out.push_str(
                "        let obj = v.as_object().ok_or_else(|| \"expected object for Match\".to_string())?;\n        let start = obj.get(\"start\").and_then(|x| x.as_u64()).unwrap_or(0) as usize;\n        let end = obj.get(\"end\").and_then(|x| x.as_u64()).unwrap_or(0) as usize;\n        let text = obj.get(\"text\").and_then(|x| x.as_str()).unwrap_or(\"\").to_string();\n        Ok(::tine_std::regex::Match { start, end, text })\n",
            ),
            CheckedTy::Captures => out.push_str(
                "        Err(\"Captures cannot be deserialized directly across compiled boundary\".into())\n",
            ),
            CheckedTy::TineError => out.push_str(
                r#"        let obj = v.as_object().ok_or_else(|| "expected object for TineError".to_string())?;
        let variant = obj.get("variant").and_then(|x| x.as_str()).unwrap_or("Custom");
        let msg = obj.get("message").and_then(|x| x.as_str()).unwrap_or("").to_string();
        Ok(match variant {
            "Io" => ::tine_std::error::TineError::Io(msg),
            "PermissionDenied" => ::tine_std::error::TineError::PermissionDenied(msg),
            "NotFound" => ::tine_std::error::TineError::NotFound(msg),
            "InvalidInput" => ::tine_std::error::TineError::InvalidInput(msg),
            "Json" => ::tine_std::error::TineError::Json(msg),
            "Regex" => ::tine_std::error::TineError::Regex(msg),
            "Csv" => ::tine_std::error::TineError::Csv(msg),
            "Patch" => ::tine_std::error::TineError::Patch(msg),
            "Host" => ::tine_std::error::TineError::Host(msg),
            "Limit" => ::tine_std::error::TineError::Limit(msg),
            "Conflict" => ::tine_std::error::TineError::Conflict(msg),
            "Rejected" => ::tine_std::error::TineError::Rejected(msg),
            "TooLarge" => ::tine_std::error::TineError::TooLarge(msg),
            "Unavailable" => ::tine_std::error::TineError::Unavailable(msg),
            "Other" => ::tine_std::error::TineError::Other(msg),
            _ => ::tine_std::error::TineError::Custom(msg),
        })
"#,
            ),
            CheckedTy::Box(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(out, "        Ok(::std::boxed::Box::new(__from_json_{iid}(v)?))");
            }
            CheckedTy::Option(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(
                    out,
                    "        if v.is_null() {{ Ok(None) }} else {{ Ok(Some(__from_json_{iid}(v)?)) }}"
                );
            }
            CheckedTy::Result { ok, err } => {
                let oid = self.ids[ok];
                let eid = self.ids[err];
                let _ = writeln!(
                    out,
                    "        let obj = v.as_object().ok_or_else(|| \"expected Result object\".to_string())?;\n        if let Some(ov) = obj.get(\"Ok\") {{ Ok(Ok(__from_json_{oid}(ov)?)) }} else if let Some(ev) = obj.get(\"Err\") {{ Ok(Err(__from_json_{eid}(ev)?)) }} else {{ Err(\"missing Ok/Err in Result\".into()) }}"
                );
            }
            CheckedTy::Vec(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(
                    out,
                    "        let arr = v.as_array().ok_or_else(|| \"expected array\".to_string())?;\n        let mut out_v = ::std::vec::Vec::with_capacity(arr.len());\n        for item in arr {{ out_v.push(__from_json_{iid}(item)?); }}\n        Ok(out_v)"
                );
            }
            CheckedTy::Array { elem, len } => {
                let eid = self.ids[elem];
                let _ = writeln!(
                    out,
                    "        let arr = v.as_array().ok_or_else(|| \"expected array\".to_string())?;\n        if arr.len() != {len} {{ return Err(\"array length mismatch\".into()); }}\n        let mut out_v = ::std::vec::Vec::with_capacity(arr.len());\n        for item in arr {{ out_v.push(__from_json_{eid}(item)?); }}\n        out_v.try_into().map_err(|_| \"array conversion failed\".to_string())"
                );
            }
            CheckedTy::Tuple(elems) => {
                if elems.is_empty() {
                    out.push_str("        if v.is_null() { Ok(()) } else { Err(\"expected null\".into()) }\n");
                } else {
                    let _ = writeln!(
                        out,
                        "        let arr = v.as_array().ok_or_else(|| \"expected tuple array\".to_string())?;\n        if arr.len() != {} {{ return Err(\"tuple arity mismatch\".into()); }}",
                        elems.len()
                    );
                    let mut items = Vec::new();
                    for (i, ety) in elems.iter().enumerate() {
                        let eid = self.ids[ety];
                        items.push(format!("__from_json_{eid}(&arr[{i}])?"));
                    }
                    if elems.len() == 1 {
                        let _ = writeln!(out, "        Ok(({},))", items[0]);
                    } else {
                        let _ = writeln!(out, "        Ok(({}))", items.join(", "));
                    }
                }
            }
            CheckedTy::BTreeSet(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(
                    out,
                    "        let arr = v.as_array().ok_or_else(|| \"expected set array\".to_string())?;\n        let mut set = ::tine_std::collections::BTreeSet::new();\n        for item in arr {{ set.insert(__from_json_{iid}(item)?); }}\n        Ok(set)"
                );
            }
            CheckedTy::HashSet(inner) => {
                let iid = self.ids[inner];
                let _ = writeln!(
                    out,
                    "        let arr = v.as_array().ok_or_else(|| \"expected set array\".to_string())?;\n        let mut set = ::tine_std::collections::HashSet::with_capacity(arr.len());\n        for item in arr {{ set.insert(__from_json_{iid}(item)?); }}\n        Ok(set)"
                );
            }
            CheckedTy::BTreeMap { key, val: val_ty } => {
                let kid = self.ids[key];
                let vid = self.ids[val_ty];
                let _ = writeln!(
                    out,
                    "        let mut map = ::tine_std::collections::BTreeMap::new();\n        if let Some(obj) = v.as_object() {{\n            for (k, vv) in obj {{ map.insert(__from_json_{kid}(&::tine_std::json::Value::String(k.clone()))?, __from_json_{vid}(vv)?); }}\n        }} else if let Some(arr) = v.as_array() {{\n            for pair in arr {{\n                let pa = pair.as_array().ok_or_else(|| \"expected [k, v]\".to_string())?;\n                if pa.len() != 2 {{ return Err(\"expected 2-element [k, v]\".into()); }}\n                map.insert(__from_json_{kid}(&pa[0])?, __from_json_{vid}(&pa[1])?);\n            }}\n        }} else {{ return Err(\"expected map object or array\".into()); }}\n        Ok(map)"
                );
            }
            CheckedTy::HashMap { key, val: val_ty } => {
                let kid = self.ids[key];
                let vid = self.ids[val_ty];
                let _ = writeln!(
                    out,
                    "        let mut map = ::tine_std::collections::HashMap::new();\n        if let Some(obj) = v.as_object() {{\n            for (k, vv) in obj {{ map.insert(__from_json_{kid}(&::tine_std::json::Value::String(k.clone()))?, __from_json_{vid}(vv)?); }}\n        }} else if let Some(arr) = v.as_array() {{\n            for pair in arr {{\n                let pa = pair.as_array().ok_or_else(|| \"expected [k, v]\".to_string())?;\n                if pa.len() != 2 {{ return Err(\"expected 2-element [k, v]\".into()); }}\n                map.insert(__from_json_{kid}(&pa[0])?, __from_json_{vid}(&pa[1])?);\n            }}\n        }} else {{ return Err(\"expected map object or array\".into()); }}\n        Ok(map)"
                );
            }
            CheckedTy::Struct(sid) => {
                let desc = &self.module.structs[sid.0];
                self.emit_struct_from_json(out, desc);
            }
            CheckedTy::Enum(eid) => {
                let desc = &self.module.enums[eid.0];
                self.emit_enum_from_json(out, desc);
            }
            CheckedTy::Cap(kind) => {
                self.emit_cap_struct_from_json(out, *kind);
            }
            _ => unreachable!(),
        }
        out.push_str("    }\n\n");
        Ok(())
    }

    fn emit_struct_from_json(&self, out: &mut String, desc: &BcStructDesc) {
        let sp = format_type_path(&desc.name);
        let sp_ctor = insert_turbofish(&sp);
        if desc.is_unit {
            let _ = writeln!(
                out,
                "        if v.is_null() {{ Ok({sp_ctor}) }} else {{ Err(\"expected null for unit struct\".into()) }}"
            );
        } else if desc.is_tuple {
            let _ = writeln!(
                out,
                "        let arr = v.as_array().ok_or_else(|| \"expected tuple struct array\".to_string())?;\n        if arr.len() != {} {{ return Err(\"tuple struct arity mismatch\".into()); }}",
                desc.field_tys.len()
            );
            let args: Vec<String> = desc
                .field_tys
                .iter()
                .enumerate()
                .map(|(i, fty)| format!("__from_json_{}(&arr[{i}])?", self.ids[fty]))
                .collect();
            let _ = writeln!(out, "        Ok({sp_ctor}({}))", args.join(", "));
        } else {
            out.push_str(
                "        let obj = v.as_object().ok_or_else(|| \"expected struct object\".to_string())?;\n",
            );
            let mut inits = Vec::new();
            for (fname, fty) in desc.field_names.iter().zip(desc.field_tys.iter()) {
                let fid = self.ids[fty];
                let _ = writeln!(
                    out,
                    "        let fv_{fname} = obj.get({fname:?}).ok_or_else(|| format!(\"missing field `{fname}`\"))?;\n        let {fname} = __from_json_{fid}(fv_{fname})?;"
                );
                inits.push(fname.clone());
            }
            let _ = writeln!(out, "        Ok({sp_ctor} {{ {} }})", inits.join(", "));
        }
    }

    fn emit_enum_from_json(&self, out: &mut String, desc: &BcEnumDesc) {
        let ep = format_type_path(&desc.name);
        let ep_ctor = insert_turbofish(&strip_generic_suffix(&ep));
        out.push_str("        if let Some(vname) = v.as_str() {\n            return match vname {\n");
        for var in &desc.variants {
            if var.is_unit {
                let vn = &var.name;
                let _ = writeln!(out, "                {vn:?} => Ok({ep_ctor}::{vn}),");
            }
        }
        out.push_str(
            "                other => Err(format!(\"unknown unit variant `{other}`\")),\n            };\n        }\n",
        );
        out.push_str(
            "        let obj = v.as_object().ok_or_else(|| \"expected enum object\".to_string())?;\n        let (vname, payload) = obj.iter().next().ok_or_else(|| \"empty enum object\".to_string())?;\n        match vname.as_str() {\n",
        );
        for var in &desc.variants {
            let vn = &var.name;
            if var.is_unit {
                let _ = writeln!(out, "            {vn:?} => Ok({ep_ctor}::{vn}),");
            } else if var.is_tuple {
                if var.field_tys.len() == 1 {
                    let fid = self.ids[&var.field_tys[0]];
                    let _ = writeln!(
                        out,
                        "            {vn:?} => Ok({ep_ctor}::{vn}(__from_json_{fid}(payload)?)),"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "            {vn:?} => {{\n                let arr = payload.as_array().ok_or_else(|| \"expected tuple variant array\".to_string())?;\n                if arr.len() != {} {{ return Err(\"variant arity mismatch\".into()); }}",
                        var.field_tys.len()
                    );
                    let args: Vec<String> = var
                        .field_tys
                        .iter()
                        .enumerate()
                        .map(|(i, fty)| format!("__from_json_{}(&arr[{i}])?", self.ids[fty]))
                        .collect();
                    let _ = writeln!(
                        out,
                        "                Ok({ep_ctor}::{vn}({}))\n            }}",
                        args.join(", ")
                    );
                }
            } else {
                let _ = writeln!(
                    out,
                    "            {vn:?} => {{\n                let fobj = payload.as_object().ok_or_else(|| \"expected struct variant object\".to_string())?;"
                );
                let mut inits = Vec::new();
                for (fname, fty) in var.field_names.iter().zip(var.field_tys.iter()) {
                    let fid = self.ids[fty];
                    let _ = writeln!(
                        out,
                        "                let fv_{fname} = fobj.get({fname:?}).ok_or_else(|| format!(\"missing field `{fname}`\"))?;\n                let {fname} = __from_json_{fid}(fv_{fname})?;"
                    );
                    inits.push(fname.clone());
                }
                let _ = writeln!(
                    out,
                    "                Ok({ep_ctor}::{vn} {{ {} }})\n            }}",
                    inits.join(", ")
                );
            }
        }
        out.push_str("            other => Err(format!(\"unknown enum variant `{other}`\")),\n        }\n");
    }

    fn emit_cap_struct_from_json(&self, out: &mut String, kind: CapTyKind) {
        match kind {
            CapTyKind::Grant => out.push_str(
                r#"        let obj = v.as_object().ok_or_else(|| "expected Grant object".to_string())?;
        let kind = obj.get("kind").and_then(|x| x.as_str()).unwrap_or("dir");
        let writable = obj.get("writable").and_then(|x| x.as_bool()).unwrap_or(false);
        if kind == "file" {
            let capability = obj.get("capability").and_then(|x| x.as_str()).unwrap_or("").to_string();
            Ok(::tine_std::cx::Grant::File {
                capability,
                path: obj.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                writable,
            })
        } else if kind == "vc" {
            let rev = obj.get("rev").and_then(|x| if x.is_null() { None } else { x.as_str().map(ToString::to_string) });
            Ok(::tine_std::cx::Grant::Vc {
                repo: obj.get("repo").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                rev,
                root: obj.get("root").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                writable,
            })
        } else {
            let capability = obj.get("capability").and_then(|x| x.as_str()).unwrap_or("").to_string();
            Ok(::tine_std::cx::Grant::Dir {
                capability,
                root: obj.get("root").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                writable,
            })
        }
"#,
            ),
            CapTyKind::Report => out.push_str(
                "        ::tine_std::cx::Report::from_json_value(v).map_err(|e| e.to_string())\n",
            ),
            CapTyKind::Metadata => out.push_str(
                "        Ok(::tine_std::cx::Metadata { is_file: v[\"is_file\"].as_bool().unwrap_or(false), is_dir: v[\"is_dir\"].as_bool().unwrap_or(false), len: v[\"len\"].as_u64().or_else(|| v[\"len\"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0) })\n",
            ),
            CapTyKind::DirEntry => out.push_str(
                "        Ok(::tine_std::cx::DirEntry { name: v[\"name\"].as_str().unwrap_or(\"\").to_string(), path: v[\"path\"].as_str().unwrap_or(\"\").to_string(), is_file: v[\"is_file\"].as_bool().unwrap_or(false), is_dir: v[\"is_dir\"].as_bool().unwrap_or(false) })\n",
            ),
            CapTyKind::VcDirEntry => out.push_str(
                "        Ok(::tine_std::cx::VcDirEntry { name: v[\"name\"].as_str().unwrap_or(\"\").to_string(), kind: v[\"kind\"].as_str().unwrap_or(\"\").to_string(), size: v[\"size\"].as_u64().or_else(|| v[\"size\"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0) })\n",
            ),
            CapTyKind::VcMetadata => out.push_str(
                "        Ok(::tine_std::cx::VcMetadata { kind: v[\"kind\"].as_str().unwrap_or(\"\").to_string(), size: v[\"size\"].as_u64().or_else(|| v[\"size\"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0), executable: v[\"executable\"].as_bool().unwrap_or(false) })\n",
            ),
            CapTyKind::SearchHit => out.push_str(
                "        Ok(::tine_std::cx::SearchHit { path: v[\"path\"].as_str().unwrap_or(\"\").to_string(), line_no: v[\"line_no\"].as_u64().unwrap_or(0) as u32, text: v[\"text\"].as_str().unwrap_or(\"\").to_string() })\n",
            ),
            CapTyKind::LogEntry => out.push_str(
                "        Ok(::tine_std::cx::LogEntry { seq: v[\"seq\"].as_u64().or_else(|| v[\"seq\"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0), rev: v[\"rev\"].as_str().unwrap_or(\"\").to_string(), by: v[\"by\"].as_str().unwrap_or(\"\").to_string(), desc: v[\"desc\"].as_str().unwrap_or(\"\").to_string(), ts: v[\"ts\"].as_u64().or_else(|| v[\"ts\"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0) })\n",
            ),
            CapTyKind::BlameLine => out.push_str(
                "        Ok(::tine_std::cx::BlameLine { line_no: v[\"line_no\"].as_u64().unwrap_or(0) as u32, main_seq: v[\"main_seq\"].as_u64().or_else(|| v[\"main_seq\"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0), rev: v[\"rev\"].as_str().unwrap_or(\"\").to_string(), by: v[\"by\"].as_str().unwrap_or(\"\").to_string() })\n",
            ),
            CapTyKind::Diagnostic => out.push_str(
                "        Ok(::tine_std::cx::Diagnostic { path: v[\"path\"].as_str().unwrap_or(\"\").to_string(), start_line: v[\"start_line\"].as_u64().unwrap_or(0) as u32, end_line: v[\"end_line\"].as_u64().unwrap_or(0) as u32, severity: v[\"severity\"].as_str().unwrap_or(\"\").to_string(), rule_id: v[\"rule_id\"].as_str().unwrap_or(\"\").to_string(), message: v[\"message\"].as_str().unwrap_or(\"\").to_string() })\n",
            ),
            CapTyKind::VcEdit => out.push_str(
                "        let content = if v[\"content\"].is_null() { None } else {\n            let arr = v[\"content\"].as_array().ok_or_else(|| \"expected content byte array\".to_string())?;\n            let mut bs = ::std::vec::Vec::with_capacity(arr.len());\n            for item in arr {\n                let b = item.as_u64().and_then(|u| u8::try_from(u).ok()).ok_or_else(|| \"invalid byte in VcEdit\".to_string())?;\n                bs.push(b);\n            }\n            Some(bs)\n        };\n        Ok(::tine_std::cx::VcEdit { path: v[\"path\"].as_str().unwrap_or(\"\").to_string(), content })\n",
            ),
            CapTyKind::CommitReq => {
                let eid = self.ids[&CheckedTy::Cap(CapTyKind::VcEdit)];
                let _ = writeln!(
                    out,
                    "        let arr = v[\"edits\"].as_array().ok_or_else(|| \"expected edits array\".to_string())?;\n        let mut edits = ::std::vec::Vec::with_capacity(arr.len());\n        for item in arr {{ edits.push(__from_json_{eid}(item)?); }}\n        Ok(::tine_std::cx::CommitReq {{ base_rev: v[\"base_rev\"].as_str().unwrap_or(\"\").to_string(), change_id: v[\"change_id\"].as_str().unwrap_or(\"\").to_string(), expected_change_rev: v[\"expected_change_rev\"].as_str().unwrap_or(\"\").to_string(), edits, description: v[\"description\"].as_str().unwrap_or(\"\").to_string() }})"
                );
            }
            CapTyKind::RevisionRef => out.push_str(
                "        Ok(::tine_std::cx::RevisionRef { change_id: v[\"change_id\"].as_str().unwrap_or(\"\").to_string(), rev_id: v[\"rev_id\"].as_str().unwrap_or(\"\").to_string() })\n",
            ),
            CapTyKind::CheckRun => out.push_str(
                "        let mut action_result_ids = ::std::vec::Vec::new();\n        if let Some(arr) = v[\"action_result_ids\"].as_array() {\n            for item in arr {\n                action_result_ids.push(item.as_str().unwrap_or(\"\").to_string());\n            }\n        }\n        Ok(::tine_std::cx::CheckRun { passed: v[\"passed\"].as_bool().unwrap_or(false), action_result_ids })\n",
            ),
            CapTyKind::SubmitStatus => out.push_str(
                "        let main_seq = if v[\"main_seq\"].is_null() { None } else { Some(v[\"main_seq\"].as_u64().or_else(|| v[\"main_seq\"].as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"invalid main_seq\".to_string())?) };\n        Ok(::tine_std::cx::SubmitStatus { state: v[\"state\"].as_str().unwrap_or(\"\").to_string(), main_seq })\n",
            ),
            CapTyKind::ChangeStatus => out.push_str(
                "        let mut conflicts = ::std::vec::Vec::new();\n        if let Some(arr) = v[\"conflicts\"].as_array() {\n            for item in arr {\n                conflicts.push(item.as_str().unwrap_or(\"\").to_string());\n            }\n        }\n        Ok(::tine_std::cx::ChangeStatus { status: v[\"status\"].as_str().unwrap_or(\"\").to_string(), rev_id: v[\"rev_id\"].as_str().unwrap_or(\"\").to_string(), conflicts })\n",
            ),
            CapTyKind::ExecResult => out.push_str(
                "        Ok(::tine_std::cx::ExecResult { exit_code: v[\"exit_code\"].as_i64().unwrap_or(-1) as i32, stdout: v[\"stdout\"].as_str().unwrap_or(\"\").to_string(), stderr: v[\"stderr\"].as_str().unwrap_or(\"\").to_string() })\n",
            ),
            CapTyKind::Verdict => out.push_str(
                "        Ok(::tine_std::cx::Verdict { question: v[\"question\"].as_str().unwrap_or(\"\").to_string(), answer: v[\"answer\"].as_bool().unwrap_or(false), reason: v[\"reason\"].as_str().unwrap_or(\"\").to_string() })\n",
            ),
            CapTyKind::Verdicts => {
                let vid = self.ids[&CheckedTy::Cap(CapTyKind::Verdict)];
                let _ = writeln!(
                    out,
                    "        let arr = v[\"verdicts\"].as_array().ok_or_else(|| \"expected verdicts array\".to_string())?;\n        let mut vs = ::std::vec::Vec::with_capacity(arr.len());\n        for item in arr {{ vs.push(__from_json_{vid}(item)?); }}\n        Ok(::tine_std::cx::Verdicts {{ verdicts: vs }})"
                );
            }
            CapTyKind::Task => {
                let gid = self.ids[&CheckedTy::Cap(CapTyKind::Grant)];
                let _ = writeln!(
                    out,
                    "        let prompt = v[\"prompt\"].as_str().unwrap_or(\"\").to_string();\n        let budget_microusd = if v[\"budget_microusd\"].is_null() {{ None }} else {{ Some(v[\"budget_microusd\"].as_u64().or_else(|| v[\"budget_microusd\"].as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"invalid budget_microusd\".to_string())?) }};\n        let profile = v[\"profile\"].as_str().map(ToString::to_string);\n        let mut grants = ::std::vec::Vec::new();\n        if let Some(arr) = v[\"grants\"].as_array() {{\n            for item in arr {{ grants.push(__from_json_{gid}(item)?); }}\n        }}\n        Ok(::tine_std::cx::Task {{ prompt, budget_microusd, grants, profile }})"
                );
            }
            _ => unreachable!(),
        }
    }
}

fn format_type_path(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("lib::") {
        format!("crate::lib::{rest}")
    } else {
        raw.to_string()
    }
}

fn strip_generic_suffix(path: &str) -> String {
    if let Some(idx) = path.find('<') {
        path[..idx].to_string()
    } else {
        path.to_string()
    }
}

// ── Shadow Verifier & Bug Reports (§4.5) ─────────────────────────────────

/// Serialized execution outcome recorded in a [`BugReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ShadowResultRecord {
    Ok { value: serde_json::Value },
    Panic { message: String },
    Limit { kind: String },
    Runtime { message: String },
}

impl ShadowResultRecord {
    pub fn from_result(res: &Result<TineJsonValue, FastPathError>) -> Self {
        match res {
            Ok(v) => Self::Ok {
                value: v.to_serde_json(),
            },
            Err(FastPathError::Panic(msg)) => Self::Panic {
                message: msg.clone(),
            },
            Err(FastPathError::Limit(k)) => Self::Limit {
                kind: format!("{k}"),
            },
            Err(FastPathError::Runtime(msg)) => Self::Runtime {
                message: msg.clone(),
            },
        }
    }
}

/// Structured bug report written whenever a compiled helper diverges from `tine_vm`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BugReport {
    pub cache_key: String,
    pub fn_name: String,
    pub args: Vec<serde_json::Value>,
    pub compiled_result: ShadowResultRecord,
    pub vm_result: ShadowResultRecord,
    pub timestamp: String,
}

/// Outcome of shadow-verifying one compiled helper call against `tine_vm`.
#[derive(Debug, Clone, PartialEq)]
pub enum ShadowOutcome {
    Matched(Result<TineJsonValue, FastPathError>),
    Mismatched {
        report: BugReport,
        vm_result: Result<TineJsonValue, FastPathError>,
    },
    AlreadyBlacklisted {
        vm_result: Result<TineJsonValue, FastPathError>,
    },
    CompiledOnly(Result<TineJsonValue, FastPathError>),
}

/// Verifies the first `shadow_calls` (default 20) calls of every newly compiled helper
/// against `tine_vm`, permanently blacklisting divergent cache keys and writing bug reports.
#[derive(Debug)]
pub struct ShadowVerifier {
    shadow_calls: usize,
    cache_dir: PathBuf,
    verified_counts: HashMap<String, usize>,
    blacklisted: HashSet<String>,
    bug_reports: Vec<BugReport>,
}

impl ShadowVerifier {
    pub fn new(shadow_calls: usize, cache_dir: impl Into<PathBuf>) -> Self {
        let cache_dir = cache_dir.into();
        let blacklisted = load_blacklist(&cache_dir);
        Self {
            shadow_calls,
            cache_dir,
            verified_counts: HashMap::new(),
            blacklisted,
            bug_reports: Vec::new(),
        }
    }

    pub fn is_blacklisted(&self, cache_key: &str) -> bool {
        self.blacklisted.contains(cache_key)
    }

    pub fn blacklisted_keys(&self) -> &HashSet<String> {
        &self.blacklisted
    }

    pub fn verified_count(&self, cache_key: &str) -> usize {
        self.verified_counts.get(cache_key).copied().unwrap_or(0)
    }

    pub fn needs_shadow(&self, cache_key: &str) -> bool {
        !self.blacklisted.contains(cache_key)
            && self.verified_count(cache_key) < self.shadow_calls
    }

    pub fn bug_reports(&self) -> &[BugReport] {
        &self.bug_reports
    }

    /// Permanently blacklists `cache_key` and persists the blacklist on disk.
    pub fn blacklist(&mut self, cache_key: impl Into<String>) {
        let key = cache_key.into();
        if self.blacklisted.insert(key) {
            save_blacklist(&self.cache_dir, &self.blacklisted);
        }
    }

    /// Runs `fn_idx` through `runner` and, while `verified_count < shadow_calls`, also
    /// through `tine_vm`. Any mismatch permanently blacklists `cache_key` and emits a [`BugReport`].
    pub fn verify_and_run(
        &mut self,
        runner: &dyn CompiledHelperRunner,
        module: &BcModule,
        fn_idx: FnIdx,
        cache_key: &str,
        args: &[TineJsonValue],
        vm_limits: &VmLimits,
    ) -> ShadowOutcome {
        self.verify_and_run_with_budget(
            runner,
            module,
            fn_idx,
            cache_key,
            args,
            vm_limits,
            vm_limits.max_fuel,
            vm_limits.max_memory_bytes,
        )
        .0
    }

    /// Budget-aware variant of [`Self::verify_and_run`], returning `(outcome, fuel_consumed)`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_run_with_budget(
        &mut self,
        runner: &dyn CompiledHelperRunner,
        module: &BcModule,
        fn_idx: FnIdx,
        cache_key: &str,
        args: &[TineJsonValue],
        vm_limits: &VmLimits,
        remaining_fuel: u64,
        remaining_memory_bytes: u64,
    ) -> (ShadowOutcome, u64) {
        let fn_name = module
            .functions
            .get(fn_idx as usize)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| format!("fn_{fn_idx}"));

        let mut clamped_limits = vm_limits.clone();
        clamped_limits.max_fuel = clamped_limits.max_fuel.min(remaining_fuel);
        clamped_limits.max_memory_bytes = clamped_limits
            .max_memory_bytes
            .min(remaining_memory_bytes);

        if self.is_blacklisted(cache_key) {
            let vm_result = run_fn_in_vm(module, fn_idx, args, &clamped_limits);
            return (ShadowOutcome::AlreadyBlacklisted { vm_result }, 1);
        }

        let (compiled_res, consumed) = match runner.call_compiled_with_budget(
            cache_key,
            args,
            remaining_fuel,
            remaining_memory_bytes,
        ) {
            Ok((val, f)) => (Ok(val), f),
            Err(e) => (Err(e), 0),
        };
        if !self.needs_shadow(cache_key) {
            return (ShadowOutcome::CompiledOnly(compiled_res), consumed);
        }

        let vm_res = run_fn_in_vm(module, fn_idx, args, &clamped_limits);
        if results_match(&compiled_res, &vm_res) {
            *self.verified_counts.entry(cache_key.to_string()).or_insert(0) += 1;
            (ShadowOutcome::Matched(compiled_res), consumed)
        } else {
            let report = BugReport {
                cache_key: cache_key.to_string(),
                fn_name,
                args: args.iter().map(TineJsonValue::to_serde_json).collect(),
                compiled_result: ShadowResultRecord::from_result(&compiled_res),
                vm_result: ShadowResultRecord::from_result(&vm_res),
                timestamp: current_utc_timestamp(),
            };
            self.record_bug_report(report.clone());
            self.blacklist(cache_key);
            (
                ShadowOutcome::Mismatched {
                    report,
                    vm_result: vm_res,
                },
                1,
            )
        }
    }

    fn record_bug_report(&mut self, report: BugReport) {
        let seq = self.bug_reports.len() + 1;
        if let Ok(dir) = ensure_private_subdir(&self.cache_dir, "bug_reports") {
            let file_name = format!("{}_{}.json", sanitize_key(&report.cache_key), seq);
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                let _ = fs::write(dir.join(file_name), json);
            }
        }
        self.bug_reports.push(report);
    }
}

fn results_match(
    compiled: &Result<TineJsonValue, FastPathError>,
    vm: &Result<TineJsonValue, FastPathError>,
) -> bool {
    match (compiled, vm) {
        (Ok(a), Ok(b)) => a == b,
        (Err(FastPathError::Panic(a)), Err(FastPathError::Panic(b))) => a == b,
        (Err(FastPathError::Limit(a)), Err(FastPathError::Limit(b))) => a == b,
        _ => false,
    }
}

/// Executes a single pure function inside an isolated [`tine_vm::Vm`] for shadow verification.
pub fn run_fn_in_vm(
    module: &BcModule,
    fn_idx: FnIdx,
    args: &[TineJsonValue],
    limits: &VmLimits,
) -> Result<TineJsonValue, FastPathError> {
    run_fn_in_vm_arc(Arc::new(module.clone()), fn_idx, args, limits)
}

fn run_fn_in_vm_arc(
    module: Arc<BcModule>,
    fn_idx: FnIdx,
    args: &[TineJsonValue],
    limits: &VmLimits,
) -> Result<TineJsonValue, FastPathError> {
    let fdesc = module
        .functions
        .get(fn_idx as usize)
        .ok_or_else(|| FastPathError::Runtime(format!("invalid fn_idx {fn_idx}")))?;
    if args.len() != fdesc.param_tys.len() {
        return Err(FastPathError::Runtime(format!(
            "argument count mismatch for `{}`: expected {}, got {}",
            fdesc.name,
            fdesc.param_tys.len(),
            args.len()
        )));
    }
    let param_tys = fdesc.param_tys.clone();
    let ret_ty = fdesc.ret_ty.clone();

    let mut vm = Vm::new_at_fn(module, fn_idx, Vec::new(), false, limits.clone(), false)
        .map_err(|e| FastPathError::Runtime(e.to_string()))?;

    for (i, (jarg, pty)) in args.iter().zip(param_tys.iter()).enumerate() {
        let v = json_to_typed_value(&vm.module, &mut vm.heap, pty, jarg, 0)
            .map_err(|e| FastPathError::Runtime(e.to_string()))?;
        if let Some(slot) = vm.frames[0].regs.get_mut(i) {
            *slot = v;
        }
    }

    match vm.run() {
        VmOutcome::Finished(ret_val) => value_to_json(&vm.module, &vm.heap, Some(&ret_ty), &ret_val, 0)
            .map_err(|e| FastPathError::Runtime(e.to_string())),
        VmOutcome::Panic(p) => Err(FastPathError::Panic(p.message)),
        VmOutcome::LimitExceeded(k) => Err(FastPathError::Limit(k)),
        VmOutcome::HostCall(req) => Err(FastPathError::Runtime(format!(
            "impure host call `{}.{}` inside shadow VM",
            req.capability, req.method
        ))),
        VmOutcome::Cancelled => Err(FastPathError::Runtime("shadow VM execution cancelled".into())),
        VmOutcome::Error(e) => Err(FastPathError::Runtime(e.to_string())),
    }
}

fn load_blacklist(cache_dir: &Path) -> HashSet<String> {
    let path = cache_dir.join("blacklist.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return HashSet::new();
    };
    serde_json::from_str::<Vec<String>>(&raw)
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn save_blacklist(cache_dir: &Path, set: &HashSet<String>) {
    if validate_or_create_private_cache_dir(cache_dir).is_err() {
        return;
    }
    let mut keys: Vec<&String> = set.iter().collect();
    keys.sort();
    if let Ok(json) = serde_json::to_string_pretty(&keys) {
        let _ = fs::write(cache_dir.join("blacklist.json"), json);
    }
}

fn current_utc_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let secs_of_day = total_secs % 86_400;
    let days = (total_secs / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

// ── FastPathManager & Vm::FastPathHandler Bridge ─────────────────────────

struct DisabledFastPathRunner;

impl CompiledHelperRunner for DisabledFastPathRunner {
    fn runner_id(&self) -> &str {
        "disabled"
    }

    fn is_cached(&self, _cache_key: &str) -> bool {
        false
    }

    fn compile_helper(
        &self,
        _spec: &CompiledHelperSpec,
    ) -> Result<CompiledArtifact, FastPathError> {
        Err(FastPathError::Runtime("fast path is disabled".to_string()))
    }

    fn call_compiled(
        &self,
        _cache_key: &str,
        _args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError> {
        Err(FastPathError::Runtime("fast path is disabled".to_string()))
    }
}

/// Structured fast-path promotion, cache, and execution statistics (`P20`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastPathStats {
    /// Pure helper functions compiled/promoted to fast-path artifacts.
    pub promoted_fns: Vec<String>,
    /// Functions already cached and activated in `PathTable` (`FnExecMode::Compiled`).
    pub active_compiled_fns: Vec<String>,
    /// Cache hits observed for fast-path-eligible functions.
    pub cache_hits: u64,
    /// Cache misses observed for fast-path-eligible functions.
    pub cache_misses: u64,
    /// Compiled helper invocations routed through [`HostFastPathHandler`].
    pub compiled_calls: u64,
    /// Compiled helper invocations shadow-verified against `tine_vm`.
    pub shadow_verified_calls: u64,
    /// Functions not promoted or skipped on the fast path, paired with reason `(fn_name, reason)`.
    pub skipped_fns: Vec<(String, String)>,
}

impl FastPathStats {
    fn push_promoted(&mut self, fn_name: &str) {
        self.skipped_fns.retain(|(name, _)| name != fn_name);
        if !self.promoted_fns.iter().any(|n| n == fn_name) {
            self.promoted_fns.push(fn_name.to_string());
        }
    }

    fn push_active(&mut self, fn_name: &str) {
        self.skipped_fns.retain(|(name, _)| name != fn_name);
        if !self.active_compiled_fns.iter().any(|n| n == fn_name) {
            self.active_compiled_fns.push(fn_name.to_string());
        }
    }

    fn push_skipped(&mut self, fn_name: &str, reason: impl Into<String>) {
        let reason = reason.into();
        if let Some(existing) = self.skipped_fns.iter_mut().find(|(n, _)| n == fn_name) {
            existing.1 = reason;
        } else {
            self.skipped_fns.push((fn_name.to_string(), reason));
        }
    }

    /// Formats a concise single-line summary suitable for verbose CLI reporting (`-v`).
    pub fn format_summary(&self) -> String {
        format!(
            "promoted={:?} active={:?} cache_hits={} cache_misses={} compiled_calls={} shadow_verified={} skipped={:?}",
            self.promoted_fns,
            self.active_compiled_fns,
            self.cache_hits,
            self.cache_misses,
            self.compiled_calls,
            self.shadow_verified_calls,
            self.skipped_fns,
        )
    }
}

impl std::fmt::Display for FastPathStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format_summary())
    }
}

/// Shared T7 fast-path coordinator owning cache, [`CompiledHelperRunner`], and [`ShadowVerifier`].
#[derive(Clone)]
pub struct FastPathManager {
    config: FastPathConfig,
    runner: Arc<dyn CompiledHelperRunner>,
    verifier: Arc<Mutex<ShadowVerifier>>,
    stats: Arc<Mutex<FastPathStats>>,
    pending_jobs: Arc<Mutex<Vec<JoinHandle<()>>>>,
    in_flight: Arc<Mutex<HashSet<String>>>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for FastPathManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastPathManager")
            .field("config", &self.config)
            .field("runner", &self.runner.runner_id())
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl FastPathManager {
    /// Creates a [`FastPathManager`], failing fast if `--fast-path` is requested without the
    /// `wasm-fastpath` feature or explicit `allow_native_runner` (`--fast-path-native`).
    pub fn new(mut config: FastPathConfig) -> Result<Self, String> {
        if config.enabled && !config.allow_native_runner && !cfg!(feature = "wasm-fastpath") {
            return Err(
                "--fast-path requires a build with the wasm-fastpath feature (or explicit --fast-path-native)"
                    .to_string(),
            );
        }
        let mut warnings = Vec::new();
        if config.enabled
            && let Err(reason) = validate_or_create_private_cache_dir(&config.cache_dir)
        {
            eprintln!("tine warning: disabling fast path: {reason}");
            warnings.push(reason);
            config.enabled = false;
        }
        #[cfg(feature = "wasm-fastpath")]
        let runner: Arc<dyn CompiledHelperRunner> = if !config.enabled {
            Arc::new(DisabledFastPathRunner)
        } else if !config.allow_native_runner {
            Arc::new(WasmFastPathRunner::new(
                &config.cache_dir,
                config.max_memory_bytes,
                config.fuel_limit,
            ))
        } else {
            Arc::new(RustcFastPathRunner::with_limits(
                &config.cache_dir,
                config.timeout_ms,
                config.max_memory_bytes,
            ))
        };
        #[cfg(not(feature = "wasm-fastpath"))]
        let runner: Arc<dyn CompiledHelperRunner> = if !config.enabled {
            Arc::new(DisabledFastPathRunner)
        } else {
            Arc::new(RustcFastPathRunner::with_limits(
                &config.cache_dir,
                config.timeout_ms,
                config.max_memory_bytes,
            ))
        };
        let mut mgr = Self::with_runner(config, runner);
        mgr.warnings.extend(warnings);
        Ok(mgr)
    }

    pub fn with_runner(mut config: FastPathConfig, runner: Arc<dyn CompiledHelperRunner>) -> Self {
        let mut warnings = Vec::new();
        if config.enabled
            && let Err(reason) = validate_or_create_private_cache_dir(&config.cache_dir)
        {
            eprintln!("tine warning: disabling fast path: {reason}");
            warnings.push(reason);
            config.enabled = false;
        }
        let verifier = Arc::new(Mutex::new(ShadowVerifier::new(
            config.shadow_calls,
            &config.cache_dir,
        )));
        Self {
            config,
            runner,
            verifier,
            stats: Arc::new(Mutex::new(FastPathStats::default())),
            pending_jobs: Arc::new(Mutex::new(Vec::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            warnings,
        }
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn config(&self) -> &FastPathConfig {
        &self.config
    }

    pub fn runner(&self) -> &Arc<dyn CompiledHelperRunner> {
        &self.runner
    }

    pub fn runner_id(&self) -> &str {
        self.runner.runner_id()
    }

    pub fn verifier(&self) -> &Arc<Mutex<ShadowVerifier>> {
        &self.verifier
    }

    /// Returns a snapshot of accumulated fast-path promotion, cache, and execution stats.
    pub fn stats(&self) -> FastPathStats {
        self.stats.lock().expect("fastpath stats lock").clone()
    }

    /// Resets accumulated fast-path stats (useful when measuring a fresh run).
    pub fn reset_stats(&self) {
        *self.stats.lock().expect("fastpath stats lock") = FastPathStats::default();
    }

    /// Records skip reasons for functions in `fn_fuel_stats` that were not selected as promotion
    /// candidates (e.g., impure or below `min_call_fuel` / `min_run_share` thresholds).
    pub fn record_non_promoted_stats(&self, fn_fuel_stats: &[FnFuelStats], total_run_fuel: u64) {
        if !self.config.enabled {
            return;
        }
        let mut stats = self.stats.lock().expect("fastpath stats lock");
        for st in fn_fuel_stats {
            if st.name.starts_with("__") || st.name == "run" {
                continue;
            }
            if stats.active_compiled_fns.iter().any(|n| n == &st.name)
                || stats.promoted_fns.iter().any(|n| n == &st.name)
            {
                continue;
            }
            if !st.is_pure_fastpath_eligible {
                stats.push_skipped(&st.name, "not pure fast-path eligible");
                continue;
            }
            if st.calls == 0 {
                stats.push_skipped(&st.name, "not called during run");
                continue;
            }
            let run_share = if total_run_fuel == 0 {
                0.0
            } else {
                st.total_fuel as f64 / total_run_fuel as f64
            };
            if st.max_single_call_fuel < self.config.min_call_fuel
                && run_share < self.config.min_run_share
            {
                stats.push_skipped(
                    &st.name,
                    format!(
                        "below promotion threshold (max_call_fuel={} < {}, run_share={:.1}% < {:.1}%)",
                        st.max_single_call_fuel,
                        self.config.min_call_fuel,
                        run_share * 100.0,
                        self.config.min_run_share * 100.0,
                    ),
                );
            }
        }
    }

    pub fn is_blacklisted(&self, cache_key: &str) -> bool {
        self.verifier
            .lock()
            .expect("verifier lock")
            .is_blacklisted(cache_key)
    }

    pub fn bug_reports(&self) -> Vec<BugReport> {
        self.verifier
            .lock()
            .expect("verifier lock")
            .bug_reports()
            .to_vec()
    }

    /// Computes `(fn_idx -> cache_key)` for all `is_pure_fastpath_eligible` functions in `module`.
    pub fn compute_fn_cache_keys(
        &self,
        module: &BcModule,
        bundle: &SourceBundle,
    ) -> HashMap<FnIdx, String> {
        let rustc_ver = rustc_version_string();
        let mut out = HashMap::new();
        for f in &module.functions {
            if !f.is_pure_fastpath_eligible {
                continue;
            }
            if let Some((fn_src, callees)) = extract_fn_and_callee_sources(module, bundle, f.id) {
                let callee_refs: Vec<&str> = callees.iter().map(String::as_str).collect();
                let key = compute_cache_key(&fn_src, &callee_refs, TINE_STD_VERSION, rustc_ver);
                out.insert(f.id, key);
            }
        }
        out
    }

    /// Builds a frozen [`PathTable`] at session `start` from currently cached, non-blacklisted modules.
    pub fn build_path_table(
        &self,
        module: &BcModule,
        bundle: &SourceBundle,
    ) -> (PathTable, HashMap<FnIdx, String>) {
        let mut table = PathTable::all_vm(module.functions.len());
        let keys = self.compute_fn_cache_keys(module, bundle);
        if !self.config.enabled {
            return (table, keys);
        }

        let mut active_names: Vec<String> = Vec::new();
        let mut skipped: Vec<(String, String)> = Vec::new();
        let mut hits = 0u64;
        let mut misses = 0u64;

        {
            let verifier = self.verifier.lock().expect("verifier lock");
            for f in &module.functions {
                if !f.is_pure_fastpath_eligible {
                    if !f.name.starts_with("__") && f.name != "run" {
                        skipped.push((f.name.clone(), "not pure fast-path eligible".to_string()));
                    }
                    continue;
                }
                let Some(cache_key) = keys.get(&f.id) else {
                    skipped.push((f.name.clone(), "source span unavailable".to_string()));
                    continue;
                };
                if verifier.is_blacklisted(cache_key) {
                    skipped.push((
                        f.name.clone(),
                        "blacklisted due to shadow mismatch".to_string(),
                    ));
                } else if self.runner.is_cached(cache_key) {
                    hits += 1;
                    let _ = table.set_mode(f.id, FnExecMode::Compiled);
                    active_names.push(f.name.clone());
                } else {
                    misses += 1;
                    skipped.push((f.name.clone(), "cache miss (not yet compiled)".to_string()));
                }
            }
        }

        let mut stats = self.stats.lock().expect("fastpath stats lock");
        stats.cache_hits += hits;
        stats.cache_misses += misses;
        for name in active_names {
            stats.push_active(&name);
        }
        for (name, reason) in skipped {
            stats.push_skipped(&name, reason);
        }

        (table, keys)
    }

    /// Verifies that every `Compiled` entry in a restored [`PathTable`] is available & non-blacklisted
    /// (compiling missing entries if needed, or returning an error if unavailable/blacklisted).
    pub fn ensure_restored_path_table(
        &self,
        path_table: &PathTable,
        module: &BcModule,
        bundle: &SourceBundle,
    ) -> Result<HashMap<FnIdx, String>, FastPathError> {
        let keys = self.compute_fn_cache_keys(module, bundle);
        for (idx, mode) in path_table.modes.iter().enumerate() {
            if *mode != FnExecMode::Compiled {
                continue;
            }
            let fn_idx = idx as FnIdx;
            let cache_key = keys.get(&fn_idx).ok_or_else(|| {
                FastPathError::Runtime(format!(
                    "restored snapshot marks fn_idx {fn_idx} as Compiled without source key"
                ))
            })?;
            if self.is_blacklisted(cache_key) {
                return Err(FastPathError::Runtime(format!(
                    "restored snapshot references blacklisted compiled helper `{cache_key}`"
                )));
            }
            if !self.runner.is_cached(cache_key) {
                let f = &module.functions[idx];
                let spec = CompiledHelperSpec {
                    cache_key: cache_key.clone(),
                    fn_idx,
                    fn_name: f.name.clone(),
                    param_tys: f.param_tys.clone(),
                    ret_ty: f.ret_ty.clone(),
                    module: module.clone(),
                    bundle: bundle.clone(),
                };
                self.runner.compile_helper(&spec)?;
            }
        }
        Ok(keys)
    }

    /// Synchronously detects and compiles hot pure candidates (deterministic for tests).
    pub fn promote_candidates_blocking(
        &self,
        module: &BcModule,
        bundle: &SourceBundle,
        stats: &[FnFuelStats],
        total_run_fuel: u64,
    ) -> Vec<Result<CompiledArtifact, FastPathError>> {
        self.record_non_promoted_stats(stats, total_run_fuel);
        let candidates = detect_candidates(stats, total_run_fuel, &self.config);
        if candidates.is_empty() {
            return Vec::new();
        }
        let keys = self.compute_fn_cache_keys(module, bundle);
        let mut results = Vec::new();
        for cand in candidates {
            let Some(cache_key) = keys.get(&cand.fn_idx).cloned() else {
                self.stats
                    .lock()
                    .expect("fastpath stats lock")
                    .push_skipped(&cand.fn_name, "source span unavailable");
                continue;
            };
            if self.is_blacklisted(&cache_key) {
                self.stats
                    .lock()
                    .expect("fastpath stats lock")
                    .push_skipped(&cand.fn_name, "blacklisted due to shadow mismatch");
                continue;
            }
            if self.runner.is_cached(&cache_key) {
                continue;
            }
            let Some(f) = module.functions.get(cand.fn_idx as usize) else {
                continue;
            };
            let spec = CompiledHelperSpec {
                cache_key,
                fn_idx: cand.fn_idx,
                fn_name: f.name.clone(),
                param_tys: f.param_tys.clone(),
                ret_ty: f.ret_ty.clone(),
                module: module.clone(),
                bundle: bundle.clone(),
            };
            let res = self.runner.compile_helper(&spec);
            {
                let mut fp_stats = self.stats.lock().expect("fastpath stats lock");
                match &res {
                    Ok(_) => fp_stats.push_promoted(&f.name),
                    Err(e) => fp_stats.push_skipped(&f.name, format!("compile failed: {e:?}")),
                }
            }
            results.push(res);
        }
        results
    }

    /// Schedules hot pure candidates for off-critical-path background compilation (§4.5).
    pub fn schedule_candidates_background(
        &self,
        module: &BcModule,
        bundle: &SourceBundle,
        stats: &[FnFuelStats],
        total_run_fuel: u64,
    ) {
        self.record_non_promoted_stats(stats, total_run_fuel);
        let candidates = detect_candidates(stats, total_run_fuel, &self.config);
        if candidates.is_empty() {
            return;
        }
        let keys = self.compute_fn_cache_keys(module, bundle);
        for cand in candidates {
            let Some(cache_key) = keys.get(&cand.fn_idx).cloned() else {
                self.stats
                    .lock()
                    .expect("fastpath stats lock")
                    .push_skipped(&cand.fn_name, "source span unavailable");
                continue;
            };
            if self.is_blacklisted(&cache_key) {
                self.stats
                    .lock()
                    .expect("fastpath stats lock")
                    .push_skipped(&cand.fn_name, "blacklisted due to shadow mismatch");
                continue;
            }
            if self.runner.is_cached(&cache_key) {
                continue;
            }
            {
                let mut inf = self.in_flight.lock().expect("in_flight lock");
                if !inf.insert(cache_key.clone()) {
                    continue;
                }
            }
            let Some(f) = module.functions.get(cand.fn_idx as usize).cloned() else {
                continue;
            };
            let fn_name_for_stats = f.name.clone();
            let spec = CompiledHelperSpec {
                cache_key: cache_key.clone(),
                fn_idx: cand.fn_idx,
                fn_name: f.name,
                param_tys: f.param_tys,
                ret_ty: f.ret_ty,
                module: module.clone(),
                bundle: bundle.clone(),
            };
            let runner = Arc::clone(&self.runner);
            let in_flight = Arc::clone(&self.in_flight);
            let fp_stats_arc = Arc::clone(&self.stats);
            let handle = std::thread::spawn(move || {
                let res = runner.compile_helper(&spec);
                {
                    let mut fp_stats = fp_stats_arc.lock().expect("fastpath stats lock");
                    match &res {
                        Ok(_) => fp_stats.push_promoted(&fn_name_for_stats),
                        Err(e) => fp_stats
                            .push_skipped(&fn_name_for_stats, format!("compile failed: {e:?}")),
                    }
                }
                in_flight.lock().expect("in_flight lock").remove(&cache_key);
            });
            self.pending_jobs.lock().expect("jobs lock").push(handle);
        }
    }

    /// Waits for all background fast-path compilation tasks to finish.
    pub fn wait_for_compilations(&self) {
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.pending_jobs.lock().expect("jobs lock");
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }

    /// Constructs a [`HostFastPathHandler`] bound to a specific session's module and cache keys.
    pub fn handler_for_session(
        &self,
        module: impl Into<Arc<BcModule>>,
        fn_keys: HashMap<FnIdx, String>,
        vm_limits: VmLimits,
    ) -> HostFastPathHandler {
        HostFastPathHandler {
            module: module.into(),
            fn_keys,
            vm_limits,
            runner: Arc::clone(&self.runner),
            verifier: Arc::clone(&self.verifier),
            stats: Arc::clone(&self.stats),
        }
    }
}

/// [`tine_vm::FastPathHandler`] implementation wiring [`CompiledHelperRunner`] + [`ShadowVerifier`].
pub struct HostFastPathHandler {
    module: Arc<BcModule>,
    fn_keys: HashMap<FnIdx, String>,
    vm_limits: VmLimits,
    runner: Arc<dyn CompiledHelperRunner>,
    verifier: Arc<Mutex<ShadowVerifier>>,
    stats: Arc<Mutex<FastPathStats>>,
}

impl HostFastPathHandler {
    /// Returns a snapshot of accumulated fast-path stats for the owning [`FastPathManager`].
    pub fn stats(&self) -> FastPathStats {
        self.stats.lock().expect("fastpath stats lock").clone()
    }
}

impl FastPathHandler for HostFastPathHandler {
    fn call_compiled(
        &mut self,
        fn_idx: FnIdx,
        args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError> {
        self.call_compiled_with_budget(
            fn_idx,
            args,
            self.vm_limits.max_fuel,
            self.vm_limits.max_memory_bytes,
        )
        .map(|(v, _)| v)
    }

    fn call_compiled_with_budget(
        &mut self,
        fn_idx: FnIdx,
        args: &[TineJsonValue],
        remaining_fuel: u64,
        remaining_memory_bytes: u64,
    ) -> Result<(TineJsonValue, u64), FastPathError> {
        let Some(cache_key) = self.fn_keys.get(&fn_idx).cloned() else {
            return run_fn_in_vm_arc(Arc::clone(&self.module), fn_idx, args, &self.vm_limits)
                .map(|v| (v, 1));
        };

        let (outcome, fuel) = {
            let mut verifier = self.verifier.lock().expect("verifier lock");
            verifier.verify_and_run_with_budget(
                self.runner.as_ref(),
                &self.module,
                fn_idx,
                &cache_key,
                args,
                &self.vm_limits,
                remaining_fuel,
                remaining_memory_bytes,
            )
        };
        let fn_name = self
            .module
            .functions
            .get(fn_idx as usize)
            .map(|f| f.name.as_str())
            .unwrap_or("unknown");
        let res = match outcome {
            ShadowOutcome::Matched(res) => {
                let mut stats = self.stats.lock().expect("fastpath stats lock");
                stats.compiled_calls += 1;
                stats.shadow_verified_calls += 1;
                res
            }
            ShadowOutcome::CompiledOnly(res) => {
                let mut stats = self.stats.lock().expect("fastpath stats lock");
                stats.compiled_calls += 1;
                res
            }
            ShadowOutcome::Mismatched {
                vm_result, report, ..
            } => {
                let mut stats = self.stats.lock().expect("fastpath stats lock");
                stats.compiled_calls += 1;
                stats.shadow_verified_calls += 1;
                stats.push_skipped(&report.fn_name, "shadow verification mismatch (blacklisted)");
                vm_result
            }
            ShadowOutcome::AlreadyBlacklisted { vm_result } => {
                let mut stats = self.stats.lock().expect("fastpath stats lock");
                stats.push_skipped(fn_name, "blacklisted due to shadow mismatch");
                vm_result
            }
        };
        res.map(|v| (v, fuel))
    }
}
