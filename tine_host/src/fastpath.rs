//! T7 §4.5 compiled pure-helper fast path with content-addressed caching,
//! frozen `PathTable`s, `rustc --edition 2024 -C overflow-checks=yes` compilation,
//! 20-call shadow verification, permanent blacklisting, and structured bug reports.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tine_bc::{BcEnumDesc, BcFunction, BcModule, BcStructDesc, FnIdx};
use tine_check::hir::{CapTyKind, CheckedTy};
use tine_syntax::ast::{Item, ModDef};
use tine_std::json::Value as TineJsonValue;
use tine_vm::{
    FastPathError, FastPathHandler, FnExecMode, FnFuelStats, PathTable, Vm, VmLimits, VmOutcome,
    json_to_typed_value, value_to_json,
};

/// Default single-call fuel threshold for promoting a pure helper (`§4.5`).
pub const DEFAULT_MIN_CALL_FUEL: u64 = 10_000_000;
/// Default run-fuel share threshold for promoting a pure helper (`§4.5`).
pub const DEFAULT_MIN_RUN_SHARE: f64 = 0.50;
/// Default number of initial calls verified via shadow execution (`§4.5`).
pub const DEFAULT_SHADOW_CALLS: usize = 20;

/// Workspace `tine_std` version included in fast-path cache keys.
pub const TINE_STD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Configuration for the T7 compiled fast path (`§4.5`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FastPathConfig {
    pub enabled: bool,
    pub min_call_fuel: u64,
    pub min_run_share: f64,
    pub shadow_calls: usize,
    pub cache_dir: PathBuf,
}

impl Default for FastPathConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_call_fuel: DEFAULT_MIN_CALL_FUEL,
            min_run_share: DEFAULT_MIN_RUN_SHARE,
            shadow_calls: DEFAULT_SHADOW_CALLS,
            cache_dir: std::env::temp_dir().join("tine_fastpath_cache"),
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
}

struct HelperProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl HelperProcess {
    fn spawn(bin_path: &Path) -> Result<Self, FastPathError> {
        let mut child = Command::new(bin_path)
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
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    fn call(&mut self, args: &[TineJsonValue]) -> Result<TineJsonValue, FastPathError> {
        let payload = TineJsonValue::Array(args.to_vec());
        let line = tine_std::json::to_string(&payload);
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| {
                FastPathError::Runtime(format!("failed writing to fastpath helper: {e}"))
            })?;

        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).map_err(|e| {
            FastPathError::Runtime(format!("failed reading from fastpath helper: {e}"))
        })?;
        if n == 0 {
            return Err(FastPathError::Runtime(
                "compiled fastpath helper exited unexpectedly".into(),
            ));
        }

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

/// Real `rustc --edition 2024 -C overflow-checks=yes` compiler & pooled runner linked against `tine_std`.
pub struct RustcFastPathRunner {
    cache_dir: PathBuf,
    tine_std_rlib: Mutex<Option<(PathBuf, PathBuf)>>,
    artifacts: RwLock<HashMap<String, PathBuf>>,
    workers: Mutex<HashMap<String, HelperProcess>>,
    compile_lock: Mutex<()>,
}

impl RustcFastPathRunner {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        let cache_dir = cache_dir.into();
        let _ = fs::create_dir_all(&cache_dir);
        Self {
            cache_dir,
            tine_std_rlib: Mutex::new(None),
            artifacts: RwLock::new(HashMap::new()),
            workers: Mutex::new(HashMap::new()),
            compile_lock: Mutex::new(()),
        }
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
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

    fn resolve_tine_std(&self) -> Result<(PathBuf, PathBuf), FastPathError> {
        let mut guard = self.tine_std_rlib.lock().expect("tine_std lock");
        if let Some(ref found) = *guard {
            return Ok(found.clone());
        }
        let found = locate_tine_std_rlib().ok_or_else(|| {
            FastPathError::Runtime(
                "could not locate compiled `libtine_std-*.rlib` for fast-path linking".into(),
            )
        })?;
        *guard = Some(found.clone());
        Ok(found)
    }
}

impl CompiledHelperRunner for RustcFastPathRunner {
    fn runner_id(&self) -> &str {
        "rustc-native-v1"
    }

    fn is_cached(&self, cache_key: &str) -> bool {
        if self
            .artifacts
            .read()
            .expect("artifacts lock")
            .contains_key(cache_key)
        {
            return true;
        }
        self.bin_path_for(cache_key).is_file()
    }

    fn compile_helper(
        &self,
        spec: &CompiledHelperSpec,
    ) -> Result<CompiledArtifact, FastPathError> {
        let bin_path = self.bin_path_for(&spec.cache_key);
        if bin_path.is_file() {
            self.artifacts
                .write()
                .expect("artifacts lock")
                .insert(spec.cache_key.clone(), bin_path.clone());
            return Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: self.runner_id().to_string(),
                artifact_path: bin_path,
            });
        }

        let _compile_guard = self.compile_lock.lock().expect("compile lock");
        if bin_path.is_file() {
            self.artifacts
                .write()
                .expect("artifacts lock")
                .insert(spec.cache_key.clone(), bin_path.clone());
            return Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: self.runner_id().to_string(),
                artifact_path: bin_path,
            });
        }

        let (rlib_path, deps_dir) = self.resolve_tine_std()?;
        let src_path = self.src_path_for(&spec.cache_key);
        if let Some(p) = src_path.parent() {
            fs::create_dir_all(p)
                .map_err(|e| FastPathError::Runtime(format!("create src cache dir failed: {e}")))?;
        }
        if let Some(p) = bin_path.parent() {
            fs::create_dir_all(p)
                .map_err(|e| FastPathError::Runtime(format!("create bin cache dir failed: {e}")))?;
        }

        let generated_rs = generate_fastpath_rust_source(spec)?;
        fs::write(&src_path, &generated_rs).map_err(|e| {
            FastPathError::Runtime(format!("failed writing fastpath helper source: {e}"))
        })?;

        let tmp_bin = bin_path.with_extension("tmp");
        let output = Command::new("rustc")
            .arg("--edition")
            .arg("2024")
            .arg("-C")
            .arg("overflow-checks=yes")
            .arg("-O")
            .arg("--extern")
            .arg(format!("tine_std={}", rlib_path.display()))
            .arg("-L")
            .arg(format!("dependency={}", deps_dir.display()))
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

        fs::rename(&tmp_bin, &bin_path).map_err(|e| {
            FastPathError::Runtime(format!("failed installing compiled fastpath binary: {e}"))
        })?;

        self.artifacts
            .write()
            .expect("artifacts lock")
            .insert(spec.cache_key.clone(), bin_path.clone());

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
        let bin_path = {
            let guard = self.artifacts.read().expect("artifacts lock");
            guard
                .get(cache_key)
                .cloned()
                .unwrap_or_else(|| self.bin_path_for(cache_key))
        };
        if !bin_path.is_file() {
            return Err(FastPathError::Runtime(format!(
                "compiled fastpath helper `{cache_key}` not found in cache"
            )));
        }

        let mut workers = self.workers.lock().expect("workers lock");
        let need_spawn = !workers.contains_key(cache_key);
        if need_spawn {
            let proc = HelperProcess::spawn(&bin_path)?;
            workers.insert(cache_key.to_string(), proc);
        }

        let proc = workers.get_mut(cache_key).expect("worker inserted");
        match proc.call(args) {
            Ok(val) => Ok(val),
            Err(FastPathError::Panic(p)) => Err(FastPathError::Panic(p)),
            Err(FastPathError::Limit(l)) => Err(FastPathError::Limit(l)),
            Err(FastPathError::Runtime(msg)) => {
                // Respawn once if the helper process died unexpectedly, else propagate.
                if msg.contains("exited unexpectedly") || msg.contains("failed writing") {
                    workers.remove(cache_key);
                    let mut fresh = HelperProcess::spawn(&bin_path)?;
                    let res = fresh.call(args);
                    workers.insert(cache_key.to_string(), fresh);
                    res
                } else {
                    Err(FastPathError::Runtime(msg))
                }
            }
        }
    }
}

/// Optional Wasmtime-backed compiled helper adapter (`--features wasm-fastpath`, §4.5).
#[cfg(feature = "wasm-fastpath")]
pub struct WasmFastPathRunner {
    cache_dir: PathBuf,
    memory_limit_bytes: u64,
    fuel_limit: u64,
}

#[cfg(feature = "wasm-fastpath")]
impl WasmFastPathRunner {
    pub fn new(cache_dir: impl Into<PathBuf>, memory_limit_bytes: u64, fuel_limit: u64) -> Self {
        let cache_dir = cache_dir.into();
        let _ = fs::create_dir_all(&cache_dir);
        Self {
            cache_dir,
            memory_limit_bytes,
            fuel_limit,
        }
    }

    pub fn memory_limit_bytes(&self) -> u64 {
        self.memory_limit_bytes
    }

    pub fn fuel_limit(&self) -> u64 {
        self.fuel_limit
    }

    fn wasm_path_for(&self, cache_key: &str) -> PathBuf {
        self.cache_dir
            .join("wasm")
            .join(format!("{}.wasm", sanitize_key(cache_key)))
    }
}

#[cfg(feature = "wasm-fastpath")]
impl CompiledHelperRunner for WasmFastPathRunner {
    fn runner_id(&self) -> &str {
        "wasm32-wasmtime-v1"
    }

    fn is_cached(&self, cache_key: &str) -> bool {
        self.wasm_path_for(cache_key).is_file()
    }

    fn compile_helper(
        &self,
        spec: &CompiledHelperSpec,
    ) -> Result<CompiledArtifact, FastPathError> {
        let target_check = Command::new("rustc")
            .args(["--target", "wasm32-unknown-unknown", "--print", "sysroot"])
            .output()
            .map_err(|e| FastPathError::Runtime(format!("failed probing rustc target: {e}")))?;
        if !target_check.status.success() {
            return Err(FastPathError::Runtime(
                "wasm32-unknown-unknown target is not installed on this toolchain".into(),
            ));
        }
        Err(FastPathError::Runtime(format!(
            "wasm-fastpath runtime requires Wasmtime engine integration for `{}`",
            spec.fn_name
        )))
    }

    fn call_compiled(
        &self,
        cache_key: &str,
        _args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError> {
        Err(FastPathError::Runtime(format!(
            "wasm-fastpath module `{cache_key}` cannot execute without Wasmtime engine"
        )))
    }
}

fn sanitize_key(key: &str) -> String {
    key.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

fn locate_tine_std_rlib() -> Option<(PathBuf, PathBuf)> {
    let mut candidate_deps = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidate_deps.push(dir.to_path_buf());
        candidate_deps.push(dir.join("deps"));
        if let Some(parent) = dir.parent() {
            candidate_deps.push(parent.to_path_buf());
            candidate_deps.push(parent.join("deps"));
        }
    }
    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        let ws = Path::new(manifest).parent()?;
        candidate_deps.push(ws.join("target").join("debug").join("deps"));
        candidate_deps.push(ws.join("target").join("release").join("deps"));
    }

    for deps_dir in candidate_deps {
        if !deps_dir.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&deps_dir) else {
            continue;
        };
        let mut best: Option<(SystemTime, PathBuf)> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with("libtine_std-") && name.ends_with(".rlib") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(UNIX_EPOCH);
                if best.as_ref().is_none_or(|(bt, _)| mtime > *bt) {
                    best = Some((mtime, path));
                }
            }
        }
        if let Some((_, rlib)) = best {
            return Some((rlib, deps_dir));
        }
    }
    None
}

// ── Rust Source Generation for Compiled Pure Helpers ─────────────────────

fn generate_fastpath_rust_source(spec: &CompiledHelperSpec) -> Result<String, FastPathError> {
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
    let rewritten = apply_span_edits(src, edits);
    strip_display_derive(&rewritten)
}

fn rewrite_lib_source_for_rustc(src: &str) -> String {
    let stripped = strip_display_derive(src);
    // Inside `pub mod lib { pub mod <name> { ... } }`, rewrite `use lib::` -> `use crate::lib::`.
    let parsed = tine_syntax::parse(&stripped);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    collect_lib_use_edits(&parsed.program.items, &stripped, &mut edits);
    apply_span_edits(&stripped, edits)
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

fn strip_display_derive(src: &str) -> String {
    let parsed = tine_syntax::parse(src);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for item in &parsed.program.items {
        let (attrs, enum_def) = match item {
            Item::Struct(s) => (&s.attrs, None),
            Item::Enum(e) => (&e.attrs, Some(e)),
            _ => continue,
        };
        for attr in attrs {
            if attr.name == "derive"
                && let Some(items) = attr.meta_list_items()
                && items.iter().any(|it| it == "Display")
            {
                let kept: Vec<String> = items.into_iter().filter(|it| it != "Display").collect();
                let replacement = if kept.is_empty() {
                    String::new()
                } else {
                    format!("#[derive({})]", kept.join(", "))
                };
                edits.push((attr.span.start as usize, attr.span.end as usize, replacement));
                if let Some(ed) = enum_def
                    && ed.variants.iter().all(|v| {
                        matches!(v.kind, tine_syntax::ast::StructKind::Unit)
                    })
                {
                    let mut arms = String::new();
                    for v in &ed.variants {
                        let _ = writeln!(
                            arms,
                            "            {}::{} => f.write_str(\"{}\"),",
                            ed.name, v.name, v.name
                        );
                    }
                    let impl_block = format!(
                        "\nimpl ::std::fmt::Display for {} {{\n    fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {{\n        match self {{\n{arms}        }}\n    }}\n}}\n",
                        ed.name
                    );
                    edits.push((ed.span.end as usize, ed.span.end as usize, impl_block));
                }
            }
        }
    }
    apply_span_edits(src, edits)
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
            CheckedTy::I32 => "i32".to_string(),
            CheckedTy::I64 => "i64".to_string(),
            CheckedTy::U8 => "u8".to_string(),
            CheckedTy::U32 => "u32".to_string(),
            CheckedTy::U64 => "u64".to_string(),
            CheckedTy::Usize => "usize".to_string(),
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
            CheckedTy::I32 | CheckedTy::U8 | CheckedTy::U32 => {
                out.push_str("        ::tine_std::json::Value::Int(*val as i64)\n")
            }
            CheckedTy::I64 => out.push_str("        ::tine_std::json::Value::Int(*val)\n"),
            CheckedTy::U64 | CheckedTy::Usize => out.push_str(
                "        if let Ok(i) = i64::try_from(*val) { ::tine_std::json::Value::Int(i) } else { ::tine_std::json::Value::String(val.to_string()) }\n",
            ),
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
            CheckedTy::I32 => out.push_str(
                "        let i = v.as_i64().ok_or_else(|| \"expected i32\".to_string())?;\n        i32::try_from(i).map_err(|_| \"i32 overflow\".to_string())\n",
            ),
            CheckedTy::I64 => out.push_str(
                "        v.as_i64().ok_or_else(|| \"expected i64\".to_string())\n",
            ),
            CheckedTy::U8 => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u8\".to_string())?;\n        u8::try_from(u).map_err(|_| \"u8 overflow\".to_string())\n",
            ),
            CheckedTy::U32 => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u32\".to_string())?;\n        u32::try_from(u).map_err(|_| \"u32 overflow\".to_string())\n",
            ),
            CheckedTy::U64 => out.push_str(
                "        v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected u64\".to_string())\n",
            ),
            CheckedTy::Usize => out.push_str(
                "        let u = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).ok_or_else(|| \"expected usize\".to_string())?;\n        usize::try_from(u).map_err(|_| \"usize overflow\".to_string())\n",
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
        let fn_name = module
            .functions
            .get(fn_idx as usize)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| format!("fn_{fn_idx}"));

        if self.is_blacklisted(cache_key) {
            let vm_result = run_fn_in_vm(module, fn_idx, args, vm_limits);
            return ShadowOutcome::AlreadyBlacklisted { vm_result };
        }

        let compiled_res = runner.call_compiled(cache_key, args);
        if !self.needs_shadow(cache_key) {
            return ShadowOutcome::CompiledOnly(compiled_res);
        }

        let vm_res = run_fn_in_vm(module, fn_idx, args, vm_limits);
        if results_match(&compiled_res, &vm_res) {
            *self.verified_counts.entry(cache_key.to_string()).or_insert(0) += 1;
            ShadowOutcome::Matched(compiled_res)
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
            ShadowOutcome::Mismatched {
                report,
                vm_result: vm_res,
            }
        }
    }

    fn record_bug_report(&mut self, report: BugReport) {
        let seq = self.bug_reports.len() + 1;
        let dir = self.cache_dir.join("bug_reports");
        if fs::create_dir_all(&dir).is_ok() {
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

    let mut vm = Vm::new_at_fn(module.clone(), fn_idx, Vec::new(), false, limits.clone(), false)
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
    let _ = fs::create_dir_all(cache_dir);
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

/// Shared T7 fast-path coordinator owning cache, [`CompiledHelperRunner`], and [`ShadowVerifier`].
#[derive(Clone)]
pub struct FastPathManager {
    config: FastPathConfig,
    runner: Arc<dyn CompiledHelperRunner>,
    verifier: Arc<Mutex<ShadowVerifier>>,
    pending_jobs: Arc<Mutex<Vec<JoinHandle<()>>>>,
    in_flight: Arc<Mutex<HashSet<String>>>,
}

impl std::fmt::Debug for FastPathManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastPathManager")
            .field("config", &self.config)
            .field("runner", &self.runner.runner_id())
            .finish()
    }
}

impl FastPathManager {
    pub fn new(config: FastPathConfig) -> Self {
        let runner = Arc::new(RustcFastPathRunner::new(&config.cache_dir));
        Self::with_runner(config, runner)
    }

    pub fn with_runner(config: FastPathConfig, runner: Arc<dyn CompiledHelperRunner>) -> Self {
        let verifier = Arc::new(Mutex::new(ShadowVerifier::new(
            config.shadow_calls,
            &config.cache_dir,
        )));
        Self {
            config,
            runner,
            verifier,
            pending_jobs: Arc::new(Mutex::new(Vec::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn config(&self) -> &FastPathConfig {
        &self.config
    }

    pub fn runner(&self) -> &Arc<dyn CompiledHelperRunner> {
        &self.runner
    }

    pub fn verifier(&self) -> &Arc<Mutex<ShadowVerifier>> {
        &self.verifier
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

        let verifier = self.verifier.lock().expect("verifier lock");
        for (fn_idx, cache_key) in &keys {
            if !verifier.is_blacklisted(cache_key) && self.runner.is_cached(cache_key) {
                let _ = table.set_mode(*fn_idx, FnExecMode::Compiled);
            }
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
        let candidates = detect_candidates(stats, total_run_fuel, &self.config);
        if candidates.is_empty() {
            return Vec::new();
        }
        let keys = self.compute_fn_cache_keys(module, bundle);
        let mut results = Vec::new();
        for cand in candidates {
            let Some(cache_key) = keys.get(&cand.fn_idx).cloned() else {
                continue;
            };
            if self.is_blacklisted(&cache_key) || self.runner.is_cached(&cache_key) {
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
            results.push(self.runner.compile_helper(&spec));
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
        let candidates = detect_candidates(stats, total_run_fuel, &self.config);
        if candidates.is_empty() {
            return;
        }
        let keys = self.compute_fn_cache_keys(module, bundle);
        for cand in candidates {
            let Some(cache_key) = keys.get(&cand.fn_idx).cloned() else {
                continue;
            };
            if self.is_blacklisted(&cache_key) || self.runner.is_cached(&cache_key) {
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
            let handle = std::thread::spawn(move || {
                let _ = runner.compile_helper(&spec);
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
        module: BcModule,
        fn_keys: HashMap<FnIdx, String>,
        vm_limits: VmLimits,
    ) -> HostFastPathHandler {
        HostFastPathHandler {
            module,
            fn_keys,
            vm_limits,
            runner: Arc::clone(&self.runner),
            verifier: Arc::clone(&self.verifier),
        }
    }
}

/// [`tine_vm::FastPathHandler`] implementation wiring [`CompiledHelperRunner`] + [`ShadowVerifier`].
pub struct HostFastPathHandler {
    module: BcModule,
    fn_keys: HashMap<FnIdx, String>,
    vm_limits: VmLimits,
    runner: Arc<dyn CompiledHelperRunner>,
    verifier: Arc<Mutex<ShadowVerifier>>,
}

impl FastPathHandler for HostFastPathHandler {
    fn call_compiled(
        &mut self,
        fn_idx: FnIdx,
        args: &[TineJsonValue],
    ) -> Result<TineJsonValue, FastPathError> {
        let Some(cache_key) = self.fn_keys.get(&fn_idx).cloned() else {
            return run_fn_in_vm(&self.module, fn_idx, args, &self.vm_limits);
        };

        let mut verifier = self.verifier.lock().expect("verifier lock");
        match verifier.verify_and_run(
            self.runner.as_ref(),
            &self.module,
            fn_idx,
            &cache_key,
            args,
            &self.vm_limits,
        ) {
            ShadowOutcome::Matched(res) | ShadowOutcome::CompiledOnly(res) => res,
            ShadowOutcome::Mismatched { vm_result, .. } => vm_result,
            ShadowOutcome::AlreadyBlacklisted { vm_result } => vm_result,
        }
    }
}
