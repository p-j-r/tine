//! Local capability sandbox serving `cx.repo`, `cx.work`, `cx.clock`, and `cx.rand`
//! inside `tine_host` with strict path/symlink confinement and replay logging.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use globset::Glob;
use tine_std::collections::BTreeMap;
use tine_std::error::{Result, TineError};
use tine_std::host::{HostCallLog, HostCallRecord, HostRequest};
use tine_std::json::Value;

use crate::overlay::{CommitStats, OverlayDiffEntry, OverlayFs, OverlayManifest};

pub use tine_proto::{DEFAULT_CLOCK_SEED, DEFAULT_RAND_SEED};

/// Returns `true` for capabilities handled locally in `tine_host` (Appendix A.4).
pub fn is_local_capability(capability: &str) -> bool {
    matches!(capability, "repo" | "work" | "clock" | "rand")
}

/// Configuration for initializing a session's [`LocalCaps`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCapsConfig {
    pub repo_root: Option<PathBuf>,
    pub work_root: Option<PathBuf>,
    pub clock_seed: u64,
    pub rand_seed: u64,
    pub allow_clock: bool,
    pub allow_rand: bool,
    pub record_replay_log: bool,
}

impl Default for LocalCapsConfig {
    fn default() -> Self {
        Self {
            repo_root: None,
            work_root: None,
            clock_seed: DEFAULT_CLOCK_SEED,
            rand_seed: DEFAULT_RAND_SEED,
            allow_clock: true,
            allow_rand: true,
            record_replay_log: false,
        }
    }
}

/// Session-scoped local capability executor with strict filesystem confinement and replay recording.
#[derive(Debug, Clone)]
pub struct LocalCaps {
    repo_root: Option<PathBuf>,
    work_root: Option<PathBuf>,
    work_overlay: Option<OverlayFs>,
    clock_ms: u64,
    rng_state: u64,
    allow_clock: bool,
    allow_rand: bool,
    record_replay_log: bool,
    log: HostCallLog,
}

impl LocalCaps {
    /// Initializes a new [`LocalCaps`] sandbox, canonicalizing granted `repo_root` and `work_root`.
    pub fn new(config: LocalCapsConfig) -> Result<Self> {
        let repo_root = match config.repo_root {
            Some(p) => Some(canonicalize_root(&p, "repo")?),
            None => None,
        };
        let work_root = match config.work_root {
            Some(p) => Some(canonicalize_root(&p, "work")?),
            None => None,
        };
        Ok(Self {
            repo_root,
            work_root,
            work_overlay: None,
            clock_ms: config.clock_seed,
            rng_state: config.rand_seed,
            allow_clock: config.allow_clock,
            allow_rand: config.allow_rand,
            record_replay_log: config.record_replay_log,
            log: HostCallLog::default(),
        })
    }

    /// Reconstructs a [`LocalCaps`] sandbox from restored session state (for snapshot restore).
    pub fn from_restored(
        repo_root: Option<PathBuf>,
        work_root: Option<PathBuf>,
        clock_ms: u64,
        rng_state: u64,
        allow_clock: bool,
        allow_rand: bool,
        log: HostCallLog,
    ) -> Result<Self> {
        let record = !log.records.is_empty();
        Self::from_restored_with_recording(
            repo_root,
            work_root,
            clock_ms,
            rng_state,
            allow_clock,
            allow_rand,
            log,
            record,
        )
    }

    /// Reconstructs a [`LocalCaps`] sandbox from restored session state with explicit replay-log recording flag.
    #[allow(clippy::too_many_arguments)]
    pub fn from_restored_with_recording(
        repo_root: Option<PathBuf>,
        work_root: Option<PathBuf>,
        clock_ms: u64,
        rng_state: u64,
        allow_clock: bool,
        allow_rand: bool,
        log: HostCallLog,
        record_replay_log: bool,
    ) -> Result<Self> {
        let mut caps = Self::new(LocalCapsConfig {
            repo_root,
            work_root,
            clock_seed: clock_ms,
            rand_seed: rng_state,
            allow_clock,
            allow_rand,
            record_replay_log,
        })?;
        caps.log = log;
        Ok(caps)
    }

    /// Returns `true` when host-call replay recording is enabled for this session.
    pub fn is_recording(&self) -> bool {
        self.record_replay_log
    }

    /// Sets whether host-call replay recording is enabled for this session.
    pub fn with_record_replay_log(mut self, enabled: bool) -> Self {
        self.record_replay_log = enabled;
        self
    }

    /// Attaches a CoW [`OverlayFs`] backing `cx.work` for this session.
    pub fn with_work_overlay(mut self, overlay: OverlayFs) -> Self {
        self.work_overlay = Some(overlay);
        self
    }

    pub fn work_overlay(&self) -> Option<&OverlayFs> {
        self.work_overlay.as_ref()
    }

    pub fn work_overlay_mut(&mut self) -> Option<&mut OverlayFs> {
        self.work_overlay.as_mut()
    }

    pub fn overlay_manifest(&self) -> Option<OverlayManifest> {
        self.work_overlay.as_ref().map(OverlayFs::manifest)
    }

    pub fn overlay_diff(&self) -> Result<Option<Vec<OverlayDiffEntry>>> {
        match &self.work_overlay {
            Some(ov) => Ok(Some(ov.diff()?)),
            None => Ok(None),
        }
    }

    pub fn commit_overlay_to(&self, target_dir: &Path) -> Result<CommitStats> {
        let Some(ref ov) = self.work_overlay else {
            return Err(TineError::InvalidInput(
                "session does not have an active work overlay".into(),
            ));
        };
        ov.commit_to(target_dir)
    }

    pub fn repo_root(&self) -> Option<&Path> {
        self.repo_root.as_deref()
    }

    pub fn work_root(&self) -> Option<&Path> {
        self.work_root.as_deref()
    }

    pub fn clock_ms(&self) -> u64 {
        self.clock_ms
    }

    pub fn rng_state(&self) -> u64 {
        self.rng_state
    }

    pub fn log(&self) -> &HostCallLog {
        &self.log
    }

    /// Appends an external (brain-handled) host call record to the session replay log when recording is active.
    pub fn record_external(&mut self, req: HostRequest, result: Result<Value>) {
        if self.record_replay_log {
            self.log.records.push(HostCallRecord {
                capability: req.capability,
                method: req.method,
                args: req.args,
                result,
            });
        }
    }

    /// Dispatches a local capability request (`repo`, `work`, `clock`, `rand`) and records it when recording is active.
    pub fn dispatch(&mut self, req: &HostRequest) -> Result<Value> {
        let res = self.dispatch_inner(req);
        if self.record_replay_log {
            self.log.records.push(HostCallRecord {
                capability: req.capability.clone(),
                method: req.method.clone(),
                args: req.args.clone(),
                result: res.clone(),
            });
        }
        res
    }

    fn dispatch_inner(&mut self, req: &HostRequest) -> Result<Value> {
        match req.capability.as_str() {
            "repo" => {
                let Some(ref root) = self.repo_root else {
                    return Err(TineError::PermissionDenied(
                        "cx.repo is not granted for this session".into(),
                    ));
                };
                handle_fs(root, false, &req.method, &req.args)
            }
            "work" => {
                if let Some(ref mut overlay) = self.work_overlay {
                    return overlay.handle_fs(&req.method, &req.args);
                }
                let Some(ref root) = self.work_root else {
                    return Err(TineError::PermissionDenied(
                        "cx.work is not granted for this session".into(),
                    ));
                };
                handle_fs(root, true, &req.method, &req.args)
            }
            "clock" => {
                if !self.allow_clock {
                    return Err(TineError::PermissionDenied(
                        "cx.clock is not granted for this session".into(),
                    ));
                }
                match req.method.as_str() {
                    "now" => {
                        let val = self.clock_ms;
                        self.clock_ms = self.clock_ms.wrapping_add(1);
                        Ok(Value::Int(val as i64))
                    }
                    other => Err(TineError::Host(format!("unknown clock method: {other}"))),
                }
            }
            "rand" => {
                if !self.allow_rand {
                    return Err(TineError::PermissionDenied(
                        "cx.rand is not granted for this session".into(),
                    ));
                }
                match req.method.as_str() {
                    "u64" => Ok(Value::String(self.next_rand_u64().to_string())),
                    "range" => {
                        let low = decode_u64_arg(&req.args["low"], "low")?;
                        let high = decode_u64_arg(&req.args["high"], "high")?;
                        if low >= high {
                            return Err(TineError::InvalidInput(format!(
                                "invalid rand range [{low}, {high})"
                            )));
                        }
                        let span = high - low;
                        let val = low + (self.next_rand_u64() % span);
                        Ok(Value::String(val.to_string()))
                    }
                    other => Err(TineError::Host(format!("unknown rand method: {other}"))),
                }
            }
            other => Err(TineError::Host(format!(
                "capability `{other}` is not local to tine_host"
            ))),
        }
    }

    fn next_rand_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Resolves `rel_path` strictly inside canonicalized `base` and narrowed `root_rel`.
    ///
    /// Rejects NUL bytes, absolute paths, any `..` traversal segment, narrowed-root escapes,
    /// and any symlink (live or dangling) or deepest existing ancestor that resolves outside `base`.
    pub fn resolve_confined(base: &Path, root_rel: &str, rel_path: &str) -> Result<PathBuf> {
        let norm_root = validate_relative_path(root_rel)?;
        let norm_path = validate_relative_path(rel_path)?;

        if norm_root != "."
            && norm_path != norm_root
            && !norm_path.starts_with(&format!("{norm_root}/"))
        {
            return Err(TineError::PermissionDenied(format!(
                "path '{norm_path}' escapes narrowed directory '{norm_root}'"
            )));
        }

        // Verify the narrowed root directory itself does not escape via symlink.
        if norm_root != "." {
            verify_path_chain(base, &base.join(&norm_root))?;
        }

        let joined = if norm_path == "." {
            base.to_path_buf()
        } else {
            base.join(&norm_path)
        };
        verify_path_chain(base, &joined)?;
        Ok(joined)
    }
}

fn canonicalize_root(path: &Path, cap_name: &str) -> Result<PathBuf> {
    let canon = fs::canonicalize(path).map_err(|e| {
        TineError::Io(format!(
            "failed to canonicalize {cap_name} root '{}': {e}",
            path.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(TineError::InvalidInput(format!(
            "{cap_name} root '{}' is not a directory",
            canon.display()
        )));
    }
    Ok(canon)
}

/// Validates and normalizes a relative path, strictly forbidding NUL bytes,
/// absolute paths, drive prefixes, and ANY `..` traversal segment.
pub fn validate_relative_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(TineError::InvalidInput("path contains NUL byte".into()));
    }
    let replaced = raw.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(TineError::PermissionDenied(
            "absolute paths are forbidden; paths must be relative to the capability root".into(),
        ));
    }
    let bytes = replaced.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(TineError::PermissionDenied(
            "drive-prefixed paths are forbidden".into(),
        ));
    }

    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(TineError::PermissionDenied(format!(
                    "path traversal `..` is forbidden: {raw}"
                )));
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(parts.join("/"))
    }
}

/// Walks every existing prefix between canonicalized `base` and `joined` (and the deepest
/// existing ancestor when `joined` does not yet exist) to rule out symlink escapes,
/// including dangling symlinks pointing outside `base`.
pub(crate) fn verify_path_chain(base: &Path, joined: &Path) -> Result<()> {
    let rel = joined
        .strip_prefix(base)
        .map_err(|_| TineError::PermissionDenied("path outside capability root".into()))?;

    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canon = fs::canonicalize(&cur).map_err(|_| {
                        TineError::PermissionDenied(
                            "dangling or escaping symlink is forbidden".into(),
                        )
                    })?;
                    if !canon.starts_with(base) {
                        return Err(TineError::PermissionDenied(
                            "symlink escapes capability root".into(),
                        ));
                    }
                } else {
                    let canon = fs::canonicalize(&cur)?;
                    if !canon.starts_with(base) {
                        return Err(TineError::PermissionDenied(
                            "path resolves outside capability root".into(),
                        ));
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                // Verify deepest existing ancestor is inside `base`.
                if let Some(ancestor) = find_existing_ancestor(&cur) {
                    let canon = fs::canonicalize(ancestor).map_err(|_| {
                        TineError::PermissionDenied(
                            "ancestor symlink cannot be resolved inside capability root".into(),
                        )
                    })?;
                    if !canon.starts_with(base) {
                        return Err(TineError::PermissionDenied(
                            "parent symlink escapes capability root".into(),
                        ));
                    }
                }
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Final check for exact existing target (covers non-symlink or symlinked dirs).
    if fs::symlink_metadata(joined).is_ok() {
        let canon = fs::canonicalize(joined).map_err(|_| {
            TineError::PermissionDenied("target symlink escapes capability root".into())
        })?;
        if !canon.starts_with(base) {
            return Err(TineError::PermissionDenied(
                "symlink escapes capability root".into(),
            ));
        }
    }

    Ok(())
}

fn find_existing_ancestor(p: &Path) -> Option<&Path> {
    let mut cur = p.parent();
    while let Some(dir) = cur {
        if fs::symlink_metadata(dir).is_ok() {
            return Some(dir);
        }
        cur = dir.parent();
    }
    None
}

fn decode_u64_arg(v: &Value, name: &str) -> Result<u64> {
    v.as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| v.as_u64())
        .ok_or_else(|| TineError::InvalidInput(format!("missing or invalid {name}")))
}

fn handle_fs(base: &Path, writable: bool, method: &str, args: &Value) -> Result<Value> {
    let root = args["root"].as_str().unwrap_or(".");
    match method {
        "glob" => {
            let pattern = args["pattern"].as_str().unwrap_or("*");
            let norm_root = validate_relative_path(root)?;
            let norm_pattern = validate_relative_path(pattern)?;
            let _ = LocalCaps::resolve_confined(base, ".", &norm_root)?;

            let glob = Glob::new(&norm_pattern)
                .map_err(|e| TineError::InvalidInput(e.to_string()))?
                .compile_matcher();

            let mut matches = Vec::new();
            let mut visited = HashSet::new();
            collect_files_confined(base, base, &mut visited, &mut matches)?;
            matches.sort();

            let filtered: Vec<Value> = matches
                .into_iter()
                .filter(|rel| {
                    (norm_root == "."
                        || rel == &norm_root
                        || rel.starts_with(&format!("{norm_root}/")))
                        && glob.is_match(rel)
                })
                .map(Value::String)
                .collect();
            Ok(Value::Array(filtered))
        }
        "read_to_string" => {
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            let s = fs::read_to_string(target)?;
            Ok(Value::String(s))
        }
        "read" => {
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            let bytes = fs::read(target)?;
            Ok(Value::Array(
                bytes.into_iter().map(|b| Value::Int(b as i64)).collect(),
            ))
        }
        "metadata" => {
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            let meta = fs::metadata(target)?;
            let mut obj = BTreeMap::new();
            obj.insert("is_file".to_string(), Value::Bool(meta.is_file()));
            obj.insert("is_dir".to_string(), Value::Bool(meta.is_dir()));
            obj.insert("len".to_string(), Value::Int(meta.len() as i64));
            Ok(Value::Object(obj))
        }
        "exists" => {
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            Ok(Value::Bool(target.exists()))
        }
        "read_dir" => {
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            let mut entries = Vec::new();
            for entry in fs::read_dir(&target)? {
                let entry = entry?;
                let entry_path = entry.path();
                // Skip symlinks that point outside the capability root.
                if let Ok(meta) = fs::symlink_metadata(&entry_path)
                    && meta.file_type().is_symlink()
                {
                    match fs::canonicalize(&entry_path) {
                        Ok(canon) if canon.starts_with(base) => {}
                        _ => continue,
                    }
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let rel = entry_path
                    .strip_prefix(base)
                    .unwrap_or(&entry_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let ft = entry.file_type()?;
                let mut obj = BTreeMap::new();
                obj.insert("name".to_string(), Value::String(name.clone()));
                obj.insert("path".to_string(), Value::String(rel));
                obj.insert("is_file".to_string(), Value::Bool(ft.is_file()));
                obj.insert("is_dir".to_string(), Value::Bool(ft.is_dir()));
                entries.push((name, Value::Object(obj)));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(Value::Array(entries.into_iter().map(|(_, v)| v).collect()))
        }
        "file" => {
            let p = req_str(args, "path")?;
            let _ = LocalCaps::resolve_confined(base, root, p)?;
            let mut obj = BTreeMap::new();
            obj.insert("path".to_string(), Value::String(validate_relative_path(p)?));
            obj.insert("writable".to_string(), Value::Bool(writable));
            Ok(Value::Object(obj))
        }
        "subdir" => {
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            if !target.is_dir() {
                return Err(TineError::NotFound(format!("directory not found: {p}")));
            }
            let mut obj = BTreeMap::new();
            obj.insert("root".to_string(), Value::String(validate_relative_path(p)?));
            obj.insert("writable".to_string(), Value::Bool(writable));
            Ok(Value::Object(obj))
        }
        "write" => {
            if !writable {
                return Err(TineError::PermissionDenied(
                    "cannot write using a read-only directory capability".into(),
                ));
            }
            let p = req_str(args, "path")?;
            let contents = args["contents"]
                .as_str()
                .ok_or_else(|| TineError::InvalidInput("missing contents".into()))?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, contents)?;
            Ok(Value::Null)
        }
        "write_bytes" => {
            if !writable {
                return Err(TineError::PermissionDenied(
                    "cannot write using a read-only directory capability".into(),
                ));
            }
            let p = req_str(args, "path")?;
            let arr = args["bytes"]
                .as_array()
                .ok_or_else(|| TineError::InvalidInput("missing bytes".into()))?;
            let mut bytes = Vec::with_capacity(arr.len());
            for v in arr {
                let b = v
                    .as_u64()
                    .and_then(|u| u8::try_from(u).ok())
                    .ok_or_else(|| TineError::InvalidInput("invalid byte".into()))?;
                bytes.push(b);
            }
            let target = LocalCaps::resolve_confined(base, root, p)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, bytes)?;
            Ok(Value::Null)
        }
        "create_dir_all" => {
            if !writable {
                return Err(TineError::PermissionDenied(
                    "cannot create directories using a read-only directory capability".into(),
                ));
            }
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            fs::create_dir_all(target)?;
            Ok(Value::Null)
        }
        "remove_file" => {
            if !writable {
                return Err(TineError::PermissionDenied(
                    "cannot remove file using a read-only directory capability".into(),
                ));
            }
            let p = req_str(args, "path")?;
            let target = LocalCaps::resolve_confined(base, root, p)?;
            fs::remove_file(target)?;
            Ok(Value::Null)
        }
        "rename" => {
            if !writable {
                return Err(TineError::PermissionDenied(
                    "cannot rename using a read-only directory capability".into(),
                ));
            }
            let from = req_str(args, "from")?;
            let to = req_str(args, "to")?;
            let t_from = LocalCaps::resolve_confined(base, root, from)?;
            let t_to = LocalCaps::resolve_confined(base, root, to)?;
            if let Some(parent) = t_to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(t_from, t_to)?;
            Ok(Value::Null)
        }
        _ => Err(TineError::Host(format!("unknown fs method: {method}"))),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key]
        .as_str()
        .ok_or_else(|| TineError::InvalidInput(format!("missing {key}")))
}

pub(crate) fn collect_files_confined(
    root: &Path,
    dir: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<String>,
) -> Result<()> {
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return Ok(());
    };
    if !canon_dir.starts_with(root) || !visited.insert(canon_dir) {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon.starts_with(root) {
                continue;
            }
            if canon.is_dir() {
                collect_files_confined(root, &path, visited, out)?;
            } else if canon.is_file()
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        } else if meta.is_dir() {
            collect_files_confined(root, &path, visited, out)?;
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}
