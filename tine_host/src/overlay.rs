//! Content-addressed Copy-on-Write (`OverlayMemory` / `FsBlobStore`) filesystem layer for
//! `cx.work`, keeping `tine_snap` pure VM state and `cx.repo` strictly read-only.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use globset::Glob;
use serde::{Deserialize, Serialize};
use tine_std::collections::BTreeMap as TineBTreeMap;
use tine_std::error::{Result, TineError};
use tine_std::host::HostCallLog;
use tine_std::json::Value;

use crate::local_caps::{
    CompiledFsGrant, LocalCaps, canonical_rel_path, check_fs_read, check_fs_subdir, check_fs_write,
    collect_files_confined, collect_files_confined_with_grant, fs_dir_writable, fs_file_writable,
    join_norm, to_fs_norm, validate_relative_path, verify_path_chain,
};

pub use tine_proto::{
    DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_ENTRIES, OVERLAY_MANIFEST_VERSION,
    OverlayEntry, OverlayGrantConfig, OverlayManifest,
};

/// Prefix used for all content-addressed BLAKE3 digests in manifests and stores.
pub const BLAKE3_PREFIX: &str = "blake3:";

/// VCS internal metadata directory names blocked from overlay mutation/commit by default.
pub const BLOCKED_VCS_METADATA_DIRS: &[&str] = &[".git", ".wot-ws"];

/// Returns `true` if any `/` path component of `norm_path` targets VCS metadata
/// (`.git` or `.wot-ws`, matched ASCII case-insensitively to defend macOS/Windows hosts).
pub fn path_touches_vcs_metadata(norm_path: &str) -> bool {
    norm_path.split('/').any(|seg| {
        BLOCKED_VCS_METADATA_DIRS
            .iter()
            .any(|blocked| seg.eq_ignore_ascii_case(blocked))
    })
}

/// Options controlling [`commit_manifest_to_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitOptions {
    pub allow_vcs_metadata: bool,
}

static TEMP_BLOB_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Content-addressed blob storage backing [`OverlayFs`] dirty file writes.
pub trait OverlayBlobStore: Send + Sync + fmt::Debug {
    /// Stores `bytes` under its `"blake3:<64-hex>"` digest and returns the digest.
    fn put(&self, bytes: &[u8]) -> Result<String>;
    /// Loads `bytes` for `hash`, verifying that its BLAKE3 digest matches `hash`.
    fn get(&self, hash: &str) -> Result<Vec<u8>>;
    /// Returns `true` if a valid blob for `hash` is currently present in the store.
    fn contains(&self, hash: &str) -> bool;
}

/// Validates a `"blake3:<64-lowercase-hex>"` digest string and returns the 64-char hex slice.
pub fn validate_blake3_hash(hash: &str) -> Result<&str> {
    let hex = hash.strip_prefix(BLAKE3_PREFIX).ok_or_else(|| {
        TineError::InvalidInput(format!("invalid blob hash `{hash}`: missing `{BLAKE3_PREFIX}` prefix"))
    })?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(TineError::InvalidInput(format!(
            "invalid blob hash `{hash}`: expected 64 lowercase hex characters"
        )));
    }
    Ok(hex)
}

fn hash_bytes(bytes: &[u8]) -> String {
    format!("{BLAKE3_PREFIX}{}", blake3::hash(bytes).to_hex())
}

fn verify_blob_digest(hash: &str, bytes: &[u8]) -> Result<()> {
    let hex = validate_blake3_hash(hash)?;
    let actual = blake3::hash(bytes).to_hex();
    if actual.as_str() != hex {
        return Err(TineError::Io(format!(
            "blob integrity mismatch for `{hash}`: actual `{BLAKE3_PREFIX}{}`",
            actual.as_str()
        )));
    }
    Ok(())
}

/// Thread-safe in-memory [`OverlayBlobStore`].
#[derive(Debug, Default)]
pub struct MemoryBlobStore {
    blobs: RwLock<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBlobStore {
    /// Creates an empty [`MemoryBlobStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of deduplicated blobs stored in memory.
    pub fn len(&self) -> usize {
        self.blobs.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns `true` if no blobs have been stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl OverlayBlobStore for MemoryBlobStore {
    fn put(&self, bytes: &[u8]) -> Result<String> {
        let key = hash_bytes(bytes);
        let mut guard = self.blobs.write().unwrap_or_else(|e| e.into_inner());
        guard.entry(key.clone()).or_insert_with(|| bytes.to_vec());
        Ok(key)
    }

    fn get(&self, hash: &str) -> Result<Vec<u8>> {
        validate_blake3_hash(hash)?;
        let bytes = {
            let guard = self.blobs.read().unwrap_or_else(|e| e.into_inner());
            guard
                .get(hash)
                .cloned()
                .ok_or_else(|| TineError::NotFound(format!("blob not found: {hash}")))?
        };
        verify_blob_digest(hash, &bytes)?;
        Ok(bytes)
    }

    fn contains(&self, hash: &str) -> bool {
        if validate_blake3_hash(hash).is_err() {
            return false;
        }
        let guard = self.blobs.read().unwrap_or_else(|e| e.into_inner());
        guard.contains_key(hash)
    }
}

/// Content-addressed on-disk blob store (`<root>/<hex[0..2]>/<hex>`).
#[derive(Debug, Clone)]
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    /// Creates an [`FsBlobStore`] rooted at `root` (directories are created lazily on `put`).
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Returns the root directory path of this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, hash: &str) -> Result<(PathBuf, PathBuf)> {
        let hex = validate_blake3_hash(hash)?;
        let shard_dir = self.root.join(&hex[..2]);
        let path = shard_dir.join(hex);
        Ok((shard_dir, path))
    }
}

impl OverlayBlobStore for FsBlobStore {
    fn put(&self, bytes: &[u8]) -> Result<String> {
        let key = hash_bytes(bytes);
        let (shard_dir, blob_path) = self.blob_path(&key)?;
        if blob_path.is_file()
            && let Ok(existing) = fs::read(&blob_path)
            && verify_blob_digest(&key, &existing).is_ok()
        {
            return Ok(key);
        }

        fs::create_dir_all(&shard_dir)?;
        let pid = std::process::id();
        let seq = TEMP_BLOB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let hex = validate_blake3_hash(&key)?;
        let tmp_path = shard_dir.join(format!(".tmp_{hex}_{pid}_{seq}"));
        if let Err(err) = fs::write(&tmp_path, bytes) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&tmp_path, &blob_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(key)
    }

    fn get(&self, hash: &str) -> Result<Vec<u8>> {
        let (_, blob_path) = self.blob_path(hash)?;
        let bytes = match fs::read(&blob_path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(TineError::NotFound(format!("blob not found: {hash}")));
            }
            Err(err) => return Err(err.into()),
        };
        verify_blob_digest(hash, &bytes)?;
        Ok(bytes)
    }

    fn contains(&self, hash: &str) -> bool {
        let Ok((_, blob_path)) = self.blob_path(hash) else {
            return false;
        };
        blob_path.is_file()
    }
}

/// Computes a deterministic `"blake3:<hex>"` digest over all confined regular files under `base`.
pub fn compute_tree_hash(base: &Path) -> Result<String> {
    let canon = canonicalize_dir(base, "overlay base")?;
    let mut visited = std::collections::HashSet::new();
    let mut files = Vec::new();
    collect_files_confined(&canon, &canon, &mut visited, &mut files)?;
    files.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"TINE-TREE-V1\n");
    for rel in files {
        let target = LocalCaps::resolve_confined(&canon, ".", &rel)?;
        let bytes = fs::read(&target)?;
        hasher.update(&(rel.len() as u32).to_be_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(blake3::hash(&bytes).as_bytes());
    }
    Ok(format!("{BLAKE3_PREFIX}{}", hasher.finalize().to_hex()))
}

fn canonicalize_dir(path: &Path, label: &str) -> Result<PathBuf> {
    let canon = fs::canonicalize(path).map_err(|e| {
        TineError::Io(format!(
            "failed to canonicalize {label} '{}': {e}",
            path.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(TineError::InvalidInput(format!(
            "{label} '{}' is not a directory",
            canon.display()
        )));
    }
    Ok(canon)
}

/// Semantic change summary entry returned by [`OverlayFs::diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlayDiffEntry {
    Created { path: String, hash: String, len: u64 },
    Modified { path: String, hash: String, len: u64 },
    Deleted { path: String },
    CreatedDir { path: String },
}

/// Result counts returned by [`OverlayFs::commit_to`] and [`commit_manifest_to`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitStats {
    pub files_written: usize,
    pub dirs_created: usize,
    pub files_removed: usize,
}

/// Typed errors raised when restoring an [`OverlayFs`] from an [`OverlayManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayRestoreError {
    BaseDrift {
        expected: String,
        actual: String,
    },
    BlobMissing {
        path: String,
        hash: String,
        reason: String,
    },
    InvalidManifest(String),
    LimitExceeded(String),
    Io(String),
}

impl fmt::Display for OverlayRestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BaseDrift { expected, actual } => write!(
                f,
                "overlay base tree drift: manifest recorded {expected}, current base is {actual}"
            ),
            Self::BlobMissing { path, hash, reason } => write!(
                f,
                "overlay blob `{hash}` for `{path}` is unavailable or corrupt: {reason}"
            ),
            Self::InvalidManifest(msg) => write!(f, "invalid overlay manifest: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "overlay limit exceeded: {msg}"),
            Self::Io(msg) => write!(f, "overlay I/O error: {msg}"),
        }
    }
}

impl std::error::Error for OverlayRestoreError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VirtualKind {
    File { len: u64, in_overlay: bool },
    Dir,
    Missing,
}

/// Copy-on-Write filesystem layer serving `cx.work` reads from `base_root` and spilling all
/// mutations as deduplicated BLAKE3 blobs in `store`.
#[derive(Debug, Clone)]
pub struct OverlayFs {
    base_root: PathBuf,
    base_tree_hash: String,
    store: Arc<dyn OverlayBlobStore>,
    entries: BTreeMap<String, OverlayEntry>,
    total_bytes: u64,
    max_bytes: u64,
    max_entries: usize,
    verify_base_hash: bool,
    allow_vcs_metadata: bool,
}

impl OverlayFs {
    /// Initializes an empty [`OverlayFs`] over `base_root`, pinning its `base_tree_hash`.
    pub fn new(
        base_root: &Path,
        store: Arc<dyn OverlayBlobStore>,
        max_bytes: u64,
        max_entries: usize,
        verify_base_hash: bool,
    ) -> Result<Self> {
        let canon = canonicalize_dir(base_root, "overlay base")?;
        let base_tree_hash = compute_tree_hash(&canon)?;
        Ok(Self {
            base_root: canon,
            base_tree_hash,
            store,
            entries: BTreeMap::new(),
            total_bytes: 0,
            max_bytes,
            max_entries,
            verify_base_hash,
            allow_vcs_metadata: false,
        })
    }

    /// Reconstructs an [`OverlayFs`] from a previously saved [`OverlayManifest`], rejecting VCS
    /// metadata paths unless overridden via [`OverlayFs::from_manifest_with_vcs_policy`].
    pub fn from_manifest(
        base_root: &Path,
        store: Arc<dyn OverlayBlobStore>,
        manifest: OverlayManifest,
        max_bytes: u64,
        max_entries: usize,
        verify_base_hash: bool,
    ) -> std::result::Result<Self, OverlayRestoreError> {
        Self::from_manifest_with_vcs_policy(
            base_root,
            store,
            manifest,
            max_bytes,
            max_entries,
            verify_base_hash,
            false,
        )
    }

    /// Reconstructs an [`OverlayFs`] from a previously saved [`OverlayManifest`] with explicit
    /// control over whether VCS metadata directories (`.git`, `.wot-ws`) are permitted.
    pub fn from_manifest_with_vcs_policy(
        base_root: &Path,
        store: Arc<dyn OverlayBlobStore>,
        manifest: OverlayManifest,
        max_bytes: u64,
        max_entries: usize,
        verify_base_hash: bool,
        allow_vcs_metadata: bool,
    ) -> std::result::Result<Self, OverlayRestoreError> {
        if manifest.version != OVERLAY_MANIFEST_VERSION {
            return Err(OverlayRestoreError::InvalidManifest(format!(
                "unsupported overlay manifest version {}; expected {OVERLAY_MANIFEST_VERSION}",
                manifest.version
            )));
        }
        if manifest.entries.len() > max_entries {
            return Err(OverlayRestoreError::LimitExceeded(format!(
                "manifest contains {} entries, exceeding limit {max_entries}",
                manifest.entries.len()
            )));
        }

        let canon = canonicalize_dir(base_root, "overlay base")
            .map_err(|e| OverlayRestoreError::Io(e.to_string()))?;

        if verify_base_hash {
            let actual =
                compute_tree_hash(&canon).map_err(|e| OverlayRestoreError::Io(e.to_string()))?;
            if actual != manifest.base_tree_hash {
                return Err(OverlayRestoreError::BaseDrift {
                    expected: manifest.base_tree_hash,
                    actual,
                });
            }
        }

        let mut computed_bytes: u64 = 0;
        for (path, entry) in &manifest.entries {
            let norm = validate_relative_path(path)
                .map_err(|e| OverlayRestoreError::InvalidManifest(format!("bad path `{path}`: {e}")))?;
            if norm == "." || norm != *path {
                return Err(OverlayRestoreError::InvalidManifest(format!(
                    "manifest path `{path}` is not canonical relative form `{norm}`"
                )));
            }
            if !allow_vcs_metadata && path_touches_vcs_metadata(&norm) {
                return Err(OverlayRestoreError::InvalidManifest(format!(
                    "refusing to restore VCS metadata path `{path}` (opt in via `allow_vcs_metadata: true` to override)"
                )));
            }
            if let OverlayEntry::File { hash, len } = entry {
                validate_blake3_hash(hash).map_err(|e| {
                    OverlayRestoreError::InvalidManifest(format!(
                        "invalid hash for `{path}`: {e}"
                    ))
                })?;
                let bytes = store.get(hash).map_err(|e| OverlayRestoreError::BlobMissing {
                    path: path.clone(),
                    hash: hash.clone(),
                    reason: e.to_string(),
                })?;
                if bytes.len() as u64 != *len {
                    return Err(OverlayRestoreError::InvalidManifest(format!(
                        "manifest length mismatch for `{path}`: expected {len}, blob is {} bytes",
                        bytes.len()
                    )));
                }
                computed_bytes = computed_bytes.checked_add(*len).ok_or_else(|| {
                    OverlayRestoreError::InvalidManifest("total_bytes overflow".into())
                })?;
            }
        }
        validate_manifest_consistency(&manifest.entries)
            .map_err(OverlayRestoreError::InvalidManifest)?;

        if computed_bytes != manifest.total_bytes {
            return Err(OverlayRestoreError::InvalidManifest(format!(
                "manifest total_bytes mismatch: header has {}, entries sum to {computed_bytes}",
                manifest.total_bytes
            )));
        }
        if computed_bytes > max_bytes {
            return Err(OverlayRestoreError::LimitExceeded(format!(
                "manifest dirty bytes {computed_bytes} exceed limit {max_bytes}"
            )));
        }

        Ok(Self {
            base_root: canon,
            base_tree_hash: manifest.base_tree_hash,
            store,
            entries: manifest.entries,
            total_bytes: computed_bytes,
            max_bytes,
            max_entries,
            verify_base_hash,
            allow_vcs_metadata,
        })
    }

    /// Enables or disables mutation of VCS metadata paths (`.git`, `.wot-ws`) in this overlay.
    pub fn with_allow_vcs_metadata(mut self, allow: bool) -> Self {
        self.allow_vcs_metadata = allow;
        self
    }

    /// Returns `true` if mutations targeting `.git` or `.wot-ws` paths are permitted.
    pub fn allow_vcs_metadata(&self) -> bool {
        self.allow_vcs_metadata
    }

    /// Exports the lightweight manifest referencing blobs stored in [`OverlayBlobStore`].
    pub fn manifest(&self) -> OverlayManifest {
        OverlayManifest {
            version: OVERLAY_MANIFEST_VERSION,
            base_tree_hash: self.base_tree_hash.clone(),
            total_bytes: self.total_bytes,
            entries: self.entries.clone(),
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn base_root(&self) -> &Path {
        &self.base_root
    }

    pub fn base_tree_hash(&self) -> &str {
        &self.base_tree_hash
    }

    pub fn verify_base_hash_enabled(&self) -> bool {
        self.verify_base_hash
    }

    /// Computes a deterministic list of net file/directory changes relative to `base_root`.
    pub fn diff(&self) -> Result<Vec<OverlayDiffEntry>> {
        let mut out = Vec::new();
        for (path, entry) in &self.entries {
            let confined = LocalCaps::resolve_confined(&self.base_root, ".", path)?;
            match entry {
                OverlayEntry::File { hash, len } => {
                    let exists_in_base = is_regular_file(&confined);
                    if exists_in_base {
                        out.push(OverlayDiffEntry::Modified {
                            path: path.clone(),
                            hash: hash.clone(),
                            len: *len,
                        });
                    } else {
                        out.push(OverlayDiffEntry::Created {
                            path: path.clone(),
                            hash: hash.clone(),
                            len: *len,
                        });
                    }
                }
                OverlayEntry::Tombstone => {
                    if is_regular_file(&confined) {
                        out.push(OverlayDiffEntry::Deleted { path: path.clone() });
                    }
                }
                OverlayEntry::Dir => {
                    if !confined.is_dir() {
                        out.push(OverlayDiffEntry::CreatedDir { path: path.clone() });
                    }
                }
            }
        }
        Ok(out)
    }

    /// Materializes this overlay's manifest into `target_dir`.
    pub fn commit_to(&self, target_dir: &Path) -> Result<CommitStats> {
        commit_manifest_to_with_options(
            self.store.as_ref(),
            &self.manifest(),
            target_dir,
            CommitOptions {
                allow_vcs_metadata: self.allow_vcs_metadata,
            },
        )
    }

    /// Serves all `cx.work` filesystem methods (`glob`, `read`, `write`, `rename`, etc.)
    /// without an additional [`FsGrantConfig`].
    pub fn handle_fs(&mut self, method: &str, args: &Value) -> Result<Value> {
        self.handle_fs_with_grant(method, args, None)
    }

    /// Serves all `cx.work` filesystem methods while monotonically enforcing an optional
    /// [`CompiledFsGrant`] (`ro`/`rw`/`deny`) across both overlay entries and base-root files.
    pub fn handle_fs_with_grant(
        &mut self,
        method: &str,
        args: &Value,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<Value> {
        let root = args["root"].as_str().unwrap_or(".");
        match method {
            "glob" => self.op_glob(root, args, fs_grant),
            "read_to_string" => {
                let p = req_str(args, "path")?;
                let bytes = self.op_read_bytes(root, p, fs_grant)?;
                let s = String::from_utf8(bytes).map_err(|e| TineError::Io(e.to_string()))?;
                Ok(Value::String(s))
            }
            "read" => {
                let p = req_str(args, "path")?;
                let bytes = self.op_read_bytes(root, p, fs_grant)?;
                Ok(Value::Array(
                    bytes.into_iter().map(|b| Value::Int(b as i64)).collect(),
                ))
            }
            "metadata" => {
                let p = req_str(args, "path")?;
                let norm = self.resolve_confined_rel(root, p)?;
                self.check_read_path(&norm, fs_grant)?;
                let mut obj = TineBTreeMap::new();
                match self.virtual_kind(&norm)? {
                    VirtualKind::File { len, .. } => {
                        obj.insert("is_file".to_string(), Value::Bool(true));
                        obj.insert("is_dir".to_string(), Value::Bool(false));
                        obj.insert("len".to_string(), Value::Int(len as i64));
                    }
                    VirtualKind::Dir => {
                        obj.insert("is_file".to_string(), Value::Bool(false));
                        obj.insert("is_dir".to_string(), Value::Bool(true));
                        obj.insert("len".to_string(), Value::Int(0));
                    }
                    VirtualKind::Missing => {
                        return Err(TineError::NotFound(format!("path not found: {p}")));
                    }
                }
                Ok(Value::Object(obj))
            }
            "exists" => {
                let p = req_str(args, "path")?;
                let norm = self.resolve_confined_rel(root, p)?;
                self.check_read_path(&norm, fs_grant)?;
                Ok(Value::Bool(self.virtual_kind(&norm)? != VirtualKind::Missing))
            }
            "read_dir" => {
                let p = req_str(args, "path")?;
                self.op_read_dir(root, p, fs_grant)
            }
            "file" => {
                let p = req_str(args, "path")?;
                let norm = self.resolve_confined_rel(root, p)?;
                let (logical, canon) = self.logical_and_canon(&norm)?;
                check_fs_read(fs_grant, &logical, &canon)?;
                let arg_writable = args
                    .get("writable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let eff_writable = arg_writable
                    && (self.allow_vcs_metadata || !path_touches_vcs_metadata(&norm))
                    && fs_file_writable(fs_grant, &logical, &canon);
                let mut obj = TineBTreeMap::new();
                obj.insert("path".to_string(), Value::String(norm));
                obj.insert("writable".to_string(), Value::Bool(eff_writable));
                Ok(Value::Object(obj))
            }
            "subdir" => {
                let p = req_str(args, "path")?;
                let norm = self.resolve_confined_rel(root, p)?;
                let (logical, canon) = self.logical_and_canon(&norm)?;
                check_fs_subdir(fs_grant, &logical, &canon)?;
                if self.virtual_kind(&norm)? != VirtualKind::Dir {
                    return Err(TineError::NotFound(format!("directory not found: {p}")));
                }
                let arg_writable = args
                    .get("writable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let eff_writable = arg_writable
                    && (self.allow_vcs_metadata || !path_touches_vcs_metadata(&norm))
                    && fs_dir_writable(fs_grant, &logical, &canon);
                let mut obj = TineBTreeMap::new();
                obj.insert("root".to_string(), Value::String(norm));
                obj.insert("writable".to_string(), Value::Bool(eff_writable));
                Ok(Value::Object(obj))
            }
            "write" => {
                let p = req_str(args, "path")?;
                let contents = args["contents"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing contents".into()))?;
                self.op_write_bytes(root, p, contents.as_bytes(), fs_grant)?;
                Ok(Value::Null)
            }
            "write_bytes" => {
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
                self.op_write_bytes(root, p, &bytes, fs_grant)?;
                Ok(Value::Null)
            }
            "create_dir_all" => {
                let p = req_str(args, "path")?;
                self.op_create_dir_all(root, p, fs_grant)?;
                Ok(Value::Null)
            }
            "remove_file" => {
                let p = req_str(args, "path")?;
                self.op_remove_file(root, p, fs_grant)?;
                Ok(Value::Null)
            }
            "rename" => {
                let from = req_str(args, "from")?;
                let to = req_str(args, "to")?;
                self.op_rename(root, from, to, fs_grant)?;
                Ok(Value::Null)
            }
            _ => Err(TineError::Host(format!("unknown fs method: {method}"))),
        }
    }

    fn resolve_confined_rel(&self, root: &str, rel_path: &str) -> Result<String> {
        let _ = LocalCaps::resolve_confined(&self.base_root, root, rel_path)?;
        validate_relative_path(rel_path)
    }

    fn logical_and_canon(&self, norm: &str) -> Result<(String, String)> {
        let logical = to_fs_norm(norm);
        let target = if norm == "." {
            self.base_root.clone()
        } else {
            self.base_root.join(norm)
        };
        let canon = canonical_rel_path(&self.base_root, &target)?;
        Ok((logical, canon))
    }

    fn check_read_path(&self, norm: &str, fs_grant: Option<&CompiledFsGrant>) -> Result<()> {
        if fs_grant.is_some() {
            let (logical, canon) = self.logical_and_canon(norm)?;
            check_fs_read(fs_grant, &logical, &canon)?;
        }
        Ok(())
    }

    fn check_write_path(&self, norm: &str, fs_grant: Option<&CompiledFsGrant>) -> Result<()> {
        if !self.allow_vcs_metadata && path_touches_vcs_metadata(norm) {
            return Err(TineError::PermissionDenied(format!(
                "refusing to mutate VCS metadata path `{norm}` (opt in via `allow_vcs_metadata: true` to override)"
            )));
        }
        if fs_grant.is_some() {
            let (logical, canon) = self.logical_and_canon(norm)?;
            check_fs_write(fs_grant, &logical, &canon)?;
        }
        Ok(())
    }

    fn check_subdir_path(&self, norm: &str, fs_grant: Option<&CompiledFsGrant>) -> Result<()> {
        if fs_grant.is_some() {
            let (logical, canon) = self.logical_and_canon(norm)?;
            check_fs_subdir(fs_grant, &logical, &canon)?;
        }
        Ok(())
    }

    fn virtual_kind(&self, norm_path: &str) -> Result<VirtualKind> {
        if norm_path == "." {
            return Ok(VirtualKind::Dir);
        }
        // Any Tombstone or File ancestor hides everything underneath it.
        for anc in ancestors_of(norm_path) {
            if matches!(
                self.entries.get(&anc),
                Some(OverlayEntry::Tombstone | OverlayEntry::File { .. })
            ) {
                return Ok(VirtualKind::Missing);
            }
        }
        if let Some(entry) = self.entries.get(norm_path) {
            return Ok(match entry {
                OverlayEntry::File { len, .. } => VirtualKind::File {
                    len: *len,
                    in_overlay: true,
                },
                OverlayEntry::Dir => VirtualKind::Dir,
                OverlayEntry::Tombstone => VirtualKind::Missing,
            });
        }

        // Implicit directory if any live overlay child lives beneath `norm_path/`.
        let prefix = format!("{norm_path}/");
        if self
            .entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .any(|(_, v)| !matches!(v, OverlayEntry::Tombstone))
        {
            return Ok(VirtualKind::Dir);
        }

        // Fall through to confined base_root.
        let base_target = self.base_root.join(norm_path);
        verify_path_chain(&self.base_root, &base_target)?;
        match fs::metadata(&base_target) {
            Ok(meta) => {
                if meta.is_file() {
                    Ok(VirtualKind::File {
                        len: meta.len(),
                        in_overlay: false,
                    })
                } else if meta.is_dir() {
                    Ok(VirtualKind::Dir)
                } else {
                    Ok(VirtualKind::Missing)
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(VirtualKind::Missing)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn base_is_live_dir(&self, norm_path: &str) -> Result<bool> {
        if norm_path == "." {
            return Ok(true);
        }
        for anc in ancestors_of(norm_path) {
            if matches!(
                self.entries.get(&anc),
                Some(OverlayEntry::Tombstone | OverlayEntry::File { .. })
            ) {
                return Ok(false);
            }
        }
        if matches!(
            self.entries.get(norm_path),
            Some(OverlayEntry::Tombstone | OverlayEntry::File { .. })
        ) {
            return Ok(false);
        }
        let target = self.base_root.join(norm_path);
        verify_path_chain(&self.base_root, &target)?;
        Ok(target.is_dir())
    }

    fn base_has_entry(&self, norm_path: &str) -> Result<bool> {
        if norm_path == "." {
            return Ok(false);
        }
        let target = LocalCaps::resolve_confined(&self.base_root, ".", norm_path)?;
        match fs::symlink_metadata(&target) {
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn collect_base_subtree(&self, norm_dir: &str) -> Result<(bool, BTreeSet<String>, BTreeSet<String>)> {
        if norm_dir == "." {
            return Ok((false, BTreeSet::new(), BTreeSet::new()));
        }
        let base_dir = LocalCaps::resolve_confined(&self.base_root, ".", norm_dir)?;
        let is_dir = match fs::metadata(&base_dir) {
            Ok(m) => m.is_dir(),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok((false, BTreeSet::new(), BTreeSet::new()));
            }
            Err(e) => return Err(e.into()),
        };
        if !is_dir {
            return Ok((false, BTreeSet::new(), BTreeSet::new()));
        }

        let mut base_files = BTreeSet::new();
        let mut base_dirs = BTreeSet::new();
        let mut active_ancestors = std::collections::HashSet::new();
        collect_subtree_confined(
            &self.base_root,
            &base_dir,
            &base_dir,
            &mut active_ancestors,
            &mut base_files,
            &mut base_dirs,
        )?;
        Ok((true, base_files, base_dirs))
    }

    fn op_read_bytes(
        &self,
        root: &str,
        path: &str,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<Vec<u8>> {
        let norm = self.resolve_confined_rel(root, path)?;
        self.check_read_path(&norm, fs_grant)?;
        match self.virtual_kind(&norm)? {
            VirtualKind::File {
                in_overlay: true, ..
            } => {
                let Some(OverlayEntry::File { hash, .. }) = self.entries.get(&norm) else {
                    unreachable!("virtual_kind reported in_overlay file");
                };
                self.store.get(hash)
            }
            VirtualKind::File {
                in_overlay: false, ..
            } => {
                let target = LocalCaps::resolve_confined(&self.base_root, root, path)?;
                Ok(fs::read(target)?)
            }
            VirtualKind::Dir => Err(TineError::Io(format!("is a directory: {path}"))),
            VirtualKind::Missing => Err(TineError::NotFound(format!("file not found: {path}"))),
        }
    }

    fn op_write_bytes(
        &mut self,
        root: &str,
        path: &str,
        bytes: &[u8],
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<()> {
        let norm = self.resolve_confined_rel(root, path)?;
        self.check_write_path(&norm, fs_grant)?;
        if norm == "." {
            return Err(TineError::Io("cannot write to directory `.`".into()));
        }

        // Cannot write beneath an existing file; cannot overwrite an existing directory.
        for anc in ancestors_of(&norm) {
            if matches!(self.virtual_kind(&anc)?, VirtualKind::File { .. }) {
                return Err(TineError::Io(format!(
                    "parent path `{anc}` is a file, not a directory"
                )));
            }
        }
        if matches!(self.virtual_kind(&norm)?, VirtualKind::Dir) {
            return Err(TineError::Io(format!(
                "cannot overwrite directory `{path}` with a file"
            )));
        }

        let old_len = match self.entries.get(&norm) {
            Some(OverlayEntry::File { len, .. }) => *len,
            _ => 0,
        };
        let new_len = bytes.len() as u64;
        let projected_bytes = self
            .total_bytes
            .saturating_sub(old_len)
            .checked_add(new_len)
            .ok_or_else(|| TineError::Limit("overlay byte counter overflow".into()))?;
        if projected_bytes > self.max_bytes {
            return Err(TineError::Limit(format!(
                "overlay memory limit exceeded: {projected_bytes} > {} bytes",
                self.max_bytes
            )));
        }

        let projected_entries = if self.entries.contains_key(&norm) {
            self.entries.len()
        } else {
            self.entries.len() + 1
        };
        if projected_entries > self.max_entries {
            return Err(TineError::Limit(format!(
                "overlay entry limit exceeded: {projected_entries} > {}",
                self.max_entries
            )));
        }

        // Pre-checks passed: now write the content-addressed blob.
        let hash = self.store.put(bytes)?;
        self.promote_tombstoned_ancestors(&norm);
        self.entries
            .insert(norm, OverlayEntry::File { hash, len: new_len });
        self.total_bytes = projected_bytes;
        Ok(())
    }

    fn op_create_dir_all(
        &mut self,
        root: &str,
        path: &str,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<()> {
        let norm = self.resolve_confined_rel(root, path)?;
        self.check_write_path(&norm, fs_grant)?;
        if norm == "." {
            return Ok(());
        }
        let mut cur = String::new();
        for seg in norm.split('/') {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            if matches!(self.virtual_kind(&cur)?, VirtualKind::File { .. }) {
                return Err(TineError::Io(format!(
                    "path component `{cur}` is a file, not a directory"
                )));
            }
        }

        // Only insert `Dir` entry for `norm` if not already live in base or entries,
        // and promote any Tombstone ancestors along the path to `Dir`.
        let needs_entry = matches!(
            self.virtual_kind(&norm)?,
            VirtualKind::Missing
        ) || matches!(self.entries.get(&norm), Some(OverlayEntry::Tombstone));

        if needs_entry && !self.entries.contains_key(&norm) && self.entries.len() + 1 > self.max_entries
        {
            return Err(TineError::Limit(format!(
                "overlay entry limit exceeded: {} > {}",
                self.entries.len() + 1,
                self.max_entries
            )));
        }

        self.promote_tombstoned_ancestors(&norm);
        if needs_entry {
            self.entries.insert(norm, OverlayEntry::Dir);
        }
        Ok(())
    }

    fn op_remove_file(
        &mut self,
        root: &str,
        path: &str,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<()> {
        let norm = self.resolve_confined_rel(root, path)?;
        self.check_write_path(&norm, fs_grant)?;
        match self.virtual_kind(&norm)? {
            VirtualKind::Missing => {
                return Err(TineError::NotFound(format!("file not found: {path}")));
            }
            VirtualKind::Dir => {
                return Err(TineError::Io(format!("cannot remove directory `{path}` as file")));
            }
            VirtualKind::File { .. } => {}
        }

        let in_base = self.base_has_entry(&norm)?;
        if in_base && !self.entries.contains_key(&norm) && self.entries.len() + 1 > self.max_entries {
            return Err(TineError::Limit(format!(
                "overlay entry limit exceeded: {} > {}",
                self.entries.len() + 1,
                self.max_entries
            )));
        }

        let removed_bytes = match self.entries.get(&norm) {
            Some(OverlayEntry::File { len, .. }) => *len,
            _ => 0,
        };
        if in_base {
            self.entries.insert(norm, OverlayEntry::Tombstone);
        } else {
            self.entries.remove(&norm);
        }
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        Ok(())
    }

    fn op_rename(
        &mut self,
        root: &str,
        from: &str,
        to: &str,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<()> {
        let norm_from = self.resolve_confined_rel(root, from)?;
        let norm_to = self.resolve_confined_rel(root, to)?;
        self.check_write_path(&norm_from, fs_grant)?;
        self.check_write_path(&norm_to, fs_grant)?;
        let from_kind = self.virtual_kind(&norm_from)?;

        match from_kind {
            VirtualKind::Missing => {
                Err(TineError::NotFound(format!("source not found: {from}")))
            }
            VirtualKind::File { in_overlay, .. } => {
                if norm_from == norm_to {
                    return Ok(());
                }
                for anc in ancestors_of(&norm_to) {
                    if matches!(self.virtual_kind(&anc)?, VirtualKind::File { .. }) {
                        return Err(TineError::Io(format!(
                            "destination parent `{anc}` is a file, not a directory"
                        )));
                    }
                }
                if matches!(self.virtual_kind(&norm_to)?, VirtualKind::Dir) {
                    return Err(TineError::Io(format!(
                        "cannot overwrite directory `{to}` with file `{from}`"
                    )));
                }

                let (existing_hash, bytes_opt, len) = if in_overlay {
                    let Some(OverlayEntry::File { hash, len }) = self.entries.get(&norm_from) else {
                        unreachable!("in_overlay file missing from entries");
                    };
                    (Some(hash.clone()), None, *len)
                } else {
                    let target = LocalCaps::resolve_confined(&self.base_root, root, from)?;
                    let bytes = fs::read(&target)?;
                    let len = bytes.len() as u64;
                    (None, Some(bytes), len)
                };

                let from_overlay_bytes = if in_overlay { len } else { 0 };
                let to_overlay_bytes = match self.entries.get(&norm_to) {
                    Some(OverlayEntry::File { len: l, .. }) => *l,
                    _ => 0,
                };
                let projected_bytes = self
                    .total_bytes
                    .saturating_sub(from_overlay_bytes)
                    .saturating_sub(to_overlay_bytes)
                    .checked_add(len)
                    .ok_or_else(|| TineError::Limit("overlay byte counter overflow".into()))?;
                if projected_bytes > self.max_bytes {
                    return Err(TineError::Limit(format!(
                        "overlay memory limit exceeded: {projected_bytes} > {} bytes",
                        self.max_bytes
                    )));
                }

                let from_in_base = self.base_has_entry(&norm_from)?;
                let mut entry_delta: isize = 0;
                if !self.entries.contains_key(&norm_to) {
                    entry_delta += 1;
                }
                if from_in_base && !self.entries.contains_key(&norm_from) {
                    entry_delta += 1;
                } else if !from_in_base && self.entries.contains_key(&norm_from) {
                    entry_delta -= 1;
                }
                let projected_entries = (self.entries.len() as isize + entry_delta).max(0) as usize;
                if projected_entries > self.max_entries {
                    return Err(TineError::Limit(format!(
                        "overlay entry limit exceeded: {projected_entries} > {}",
                        self.max_entries
                    )));
                }

                let hash = match existing_hash {
                    Some(h) => h,
                    None => {
                        let bytes = bytes_opt.expect("base file bytes");
                        self.store.put(&bytes)?
                    }
                };

                self.promote_tombstoned_ancestors(&norm_to);
                self.entries
                    .insert(norm_to, OverlayEntry::File { hash, len });
                if from_in_base {
                    self.entries.insert(norm_from, OverlayEntry::Tombstone);
                } else {
                    self.entries.remove(&norm_from);
                }
                self.total_bytes = projected_bytes;
                Ok(())
            }
            VirtualKind::Dir => {
                if norm_from == "." || norm_to == "." {
                    return Err(TineError::PermissionDenied(
                        "cannot rename root directory `.`".into(),
                    ));
                }
                if norm_from == norm_to {
                    return Ok(());
                }
                if norm_to.starts_with(&format!("{norm_from}/")) {
                    return Err(TineError::InvalidInput(format!(
                        "cannot rename directory `{from}` into its own subdirectory `{to}`"
                    )));
                }
                for anc in ancestors_of(&norm_to) {
                    if matches!(self.virtual_kind(&anc)?, VirtualKind::File { .. }) {
                        return Err(TineError::Io(format!(
                            "destination parent `{anc}` is a file, not a directory"
                        )));
                    }
                }
                match self.virtual_kind(&norm_to)? {
                    VirtualKind::File { .. } => {
                        return Err(TineError::Io(format!(
                            "cannot overwrite file `{to}` with directory `{from}`"
                        )));
                    }
                    VirtualKind::Dir => {
                        if !self.dir_is_empty(&norm_to)? {
                            return Err(TineError::Io(format!(
                                "destination directory `{to}` is not empty"
                            )));
                        }
                    }
                    VirtualKind::Missing => {}
                }

                // Walk confined base_root under `norm_from` AND live overlay entries.
                let from_prefix = format!("{norm_from}/");
                let (base_has_from, base_files, base_dirs) = self.collect_base_subtree(&norm_from)?;
                let mut live_files: BTreeMap<String, (Option<String>, u64)> = BTreeMap::new();
                let mut live_dirs: BTreeSet<String> = BTreeSet::new();

                let is_blocked_by_overlay = |full_path: &str, is_dir: bool| -> bool {
                    if ancestors_of(full_path).into_iter().any(|anc| {
                        matches!(
                            self.entries.get(&anc),
                            Some(OverlayEntry::Tombstone | OverlayEntry::File { .. })
                        )
                    }) {
                        return true;
                    }
                    match self.entries.get(full_path) {
                        Some(OverlayEntry::Tombstone | OverlayEntry::File { .. }) => true,
                        Some(OverlayEntry::Dir) => !is_dir,
                        None => false,
                    }
                };

                for suffix in &base_dirs {
                    let full = format!("{norm_from}/{suffix}");
                    if !is_blocked_by_overlay(&full, true) {
                        live_dirs.insert(suffix.clone());
                    }
                }
                for suffix in &base_files {
                    let full = format!("{norm_from}/{suffix}");
                    if !is_blocked_by_overlay(&full, false) {
                        let target = LocalCaps::resolve_confined(&self.base_root, ".", &full)?;
                        let len = fs::metadata(&target)?.len();
                        live_files.insert(suffix.clone(), (None, len));
                    }
                }
                for (path, entry) in &self.entries {
                    if let Some(suffix) = path.strip_prefix(&from_prefix) {
                        match entry {
                            OverlayEntry::File { hash, len } => {
                                live_files.insert(suffix.to_string(), (Some(hash.clone()), *len));
                                live_dirs.remove(suffix);
                                let sub_prefix = format!("{suffix}/");
                                live_dirs.retain(|d| !d.starts_with(&sub_prefix));
                            }
                            OverlayEntry::Dir => {
                                live_dirs.insert(suffix.to_string());
                                live_files.remove(suffix);
                            }
                            OverlayEntry::Tombstone => {
                                live_files.remove(suffix);
                                live_dirs.remove(suffix);
                                let sub_prefix = format!("{suffix}/");
                                live_files.retain(|k, _| !k.starts_with(&sub_prefix));
                                live_dirs.retain(|d| !d.starts_with(&sub_prefix));
                            }
                        }
                    }
                }
                // Clean up any replaced base-file -> overlay-dir `live_files` collisions.
                let mut implied_dirs: BTreeSet<String> = live_dirs.clone();
                for suffix in live_files.keys() {
                    for anc in ancestors_of(suffix) {
                        implied_dirs.insert(anc);
                    }
                }
                for dir_suffix in &implied_dirs {
                    live_files.remove(dir_suffix);
                    for anc in ancestors_of(dir_suffix) {
                        live_files.remove(&anc);
                    }
                }

                if !self.allow_vcs_metadata {
                    for suffix in live_files
                        .keys()
                        .chain(live_dirs.iter())
                        .chain(base_files.iter())
                        .chain(base_dirs.iter())
                    {
                        if path_touches_vcs_metadata(suffix) {
                            return Err(TineError::PermissionDenied(format!(
                                "refusing to rename directory `{from}` containing VCS metadata path `{suffix}` (opt in via `allow_vcs_metadata: true` to override)"
                            )));
                        }
                    }
                }

                if let Some(g) = fs_grant {
                    let (lf, cf) = self.logical_and_canon(&norm_from)?;
                    let (lt, ct) = self.logical_and_canon(&norm_to)?;
                    if g.has_deny_inside_dir(&lf)
                        || g.has_deny_inside_dir(&cf)
                        || g.has_deny_inside_dir(&lt)
                        || g.has_deny_inside_dir(&ct)
                    {
                        return Err(TineError::PermissionDenied(format!(
                            "cannot rename directory `{from}` containing denied paths"
                        )));
                    }
                    for suffix in live_files
                        .keys()
                        .chain(live_dirs.iter())
                        .chain(base_files.iter())
                        .chain(base_dirs.iter())
                    {
                        let old_rel = join_norm(&norm_from, suffix);
                        let new_rel = join_norm(&norm_to, suffix);
                        self.check_write_path(&old_rel, Some(g))?;
                        self.check_write_path(&new_rel, Some(g))?;
                    }
                }

                // Compute projected bytes and entries against `entries`.
                let mut next_entries = self.entries.clone();
                let mut base_files_to_read: Vec<(String, String)> = Vec::new();
                let mut staged_base_bytes: Vec<(String, Vec<u8>)> = Vec::new();

                // Remove old entries under `norm_from` and tombstone `norm_from` + all base descendants.
                let keys_under_from: Vec<String> = next_entries
                    .keys()
                    .filter(|k| *k == &norm_from || k.starts_with(&from_prefix))
                    .cloned()
                    .collect();
                for k in keys_under_from {
                    next_entries.remove(&k);
                }
                if base_has_from {
                    next_entries.insert(norm_from.clone(), OverlayEntry::Tombstone);
                    for suffix in &base_dirs {
                        next_entries.insert(format!("{norm_from}/{suffix}"), OverlayEntry::Tombstone);
                    }
                    for suffix in &base_files {
                        next_entries.insert(format!("{norm_from}/{suffix}"), OverlayEntry::Tombstone);
                    }
                }

                // Place destination directory & children (promoting any tombstoned ancestors along destination).
                promote_tombstoned_ancestors_in(&mut next_entries, &norm_to);
                next_entries.insert(norm_to.clone(), OverlayEntry::Dir);
                for suffix in &live_dirs {
                    let dst_dir = format!("{norm_to}/{suffix}");
                    promote_tombstoned_ancestors_in(&mut next_entries, &dst_dir);
                    next_entries.insert(dst_dir, OverlayEntry::Dir);
                }
                for (suffix, (existing_hash, len)) in &live_files {
                    let dst_path = format!("{norm_to}/{suffix}");
                    promote_tombstoned_ancestors_in(&mut next_entries, &dst_path);
                    if let Some(h) = existing_hash {
                        next_entries.insert(
                            dst_path,
                            OverlayEntry::File {
                                hash: h.clone(),
                                len: *len,
                            },
                        );
                    } else {
                        base_files_to_read.push((format!("{norm_from}/{suffix}"), dst_path));
                    }
                }

                let extra_entries = base_files_to_read
                    .iter()
                    .filter(|(_, dst)| !next_entries.contains_key(dst))
                    .count();
                if next_entries.len() + extra_entries > self.max_entries {
                    return Err(TineError::Limit(format!(
                        "overlay entry limit exceeded: {} > {}",
                        next_entries.len() + extra_entries,
                        self.max_entries
                    )));
                }

                let mut projected_bytes: u64 = 0;
                for entry in next_entries.values() {
                    if let OverlayEntry::File { len, .. } = entry {
                        projected_bytes = projected_bytes
                            .checked_add(*len)
                            .ok_or_else(|| TineError::Limit("overlay byte counter overflow".into()))?;
                    }
                }
                for (src_rel, dst_rel) in &base_files_to_read {
                    let src_target = LocalCaps::resolve_confined(&self.base_root, ".", src_rel)?;
                    let bytes = fs::read(src_target)?;
                    projected_bytes = projected_bytes
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| TineError::Limit("overlay byte counter overflow".into()))?;
                    if projected_bytes > self.max_bytes {
                        return Err(TineError::Limit(format!(
                            "overlay memory limit exceeded: {projected_bytes} > {} bytes",
                            self.max_bytes
                        )));
                    }
                    staged_base_bytes.push((dst_rel.clone(), bytes));
                }
                if projected_bytes > self.max_bytes {
                    return Err(TineError::Limit(format!(
                        "overlay memory limit exceeded: {projected_bytes} > {} bytes",
                        self.max_bytes
                    )));
                }

                for (dst_rel, bytes) in staged_base_bytes {
                    let len = bytes.len() as u64;
                    let hash = self.store.put(&bytes)?;
                    next_entries.insert(dst_rel, OverlayEntry::File { hash, len });
                }

                self.entries = next_entries;
                self.promote_tombstoned_ancestors(&norm_to);
                self.total_bytes = projected_bytes;
                Ok(())
            }
        }
    }

    fn dir_is_empty(&self, norm_dir: &str) -> Result<bool> {
        let entries = self.read_dir_items(norm_dir, None)?;
        Ok(entries.is_empty())
    }

    fn op_read_dir(
        &self,
        root: &str,
        path: &str,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<Value> {
        let norm = self.resolve_confined_rel(root, path)?;
        self.check_subdir_path(&norm, fs_grant)?;
        if self.virtual_kind(&norm)? != VirtualKind::Dir {
            return Err(TineError::NotFound(format!("directory not found: {path}")));
        }
        let items = self.read_dir_items(&norm, fs_grant)?;
        let mut out = Vec::new();
        for (name, (is_file, is_dir)) in items {
            let rel = if norm == "." {
                name.clone()
            } else {
                format!("{norm}/{name}")
            };
            if let Some(g) = fs_grant {
                let (logical, canon) = self.logical_and_canon(&rel)?;
                let ok = if is_dir {
                    check_fs_subdir(Some(g), &logical, &canon).is_ok()
                } else {
                    check_fs_read(Some(g), &logical, &canon).is_ok()
                };
                if !ok {
                    continue;
                }
            }
            let mut obj = TineBTreeMap::new();
            obj.insert("name".to_string(), Value::String(name));
            obj.insert("path".to_string(), Value::String(rel));
            obj.insert("is_file".to_string(), Value::Bool(is_file));
            obj.insert("is_dir".to_string(), Value::Bool(is_dir));
            out.push(Value::Object(obj));
        }
        Ok(Value::Array(out))
    }

    fn read_dir_items(
        &self,
        norm: &str,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<BTreeMap<String, (bool, bool)>> {
        let mut children: BTreeMap<String, (bool, bool)> = BTreeMap::new();

        if self.base_is_live_dir(norm)? {
            let base_dir = if norm == "." {
                self.base_root.clone()
            } else {
                LocalCaps::resolve_confined(&self.base_root, ".", norm)?
            };
            if base_dir.is_dir() {
                for entry in fs::read_dir(&base_dir)? {
                    let entry = entry?;
                    let entry_path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let entry_logical = join_norm(norm, &name);
                    let ft = entry.file_type()?;
                    let (entry_canon, is_file, is_dir) = if ft.is_symlink() {
                        let Ok(canon) = fs::canonicalize(&entry_path) else {
                            continue;
                        };
                        let Ok(canon_rel) = canon.strip_prefix(&self.base_root) else {
                            continue;
                        };
                        let (is_f, is_d) = match fs::metadata(&entry_path) {
                            Ok(m) => (m.is_file(), m.is_dir()),
                            Err(_) => continue,
                        };
                        (
                            to_fs_norm(&canon_rel.to_string_lossy().replace('\\', "/")),
                            is_f,
                            is_d,
                        )
                    } else {
                        let (_, parent_canon) = self.logical_and_canon(norm)?;
                        (join_norm(&parent_canon, &name), ft.is_file(), ft.is_dir())
                    };
                    if let Some(g) = fs_grant {
                        let allowed = if is_dir {
                            check_fs_subdir(Some(g), &entry_logical, &entry_canon).is_ok()
                        } else {
                            check_fs_read(Some(g), &entry_logical, &entry_canon).is_ok()
                        };
                        if !allowed {
                            continue;
                        }
                    }
                    children.insert(name, (is_file, is_dir));
                }
            }
        }

        let prefix = if norm == "." {
            String::new()
        } else {
            format!("{norm}/")
        };

        for (k, v) in self
            .entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| prefix.is_empty() || k.starts_with(&prefix))
        {
            let rest = &k[prefix.len()..];
            if rest.is_empty() {
                continue;
            }
            if let Some((child_dir, _)) = rest.split_once('/') {
                if !matches!(v, OverlayEntry::Tombstone) {
                    children.entry(child_dir.to_string()).or_insert((false, true));
                }
            } else {
                match v {
                    OverlayEntry::Tombstone => {
                        children.remove(rest);
                    }
                    OverlayEntry::File { .. } => {
                        children.insert(rest.to_string(), (true, false));
                    }
                    OverlayEntry::Dir => {
                        children.insert(rest.to_string(), (false, true));
                    }
                }
            }
        }

        Ok(children)
    }

    fn op_glob(
        &self,
        root: &str,
        args: &Value,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<Value> {
        let pattern = args["pattern"].as_str().unwrap_or("*");
        let norm_root = validate_relative_path(root)?;
        let norm_pattern = validate_relative_path(pattern)?;
        let _ = LocalCaps::resolve_confined(&self.base_root, ".", &norm_root)?;
        self.check_subdir_path(&norm_root, fs_grant)?;

        let glob = Glob::new(&norm_pattern)
            .map_err(|e| TineError::InvalidInput(e.to_string()))?
            .compile_matcher();

        let mut live = self.collect_live_base_files(fs_grant)?;
        for (path, entry) in &self.entries {
            if matches!(entry, OverlayEntry::File { .. }) {
                live.insert(path.clone());
            }
        }

        let mut filtered = Vec::new();
        for rel in live {
            if (norm_root == "."
                || rel == norm_root
                || rel.starts_with(&format!("{norm_root}/")))
                && glob.is_match(&rel)
                && self.check_read_path(&rel, fs_grant).is_ok()
            {
                filtered.push(Value::String(rel));
            }
        }
        Ok(Value::Array(filtered))
    }

    fn collect_live_base_files(
        &self,
        fs_grant: Option<&CompiledFsGrant>,
    ) -> Result<BTreeSet<String>> {
        let mut visited = std::collections::HashSet::new();
        let mut base_files = Vec::new();
        collect_files_confined_with_grant(
            &self.base_root,
            &self.base_root,
            fs_grant,
            &mut visited,
            &mut base_files,
        )?;

        let mut live = BTreeSet::new();
        for rel in base_files {
            let blocked_by_ancestor = ancestors_of(&rel).into_iter().any(|anc| {
                matches!(
                    self.entries.get(&anc),
                    Some(OverlayEntry::Tombstone | OverlayEntry::File { .. })
                )
            });
            if blocked_by_ancestor {
                continue;
            }
            if matches!(
                self.entries.get(&rel),
                Some(OverlayEntry::Tombstone | OverlayEntry::Dir)
            ) {
                continue;
            }
            live.insert(rel);
        }
        Ok(live)
    }

    fn promote_tombstoned_ancestors(&mut self, norm_path: &str) {
        promote_tombstoned_ancestors_in(&mut self.entries, norm_path);
    }
}

fn promote_tombstoned_ancestors_in(entries: &mut BTreeMap<String, OverlayEntry>, norm_path: &str) {
    for anc in ancestors_of(norm_path) {
        if matches!(entries.get(&anc), Some(OverlayEntry::Tombstone)) {
            entries.insert(anc, OverlayEntry::Dir);
        }
    }
}

fn validate_manifest_consistency(
    entries: &BTreeMap<String, OverlayEntry>,
) -> std::result::Result<(), String> {
    for (path, entry) in entries {
        if matches!(entry, OverlayEntry::File { .. } | OverlayEntry::Dir) {
            for anc in ancestors_of(path) {
                match entries.get(&anc) {
                    Some(OverlayEntry::File { .. }) => {
                        return Err(format!(
                            "inconsistent manifest: live entry `{path}` lies beneath file `{anc}`"
                        ));
                    }
                    Some(OverlayEntry::Tombstone) => {
                        return Err(format!(
                            "inconsistent manifest: live entry `{path}` lies beneath tombstone `{anc}`"
                        ));
                    }
                    Some(OverlayEntry::Dir) | None => {}
                }
            }
        }
    }
    Ok(())
}

fn collect_subtree_confined(
    root: &Path,
    subtree_root: &Path,
    dir: &Path,
    active_ancestors: &mut std::collections::HashSet<PathBuf>,
    out_files: &mut BTreeSet<String>,
    out_dirs: &mut BTreeSet<String>,
) -> Result<()> {
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return Ok(());
    };
    if !canon_dir.starts_with(root) || !active_ancestors.insert(canon_dir.clone()) {
        return Ok(());
    }
    let res = (|| -> Result<()> {
        let mut dir_entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        dir_entries.sort_by_key(|e| e.file_name());
        for entry in dir_entries {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let Ok(rel_p) = path.strip_prefix(subtree_root) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if rel.is_empty() || rel == "." {
                continue;
            }
            if meta.file_type().is_symlink() {
                let Ok(canon) = fs::canonicalize(&path) else {
                    continue;
                };
                if !canon.starts_with(root) {
                    continue;
                }
                if canon.is_dir() {
                    out_dirs.insert(rel);
                    collect_subtree_confined(
                        root,
                        subtree_root,
                        &path,
                        active_ancestors,
                        out_files,
                        out_dirs,
                    )?;
                } else if canon.is_file() {
                    out_files.insert(rel);
                }
            } else if meta.is_dir() {
                out_dirs.insert(rel);
                collect_subtree_confined(
                    root,
                    subtree_root,
                    &path,
                    active_ancestors,
                    out_files,
                    out_dirs,
                )?;
            } else if meta.is_file() {
                out_files.insert(rel);
            }
        }
        Ok(())
    })();
    active_ancestors.remove(&canon_dir);
    res
}

fn verify_no_symlinks_in_chain(base: &Path, joined: &Path) -> Result<()> {
    let rel = joined
        .strip_prefix(base)
        .map_err(|_| TineError::PermissionDenied("path outside commit target".into()))?;
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(TineError::PermissionDenied(format!(
                        "refusing to traverse or modify symlink `{}`",
                        cur.display()
                    )));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Validates and applies an [`OverlayManifest`] into `target_dir` using `store`, blocking
/// VCS metadata paths (`.git`, `.wot-ws`) by default.
pub fn commit_manifest_to(
    store: &dyn OverlayBlobStore,
    manifest: &OverlayManifest,
    target_dir: &Path,
) -> Result<CommitStats> {
    commit_manifest_to_with_options(store, manifest, target_dir, CommitOptions::default())
}

/// Validates and applies an [`OverlayManifest`] into `target_dir` using `store` with explicit
/// [`CommitOptions`].
pub fn commit_manifest_to_with_options(
    store: &dyn OverlayBlobStore,
    manifest: &OverlayManifest,
    target_dir: &Path,
    opts: CommitOptions,
) -> Result<CommitStats> {
    if manifest.version != OVERLAY_MANIFEST_VERSION {
        return Err(TineError::InvalidInput(format!(
            "unsupported overlay manifest version {}; expected {OVERLAY_MANIFEST_VERSION}",
            manifest.version
        )));
    }
    let canon_target = canonicalize_dir(target_dir, "commit target")?;
    validate_manifest_consistency(&manifest.entries).map_err(TineError::InvalidInput)?;

    // Validation & planning phase before mutating disk.
    let mut removals: Vec<(usize, String, PathBuf)> = Vec::new();
    let mut explicit_dirs: BTreeSet<String> = BTreeSet::new();
    let mut all_dirs: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    for (path, entry) in &manifest.entries {
        let norm = validate_relative_path(path)?;
        if norm == "." || norm != *path {
            return Err(TineError::InvalidInput(format!(
                "invalid manifest entry path `{path}`"
            )));
        }
        if !opts.allow_vcs_metadata && path_touches_vcs_metadata(&norm) {
            return Err(TineError::PermissionDenied(format!(
                "refusing to commit VCS metadata path `{path}` (set `allow_vcs_metadata: true` to override)"
            )));
        }
        let confined = LocalCaps::resolve_confined(&canon_target, ".", path)?;
        verify_no_symlinks_in_chain(&canon_target, &confined)?;

        match entry {
            OverlayEntry::Dir => {
                explicit_dirs.insert(norm.clone());
                all_dirs.insert(norm.clone());
                for anc in ancestors_of(&norm) {
                    all_dirs.insert(anc);
                }
            }
            OverlayEntry::File { hash, len } => {
                let bytes = store.get(hash)?;
                if bytes.len() as u64 != *len {
                    return Err(TineError::InvalidInput(format!(
                        "manifest length mismatch for `{path}`: expected {len}, blob is {} bytes",
                        bytes.len()
                    )));
                }
                for anc in ancestors_of(&norm) {
                    all_dirs.insert(anc);
                }
                files.push((confined, bytes));
            }
            OverlayEntry::Tombstone => {
                let depth = norm.split('/').count();
                removals.push((depth, norm, confined));
            }
        }
    }

    let mut stats = CommitStats {
        files_written: 0,
        dirs_created: 0,
        files_removed: 0,
    };

    // Phase 1: Removals FIRST, deepest-first (regular files & empty directories).
    removals.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, dst) in removals {
        match fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(TineError::PermissionDenied(format!(
                        "refusing to delete symlink `{}`",
                        dst.display()
                    )));
                }
                if meta.is_dir() {
                    fs::remove_dir(&dst)?;
                } else {
                    fs::remove_file(&dst)?;
                    stats.files_removed += 1;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }

    // Phase 2: Dirs SECOND, shallowest-first (removing colliding regular files before mkdir).
    let mut sorted_dirs: Vec<String> = all_dirs.into_iter().collect();
    sorted_dirs.sort_by(|a, b| a.split('/').count().cmp(&b.split('/').count()).then_with(|| a.cmp(b)));
    for rel_dir in sorted_dirs {
        let dir_path = canon_target.join(&rel_dir);
        match fs::symlink_metadata(&dir_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(TineError::PermissionDenied(format!(
                        "refusing to traverse or replace symlink `{}`",
                        dir_path.display()
                    )));
                }
                if !meta.is_dir() {
                    fs::remove_file(&dir_path)?;
                    fs::create_dir(&dir_path)?;
                    if explicit_dirs.contains(&rel_dir) {
                        stats.dirs_created += 1;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&dir_path)?;
                if explicit_dirs.contains(&rel_dir) {
                    stats.dirs_created += 1;
                }
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Phase 3: Files THIRD (removing empty colliding directory before write).
    for (dst, bytes) in files {
        match fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(TineError::PermissionDenied(format!(
                        "refusing to overwrite symlink `{}`",
                        dst.display()
                    )));
                }
                if meta.is_dir() {
                    fs::remove_dir(&dst)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        fs::write(&dst, bytes)?;
        stats.files_written += 1;
    }

    Ok(stats)
}

/// Resolves opt-in `vc.read` (`{ "object_id": "blake3:..." }`) and `vc.commit`
/// (`edits[*].content_object_id`) replay entries against a content-addressed [`OverlayBlobStore`],
/// returning `TineError::NotFound` if any object was purged.
pub fn hydrate_vc_replay_log(log: &HostCallLog, store: &dyn OverlayBlobStore) -> Result<HostCallLog> {
    let mut out = log.clone();
    for rec in &mut out.records {
        if rec.capability == "vc"
            && rec.method == "read"
            && let Ok(Value::Object(map)) = &mut rec.result
            && map.get("bytes").is_none_or(|b| b.is_null())
            && map.get("bytes_b64").is_none_or(|b| b.is_null())
            && let Some(Value::String(oid)) = map.get("object_id").cloned()
        {
            validate_blake3_hash(&oid)?;
            let bytes = store.get(&oid).map_err(|err| match err {
                TineError::NotFound(_) => {
                    TineError::NotFound(format!("vc replay object `{oid}` was purged or missing"))
                }
                other => other,
            })?;
            map.insert(
                "bytes_b64".to_string(),
                Value::String(tine_std::reply_schema::encode_base64(&bytes)),
            );
        }
        if rec.capability == "vc"
            && rec.method == "commit"
            && let Value::Object(ref mut args_map) = rec.args
            && let Some(Value::Array(edits)) = args_map.get_mut("edits")
        {
            for edit in edits {
                if let Value::Object(edit_map) = edit
                    && edit_map.get("content").is_none_or(|c| c.is_null())
                    && let Some(Value::String(oid)) = edit_map.get("content_object_id").cloned()
                {
                    validate_blake3_hash(&oid)?;
                    let bytes = store.get(&oid).map_err(|err| match err {
                        TineError::NotFound(_) => TineError::NotFound(format!(
                            "vc commit replay object `{oid}` was purged or missing"
                        )),
                        other => other,
                    })?;
                    let byte_vals: Vec<Value> =
                        bytes.into_iter().map(|b| Value::Int(b as i64)).collect();
                    edit_map.remove("content_object_id");
                    edit_map.insert("content".to_string(), Value::Array(byte_vals));
                }
            }
        }
    }
    Ok(out)
}

fn ancestors_of(norm_path: &str) -> Vec<String> {
    let parts: Vec<&str> = norm_path.split('/').collect();
    if parts.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(parts.len() - 1);
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        out.push(cur.clone());
    }
    out
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key]
        .as_str()
        .ok_or_else(|| TineError::InvalidInput(format!("missing {key}")))
}

fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}
