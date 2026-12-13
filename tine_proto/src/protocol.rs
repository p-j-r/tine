//! Typed `eh-tine` protocol grants, resource limits, diagnostics, and request messages.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::profile::CapProfile;
use crate::wot::{
    default_protected_vc_paths, is_protected_vc_path_with, normalize_relative_path,
};

/// Default deterministic clock seed (epoch milliseconds) when none is configured.
pub const DEFAULT_CLOCK_SEED: u64 = 1_700_000_000_000;
/// Default deterministic PRNG seed when none is configured.
pub const DEFAULT_RAND_SEED: u64 = 0x7469_6e65_7261_6e64;

/// Current manifest schema version emitted by overlay manifests.
pub const OVERLAY_MANIFEST_VERSION: u16 = 1;
/// Default maximum total dirty payload bytes held in an overlay (`16 MiB`).
pub const DEFAULT_MAX_OVERLAY_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum number of dirty/tombstone entries tracked in an overlay.
pub const DEFAULT_MAX_OVERLAY_ENTRIES: usize = 4_096;

fn default_clock_seed() -> u64 {
    DEFAULT_CLOCK_SEED
}

fn default_rand_seed() -> u64 {
    DEFAULT_RAND_SEED
}

fn default_max_overlay_bytes() -> u64 {
    DEFAULT_MAX_OVERLAY_BYTES
}

fn default_max_overlay_entries() -> usize {
    DEFAULT_MAX_OVERLAY_ENTRIES
}

fn default_true() -> bool {
    true
}

/// Single path entry recorded in an [`OverlayManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlayEntry {
    File { hash: String, len: u64 },
    Dir,
    Tombstone,
}

/// Compact, host-side overlay manifest referencing external content-addressed blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayManifest {
    pub version: u16,
    pub base_tree_hash: String,
    pub total_bytes: u64,
    pub entries: BTreeMap<String, OverlayEntry>,
}

/// Host grant configuration enabling CoW overlay backing for `cx.work`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayGrantConfig {
    #[serde(default)]
    pub base_dir: Option<PathBuf>,
    #[serde(default = "default_max_overlay_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_max_overlay_entries")]
    pub max_entries: usize,
    #[serde(default = "default_true")]
    pub verify_base_hash: bool,
}

impl Default for OverlayGrantConfig {
    fn default() -> Self {
        Self {
            base_dir: None,
            max_bytes: DEFAULT_MAX_OVERLAY_BYTES,
            max_entries: DEFAULT_MAX_OVERLAY_ENTRIES,
            verify_base_hash: true,
        }
    }
}

/// Attenuation grant configuration for `cx.vc` (`eh_grant.vc`: `repos`, `ro`, `rw`, `deny`,
/// `protected_paths`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcGrantConfig {
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub ro: Vec<String>,
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default = "default_protected_vc_paths")]
    pub protected_paths: Vec<String>,
}

impl Default for VcGrantConfig {
    fn default() -> Self {
        Self {
            repos: Vec::new(),
            ro: Vec::new(),
            rw: Vec::new(),
            deny: Vec::new(),
            protected_paths: default_protected_vc_paths(),
        }
    }
}

impl VcGrantConfig {
    fn norm_prefix(raw: &str) -> Result<String, String> {
        normalize_relative_path(raw)
    }

    fn prefix_covers(prefix: &str, candidate: &str) -> bool {
        let Ok(np) = Self::norm_prefix(prefix) else {
            return false;
        };
        let Ok(nc) = Self::norm_prefix(candidate) else {
            return false;
        };
        if np == "." {
            return true;
        }
        nc == np || nc.starts_with(&format!("{np}/"))
    }

    fn is_denied(&self, norm_path: &str) -> bool {
        self.deny
            .iter()
            .any(|d| Self::prefix_covers(d, norm_path))
    }

    fn check_read_path(&self, raw: &str) -> Result<(), String> {
        let norm = Self::norm_prefix(raw)?;
        if self.is_denied(&norm) {
            return Err(format!("vc path `{norm}` is denied by grant"));
        }
        if self
            .ro
            .iter()
            .chain(self.rw.iter())
            .any(|p| Self::prefix_covers(p, &norm))
        {
            Ok(())
        } else {
            Err(format!("vc path `{norm}` is outside read grant"))
        }
    }

    fn check_write_path(&self, raw: &str) -> Result<(), String> {
        let norm = Self::norm_prefix(raw)?;
        if is_protected_vc_path_with(&norm, &self.protected_paths) {
            return Err(format!(
                "protected path `{norm}` cannot be modified via cx.vc"
            ));
        }
        if self.is_denied(&norm) {
            return Err(format!("vc path `{norm}` is denied by grant"));
        }
        if self.rw.iter().any(|p| Self::prefix_covers(p, &norm)) {
            Ok(())
        } else {
            Err(format!("vc path `{norm}` is outside write grant"))
        }
    }

    /// Attenuates `self` down to a narrower `child` grant, rejecting any widening.
    pub fn attenuate(&self, child: &VcGrantConfig) -> Result<VcGrantConfig, String> {
        let repos = if child.repos.is_empty() {
            self.repos.clone()
        } else {
            if !self.repos.is_empty() {
                for r in &child.repos {
                    if !self.repos.contains(r) {
                        return Err(format!(
                            "cannot widen vc grant to repository `{r}`"
                        ));
                    }
                }
            }
            child.repos.clone()
        };

        let mut protected_paths =
            Vec::with_capacity(self.protected_paths.len() + child.protected_paths.len());
        for p in self
            .protected_paths
            .iter()
            .chain(child.protected_paths.iter())
        {
            if !protected_paths.contains(p) {
                protected_paths.push(p.clone());
            }
        }

        let mut rw = Vec::with_capacity(child.rw.len());
        for p in &child.rw {
            let norm = Self::norm_prefix(p)?;
            if is_protected_vc_path_with(&norm, &protected_paths) {
                return Err(format!(
                    "cannot grant write access to protected path `{norm}`"
                ));
            }
            if self.is_denied(&norm) {
                return Err(format!("cannot grant denied path `{norm}`"));
            }
            if !self.rw.iter().any(|parent_p| Self::prefix_covers(parent_p, &norm)) {
                return Err(format!(
                    "cannot widen vc write grant beyond parent rw: `{norm}`"
                ));
            }
            rw.push(norm);
        }

        let mut ro = Vec::with_capacity(child.ro.len());
        for p in &child.ro {
            let norm = Self::norm_prefix(p)?;
            if self.is_denied(&norm) {
                return Err(format!("cannot grant denied path `{norm}`"));
            }
            if !self
                .ro
                .iter()
                .chain(self.rw.iter())
                .any(|parent_p| Self::prefix_covers(parent_p, &norm))
            {
                return Err(format!(
                    "cannot widen vc read grant beyond parent ro/rw: `{norm}`"
                ));
            }
            ro.push(norm);
        }

        let mut deny = Vec::new();
        for d in self.deny.iter().chain(child.deny.iter()) {
            let norm = Self::norm_prefix(d)?;
            if !deny.contains(&norm) {
                deny.push(norm);
            }
        }

        Ok(VcGrantConfig {
            repos,
            ro,
            rw,
            deny,
            protected_paths,
        })
    }

    /// Authorizes a single `cx.vc` method invocation against this harness grant before
    /// forwarding it to the brain.
    pub fn authorize(&self, method: &str, args: &JsonValue) -> Result<(), String> {
        if !self.repos.is_empty()
            && let Some(repo) = args.get("repo").and_then(|v| v.as_str())
            && !self.repos.iter().any(|r| r == repo)
        {
            return Err(format!("vc repository `{repo}` is not in grant repos"));
        }

        let root = args.get("root").and_then(|v| v.as_str()).unwrap_or(".");
        match method {
            "repo" | "at" => Ok(()),
            "subdir" | "read" | "list" | "stat" | "blame" => {
                let p = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("missing `path` in vc.{method}"))?;
                self.check_read_path(p)
            }
            "log" => {
                if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                    self.check_read_path(p)
                } else {
                    self.check_read_path(root)
                }
            }
            "search" => {
                if let Some(arr) = args.get("paths").and_then(|v| v.as_array())
                    && !arr.is_empty()
                {
                    for item in arr {
                        let p = item
                            .as_str()
                            .ok_or_else(|| "non-string entry in vc.search paths".to_string())?;
                        self.check_read_path(p)?;
                    }
                    Ok(())
                } else {
                    self.check_read_path(root)
                }
            }
            "diff" => self.check_read_path(root),
            "findings" | "status" | "check" => {
                let norm_root = Self::norm_prefix(root)?;
                if norm_root != "." {
                    self.check_read_path(&norm_root)
                } else if self.is_denied(".") {
                    Err("vc root is denied by grant".to_string())
                } else if self.ro.is_empty() && self.rw.is_empty() {
                    Err("vc grant has no readable or writable prefixes".to_string())
                } else {
                    Ok(())
                }
            }
            "commit" => {
                if args.get("writable").and_then(|v| v.as_bool()) == Some(false) {
                    return Err("cannot commit using a read-only vc handle".to_string());
                }
                let edits = args
                    .get("edits")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "missing `edits` array in vc.commit".to_string())?;
                if edits.is_empty() {
                    return self.check_write_path(root);
                }
                for edit in edits {
                    let p = edit
                        .get("path")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "missing `path` in vc.commit edit".to_string())?;
                    self.check_write_path(p)?;
                }
                Ok(())
            }
            "submit" => {
                if args.get("writable").and_then(|v| v.as_bool()) == Some(false) {
                    return Err("cannot submit using a read-only vc handle".to_string());
                }
                let norm_root = Self::norm_prefix(root)?;
                if norm_root != "." {
                    self.check_write_path(&norm_root)
                } else if self.is_denied(".") {
                    Err("vc root is denied by grant".to_string())
                } else if self.rw.is_empty() {
                    Err("vc grant has no writable prefixes for submit".to_string())
                } else {
                    Ok(())
                }
            }
            _ => Err(format!("unknown vc method `{method}`")),
        }
    }
}

/// Grant configuration parsed from `start` / `restore` frames (Appendix A.3 / A.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantConfig {
    #[serde(default)]
    pub profile: Option<CapProfile>,
    #[serde(default, alias = "fs_ro")]
    pub repo_dir: Option<PathBuf>,
    #[serde(default, alias = "fs_rw")]
    pub work_dir: Option<PathBuf>,
    #[serde(default)]
    pub work_overlay: Option<OverlayGrantConfig>,
    #[serde(default)]
    pub allow_exec: bool,
    #[serde(default = "default_true")]
    pub allow_agents: bool,
    #[serde(default = "default_true")]
    pub allow_judge: bool,
    #[serde(default = "default_true")]
    pub allow_transcript: bool,
    #[serde(default = "default_true")]
    pub allow_clock: bool,
    #[serde(default = "default_true")]
    pub allow_rand: bool,
    #[serde(default = "default_true")]
    pub allow_vc: bool,
    #[serde(default)]
    pub vc: Option<VcGrantConfig>,
}

impl Default for GrantConfig {
    fn default() -> Self {
        Self {
            profile: None,
            repo_dir: None,
            work_dir: None,
            work_overlay: None,
            allow_exec: false,
            allow_agents: true,
            allow_judge: true,
            allow_transcript: true,
            allow_clock: true,
            allow_rand: true,
            allow_vc: true,
            vc: None,
        }
    }
}

impl GrantConfig {
    /// Computes the effective [`CapProfile`] combining the explicit/default profile with
    /// `repo_dir` auto-enabling and boolean `allow_*` flags.
    pub fn effective_profile(&self) -> CapProfile {
        let mut p = self.profile.unwrap_or_default();
        if self.repo_dir.is_some() {
            p = p.with(CapProfile::REPO);
        }
        if !self.allow_vc {
            p = p.without(CapProfile::VC | CapProfile::VC_WRITE);
        }
        if !self.allow_agents {
            p = p.without(CapProfile::AGENTS);
        }
        if !self.allow_judge {
            p = p.without(CapProfile::JUDGE);
        }
        if !self.allow_transcript {
            p = p.without(CapProfile::TRANSCRIPT);
        }
        if !self.allow_clock {
            p = p.without(CapProfile::CLOCK);
        }
        if !self.allow_rand {
            p = p.without(CapProfile::RAND);
        }
        p
    }
}

/// Resource limits parsed from `start` / `restore` frames with defaults matching `VmLimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostLimits {
    pub max_fuel: u64,
    pub max_memory_bytes: u64,
    pub max_recursion_depth: usize,
    pub max_output_bytes: usize,
    pub default_max_host_calls: u64,
    pub max_host_calls_per_cap: BTreeMap<String, u64>,
    pub max_time_ms: Option<u64>,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_recursion_depth: 512,
            max_output_bytes: 4 * 1024 * 1024,
            default_max_host_calls: 10_000,
            max_host_calls_per_cap: BTreeMap::new(),
            max_time_ms: None,
        }
    }
}

/// Structured check diagnostic emitted in `checked.errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDiagnostic {
    pub code: String,
    pub message: String,
    pub line: u32,
    pub col: u32,
    pub snippet: String,
    pub help: Option<String>,
}

/// Request payload for `op: "check"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckReq {
    #[serde(default)]
    pub id: Option<JsonValue>,
    pub source: String,
    #[serde(default = "default_true")]
    pub require_entrypoint: bool,
    #[serde(default)]
    pub profile: Option<CapProfile>,
}

/// Request payload for `op: "start"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartReq {
    pub session_id: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub bytecode_hash: Option<String>,
    #[serde(default)]
    pub bytecode_in_payload: bool,
    #[serde(default)]
    pub grant: GrantConfig,
    #[serde(default)]
    pub limits: HostLimits,
    #[serde(default = "default_clock_seed")]
    pub clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    pub rand_seed: u64,
    #[serde(default = "default_true")]
    pub require_entrypoint: bool,
    #[serde(default)]
    pub record_replay_log: Option<bool>,
}

/// Request payload for `op: "resume"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResumeReq {
    pub session_id: String,
    pub reply: ResumeReplyMsg,
}

/// Reply sub-object carried in `resume` requests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResumeReplyMsg {
    pub ok: bool,
    #[serde(default)]
    pub value: Option<JsonValue>,
    #[serde(default)]
    pub error: Option<JsonValue>,
}

/// Request payload for `op: "snapshot"` and `op: "stop"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdReq {
    pub session_id: String,
}

/// Request payload for `op: "restore"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreReq {
    pub session_id: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub bytecode_hash: Option<String>,
    #[serde(default)]
    pub bytecode_len: Option<usize>,
    #[serde(default)]
    pub grant: GrantConfig,
    #[serde(default)]
    pub limits: HostLimits,
    #[serde(default = "default_clock_seed")]
    pub clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    pub rand_seed: u64,
    #[serde(default)]
    pub clock_ms: Option<u64>,
    #[serde(default)]
    pub rng_state: Option<JsonValue>,
    #[serde(default)]
    pub replay_log: Option<JsonValue>,
    #[serde(default = "default_true")]
    pub require_entrypoint: bool,
    #[serde(default = "default_true")]
    pub allow_migrate: bool,
    #[serde(default)]
    pub work_overlay: Option<OverlayManifest>,
    #[serde(default)]
    pub record_replay_log: Option<bool>,
}

/// Request payload for `op: "overlay_commit"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayCommitReq {
    pub manifest: OverlayManifest,
    pub target_dir: PathBuf,
}

/// Reply payload for `op: "module_reply"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleReplyMsg {
    pub name: String,
    #[serde(default)]
    pub found: Option<bool>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub blake3_hash: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}
