use crate::collections::BTreeMap;
use crate::error::{Result, TineError};
use crate::json::Value;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// A host call issued by `cx` capabilities or replayed by the `test-host` oracle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostRequest {
    pub capability: String,
    pub method: String,
    pub args: Value,
}

/// Recorded host-call event for deterministic replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostCallRecord {
    pub capability: String,
    pub method: String,
    pub args: Value,
    pub result: std::result::Result<Value, TineError>,
}

/// Ordered sequence of recorded host calls.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostCallLog {
    pub records: Vec<HostCallRecord>,
}

/// Backend trait bridging `cx` capability methods to either `SimHost` or `ReplayHost`.
pub trait HostBackend: Send + Sync {
    fn call(&self, req: HostRequest) -> Result<Value>;
}

/// Tiny single-threaded executor used by the `rustc` oracle and `sim` runners.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(fut);
    loop {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => {}
        }
    }
}

/// Deterministic test-host backend that replays a recorded [`HostCallLog`].
pub struct ReplayHost {
    records: Vec<HostCallRecord>,
    cursor: Mutex<usize>,
}

impl ReplayHost {
    pub fn new(log: HostCallLog) -> Self {
        Self {
            records: log.records,
            cursor: Mutex::new(0),
        }
    }

    pub fn is_exhausted(&self) -> bool {
        let idx = *self.cursor.lock().expect("cursor lock");
        idx == self.records.len()
    }

    pub fn remaining(&self) -> usize {
        let idx = *self.cursor.lock().expect("cursor lock");
        self.records.len().saturating_sub(idx)
    }
}

impl HostBackend for ReplayHost {
    fn call(&self, req: HostRequest) -> Result<Value> {
        let mut idx = self.cursor.lock().expect("cursor lock");
        let rec = self.records.get(*idx).ok_or_else(|| {
            TineError::Host(format!(
                "replay log exhausted at call {}.{}",
                req.capability, req.method
            ))
        })?;
        if rec.capability != req.capability || rec.method != req.method || rec.args != req.args {
            return Err(TineError::Host(format!(
                "replay mismatch at index {}: expected {}.{}({}), got {}.{}({})",
                *idx,
                rec.capability,
                rec.method,
                crate::json::to_string(&rec.args),
                req.capability,
                req.method,
                crate::json::to_string(&req.args),
            )));
        }
        *idx += 1;
        rec.result.clone()
    }
}

/// Fixture definition for `sim` backend and `tine_bench`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimFixture {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default = "default_clock_seed")]
    pub clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    pub rand_seed: u64,
    #[serde(default)]
    pub agents: Vec<AgentReplyRule>,
    #[serde(default)]
    pub judge: Vec<JudgeReplyRule>,
    #[serde(default)]
    pub check_command: Vec<CommandCheckReplyRule>,
    #[serde(default)]
    pub exec: Vec<ExecReplyRule>,
    #[serde(default)]
    pub transcript_initial: String,
    #[serde(default = "default_true")]
    pub transcript_accept_propose: bool,
    #[serde(default)]
    pub transcript_stats: Option<SimTranscriptStats>,
    #[serde(default = "default_true")]
    pub allow_exec: bool,
    #[serde(default)]
    pub vc: SimVcFixture,
}

impl SimFixture {
    /// Parse a JSON fixture string strictly (`deny_unknown_fields`).
    pub fn from_json_str(raw: &str) -> Result<Self> {
        serde_json::from_str(raw).map_err(|e| TineError::Json(e.to_string()))
    }
}

impl Default for SimFixture {
    fn default() -> Self {
        Self {
            id: String::new(),
            category: String::new(),
            prompt: String::new(),
            clock_seed: default_clock_seed(),
            rand_seed: default_rand_seed(),
            agents: Vec::new(),
            judge: Vec::new(),
            check_command: Vec::new(),
            exec: Vec::new(),
            transcript_initial: String::new(),
            transcript_accept_propose: true,
            transcript_stats: None,
            allow_exec: true,
            vc: SimVcFixture::default(),
        }
    }
}

/// Fixture repository state for simulated `cx.vc` server calls.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimVcFixture {
    #[serde(default)]
    pub repos: BTreeMap<String, SimVcRepo>,
}

/// Single repository definition inside [`SimVcFixture`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimVcRepo {
    /// Map of revision selector (`"main@tip"`, `"main@1"`, `"rev:..."`, etc.) -> `{ rel_path -> contents }`.
    #[serde(default)]
    pub revisions: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub log: Vec<crate::cx::LogEntry>,
    #[serde(default)]
    pub blame: BTreeMap<String, Vec<crate::cx::BlameLine>>,
    #[serde(default)]
    pub findings: BTreeMap<String, Vec<crate::cx::Diagnostic>>,
    #[serde(default)]
    pub statuses: BTreeMap<String, crate::cx::ChangeStatus>,
    #[serde(default)]
    pub checks: BTreeMap<String, crate::cx::CheckRun>,
    #[serde(default)]
    pub submits: BTreeMap<String, crate::cx::SubmitStatus>,
    #[serde(default)]
    pub deny_paths: Vec<String>,
}

fn default_clock_seed() -> u64 {
    1_700_000_000_000
}

fn default_rand_seed() -> u64 {
    0x7469_6e65_7261_6e64
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentReplyRule {
    #[serde(default)]
    pub prompt_contains: String,
    #[serde(default)]
    pub found: bool,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub text: String,
    #[serde(default = "default_ok_status")]
    pub status: String,
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default = "default_null")]
    pub data: Value,
}

fn default_ok_status() -> String {
    "ok".to_string()
}

fn default_null() -> Value {
    Value::Null
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeReplyRule {
    #[serde(default)]
    pub state_contains: String,
    #[serde(default)]
    pub question_contains: String,
    #[serde(default)]
    pub id_contains: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub answer: bool,
    #[serde(default)]
    pub answer_value: Option<Value>,
    #[serde(default)]
    pub prob: Option<f64>,
    #[serde(default = "default_true")]
    pub calibrated: bool,
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub reason: String,
}

impl Default for JudgeReplyRule {
    fn default() -> Self {
        Self {
            state_contains: String::new(),
            question_contains: String::new(),
            id_contains: String::new(),
            kind: String::new(),
            answer: false,
            answer_value: None,
            prob: None,
            calibrated: true,
            backend: String::new(),
            reason: String::new(),
        }
    }
}

fn default_allow_decision() -> String {
    "allow".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandCheckReplyRule {
    #[serde(default)]
    pub cmd_contains: String,
    #[serde(default = "default_allow_decision")]
    pub decision: String,
    #[serde(default = "default_true")]
    pub allowed: bool,
    #[serde(default = "default_true")]
    pub fast_path: bool,
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub fail_closed: Option<bool>,
    #[serde(default)]
    pub latency_us: u64,
    #[serde(default)]
    pub reason: Option<Value>,
    #[serde(default)]
    pub metadata: Option<crate::cx::CommandCheckMetadata>,
}

impl Default for CommandCheckReplyRule {
    fn default() -> Self {
        Self {
            cmd_contains: String::new(),
            decision: default_allow_decision(),
            allowed: true,
            fast_path: true,
            cached: false,
            fail_closed: None,
            latency_us: 0,
            reason: None,
            metadata: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecReplyRule {
    #[serde(default)]
    pub cmd_contains: String,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub job_id: String,
    #[serde(default)]
    pub status: Option<i32>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub out_file: Option<String>,
    #[serde(default)]
    pub files_changed: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimTranscriptStats {
    #[serde(default)]
    pub invalidated_tokens: u64,
    #[serde(default)]
    pub preserved_prefix_tokens: u64,
    #[serde(default)]
    pub estimated_recache_microusd: u64,
    #[serde(default)]
    pub stats: BTreeMap<String, Value>,
    #[serde(default)]
    pub formatted: String,
}

#[cfg(feature = "sim")]
#[path = "vc_local.rs"]
mod vc_local;

#[cfg(feature = "sim")]
pub use sim_impl::{
    ClockMode, SimHost, SimHostConfig, SimHostSnapshot, SimVcMountSnapshot, SimVcRepoSnapshot,
};
#[cfg(feature = "sim")]
pub use vc_local::{VcMountConfig, VcMountSource, default_local_vc_protected_paths};

#[cfg(feature = "sim")]
mod sim_impl {
    use super::*;
    use crate::path;
    use globset::Glob;
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;
    use vc_local::{
        MountedVcRepo, is_skipped_walk_path, vc_confine_path, vc_path_denied, vc_under_root,
    };

    fn u64_to_json_int(v: u64, field: &str) -> Result<Value> {
        i64::try_from(v)
            .map(Value::Int)
            .map_err(|_| TineError::InvalidInput(format!("{field} value {v} exceeds i64::MAX")))
    }

    fn usize_to_json_int(v: usize, field: &str) -> Result<Value> {
        i64::try_from(v)
            .map(Value::Int)
            .map_err(|_| TineError::InvalidInput(format!("{field} value {v} exceeds i64::MAX")))
    }

    /// Clock advancement policy for [`SimHost`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
    pub enum ClockMode {
        /// Deterministic virtual millisecond counter starting at `clock_seed` and incrementing by 1 per call.
        #[default]
        Virtual,
        /// Wall-clock milliseconds from `SystemTime::now()` since `UNIX_EPOCH`, clamped monotonically
        /// against the last returned timestamp (`max(last_clock_ms, epoch_ms)`).
        Real,
    }

    /// Runtime configuration for [`SimHost`] (VC mounts, clock mode, and explicit seeds).
    #[derive(Debug, Clone, Default)]
    pub struct SimHostConfig {
        pub clock_mode: ClockMode,
        pub clock_seed_ms: Option<u64>,
        pub rand_seed: Option<u64>,
        pub vc_mounts: Vec<VcMountConfig>,
    }

    /// Serialized mount configuration and pinned Git `HEAD` SHA for a mounted `cx.vc` repository.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SimVcMountSnapshot {
        pub name: String,
        pub kind: String,
        pub path: PathBuf,
        pub read_only: bool,
        pub protected_paths: Vec<String>,
        pub deny_paths: Vec<String>,
        pub pinned_head_sha: Option<String>,
    }

    /// Serialized runtime state for a fixture-backed `cx.vc` repository.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SimVcRepoSnapshot {
        pub data: SimVcRepo,
        pub changed_paths_by_rev: BTreeMap<String, Vec<String>>,
    }

    /// Complete serializable snapshot of [`SimHost`] state for CLI pause/resume sidecars.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SimHostSnapshot {
        pub fixture: SimFixture,
        pub repo_root: Option<PathBuf>,
        pub clock_mode: ClockMode,
        pub clock_ms: u64,
        pub rng_state: u64,
        pub next_agent_id: u64,
        pub spawned: BTreeMap<String, String>,
        pub agent_messages: BTreeMap<String, Vec<String>>,
        pub transcript: String,
        pub vc_state: BTreeMap<String, SimVcRepoSnapshot>,
        pub mounted_vcs: Vec<SimVcMountSnapshot>,
        pub host_call_log: HostCallLog,
        #[serde(default)]
        pub work_files: BTreeMap<String, Vec<u8>>,
        #[serde(default)]
        pub work_dirs: Vec<String>,
    }

    #[derive(Debug, Clone)]
    struct SimVcRepoRuntime {
        data: SimVcRepo,
        changed_paths_by_rev: BTreeMap<String, Vec<String>>,
    }

    impl SimVcRepoRuntime {
        fn new(mut data: SimVcRepo, default_clock_ms: u64) -> Self {
            let ordered_revs = sort_fixture_revisions(&data.revisions);
            let mut changed_paths_by_rev: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut prev_tree: Option<&BTreeMap<String, String>> = None;
            let mut synth_entries: Vec<crate::cx::LogEntry> = Vec::new();

            for (idx, rev_name) in ordered_revs.iter().enumerate() {
                let Some(tree) = data.revisions.get(rev_name) else {
                    continue;
                };
                let changed: Vec<String> = match prev_tree {
                    None => tree.keys().cloned().collect(),
                    Some(prev) => {
                        let mut paths: std::collections::BTreeSet<&str> =
                            std::collections::BTreeSet::new();
                        for k in prev.keys().chain(tree.keys()) {
                            if prev.get(k) != tree.get(k) {
                                paths.insert(k.as_str());
                            }
                        }
                        paths.into_iter().map(ToString::to_string).collect()
                    }
                };
                changed_paths_by_rev.insert(rev_name.clone(), changed);

                let is_tip_alias = rev_name == "main@tip"
                    && prev_tree.is_some_and(|prev| prev == tree);
                if !is_tip_alias {
                    let seq = (synth_entries.len() + 1) as u64;
                    synth_entries.push(crate::cx::LogEntry {
                        seq,
                        rev: rev_name.clone(),
                        by: "operator".to_string(),
                        desc: format!("revision {rev_name}"),
                        ts: default_clock_ms.saturating_add(seq),
                    });
                } else if idx > 0
                    && let Some(last) = synth_entries.last_mut()
                {
                    last.rev = "main@tip".to_string();
                }

                prev_tree = Some(tree);
            }

            if data.log.is_empty() && !synth_entries.is_empty() {
                synth_entries.reverse();
                data.log = synth_entries;
            }

            Self {
                data,
                changed_paths_by_rev,
            }
        }
    }

    fn sort_fixture_revisions(
        revisions: &BTreeMap<String, BTreeMap<String, String>>,
    ) -> Vec<String> {
        let mut keys: Vec<String> = revisions.keys().cloned().collect();
        keys.sort_by_key(|k| {
            if k == "main@tip" {
                (2u8, 0u64, k.clone())
            } else if let Some(rest) = k.strip_prefix("main@")
                && let Ok(n) = rest.parse::<u64>()
            {
                (0u8, n, k.clone())
            } else if let Some(rest) = k.strip_prefix("rev:")
                && let Ok(n) = rest.parse::<u64>()
            {
                (1u8, n, k.clone())
            } else {
                (1u8, u64::MAX, k.clone())
            }
        });
        keys
    }

    /// Simulation host serving `cx.repo` from a fixture directory, `cx.work` from a fresh
    /// temporary copy, scripted replies for `agents`/`judge`/`exec`/`transcript`, deterministic or
    /// monotonic real `clock`/`rand`, and fixture-backed or locally mounted `cx.vc` repositories.
    pub struct SimHost {
        _repo_temp_dir: Option<TempDir>,
        repo_root: PathBuf,
        work_dir: TempDir,
        work_root: PathBuf,
        fixture: SimFixture,
        clock_mode: ClockMode,
        clock_ms: Mutex<u64>,
        rng_state: Mutex<u64>,
        next_agent_id: Mutex<u64>,
        spawned: Mutex<BTreeMap<String, String>>,
        agent_messages: Mutex<BTreeMap<String, Vec<String>>>,
        transcript: Mutex<String>,
        vc_state: Mutex<BTreeMap<String, SimVcRepoRuntime>>,
        mounted_vcs: Mutex<BTreeMap<String, MountedVcRepo>>,
        mounted_vc_configs: Mutex<Vec<SimVcMountSnapshot>>,
        log: Mutex<Vec<HostCallRecord>>,
    }

    impl SimHost {
        pub fn new(repo_dir: impl AsRef<Path>, fixture: SimFixture) -> Result<Self> {
            Self::with_config(repo_dir, fixture, SimHostConfig::default())
        }

        /// Construct a [`SimHost`] with explicit [`SimHostConfig`] (mounted `--vc` repos,
        /// `ClockMode`, and optional seed overrides).
        pub fn with_config(
            repo_dir: impl AsRef<Path>,
            fixture: SimFixture,
            config: SimHostConfig,
        ) -> Result<Self> {
            let repo_root = fs::canonicalize(repo_dir.as_ref())?;
            Self::init_internal(None, repo_root, fixture, config)
        }

        /// Construct a [`SimHost`] with an empty read-only `cx.repo` directory (suitable when
        /// running without `--fixture` or `--repo`, e.g. with `--vc` mounts only).
        pub fn new_unmounted(fixture: SimFixture, config: SimHostConfig) -> Result<Self> {
            let repo_temp = TempDir::new()?;
            let repo_root = fs::canonicalize(repo_temp.path())?;
            Self::init_internal(Some(repo_temp), repo_root, fixture, config)
        }

        fn init_internal(
            repo_temp: Option<TempDir>,
            repo_root: PathBuf,
            fixture: SimFixture,
            config: SimHostConfig,
        ) -> Result<Self> {
            let work_dir = TempDir::new()?;
            let work_root = fs::canonicalize(work_dir.path())?;
            let clock_ms = match config.clock_seed_ms {
                Some(ms) => ms,
                None if config.clock_mode == ClockMode::Real => 0,
                None => fixture.clock_seed,
            };
            let rng_state = config.rand_seed.unwrap_or(fixture.rand_seed);
            let transcript = fixture.transcript_initial.clone();

            let mut vc_runtime = BTreeMap::new();
            for (name, repo) in &fixture.vc.repos {
                vc_runtime.insert(
                    name.clone(),
                    SimVcRepoRuntime::new(repo.clone(), fixture.clock_seed),
                );
            }

            let mut mounted_vcs = BTreeMap::new();
            let mut mounted_vc_configs = Vec::with_capacity(config.vc_mounts.len());
            for mount in config.vc_mounts {
                if mounted_vcs.contains_key(&mount.name) {
                    return Err(TineError::InvalidInput(format!(
                        "duplicate vc mount repository name `{}`",
                        mount.name
                    )));
                }
                let name = mount.name.clone();
                let mounted = MountedVcRepo::open(mount.clone(), fixture.clock_seed)?;
                let mount_snap = snapshot_mount_config(&mount)?;
                mounted_vcs.insert(name, mounted);
                mounted_vc_configs.push(mount_snap);
            }

            Ok(Self {
                _repo_temp_dir: repo_temp,
                repo_root,
                work_dir,
                work_root,
                fixture,
                clock_mode: config.clock_mode,
                clock_ms: Mutex::new(clock_ms),
                rng_state: Mutex::new(rng_state),
                next_agent_id: Mutex::new(1),
                spawned: Mutex::new(BTreeMap::new()),
                agent_messages: Mutex::new(BTreeMap::new()),
                transcript: Mutex::new(transcript),
                vc_state: Mutex::new(vc_runtime),
                mounted_vcs: Mutex::new(mounted_vcs),
                mounted_vc_configs: Mutex::new(mounted_vc_configs),
                log: Mutex::new(Vec::new()),
            })
        }

        /// Mount a local or Git-backed repository into `cx.vc` on this [`SimHost`].
        pub fn mount_vc(&mut self, mount: VcMountConfig) -> Result<()> {
            let mut guard = self.mounted_vcs.lock().expect("mounted vc lock");
            if guard.contains_key(&mount.name) {
                return Err(TineError::InvalidInput(format!(
                    "duplicate vc mount repository name `{}`",
                    mount.name
                )));
            }
            let name = mount.name.clone();
            let mounted = MountedVcRepo::open(mount.clone(), self.fixture.clock_seed)?;
            let mount_snap = snapshot_mount_config(&mount)?;
            guard.insert(name, mounted);
            self.mounted_vc_configs
                .lock()
                .expect("mounted vc configs lock")
                .push(mount_snap);
            Ok(())
        }

        /// Exports complete [`SimHost`] state (seeds, counters, spawned agents, transcript,
        /// `vc_state`, mounted VC specs with pinned Git `HEAD` SHAs, and call log prefix).
        pub fn export_snapshot(&self) -> Result<SimHostSnapshot> {
            let vc_guard = self.vc_state.lock().expect("vc lock");
            let mut vc_state = BTreeMap::new();
            for (name, rt) in vc_guard.iter() {
                vc_state.insert(
                    name.clone(),
                    SimVcRepoSnapshot {
                        data: rt.data.clone(),
                        changed_paths_by_rev: rt.changed_paths_by_rev.clone(),
                    },
                );
            }
            let mounted_vcs = self
                .mounted_vc_configs
                .lock()
                .expect("mounted vc configs lock")
                .clone();
            let mut work_files = BTreeMap::new();
            let mut work_dirs = Vec::new();
            let mut visited = std::collections::HashSet::new();
            collect_work_snapshot(
                &self.work_root,
                &self.work_root,
                &mut visited,
                &mut work_files,
                &mut work_dirs,
            )?;
            work_dirs.sort();
            Ok(SimHostSnapshot {
                fixture: self.fixture.clone(),
                repo_root: if self._repo_temp_dir.is_none() {
                    Some(self.repo_root.clone())
                } else {
                    None
                },
                clock_mode: self.clock_mode,
                clock_ms: *self.clock_ms.lock().expect("clock lock"),
                rng_state: *self.rng_state.lock().expect("rng lock"),
                next_agent_id: *self.next_agent_id.lock().expect("id lock"),
                spawned: self.spawned.lock().expect("spawned lock").clone(),
                agent_messages: self.agent_messages.lock().expect("msg lock").clone(),
                transcript: self.transcript.lock().expect("transcript lock").clone(),
                vc_state,
                mounted_vcs,
                host_call_log: self.take_log(),
                work_files,
                work_dirs,
            })
        }

        /// Restores a [`SimHost`] from a [`SimHostSnapshot`], verifying any pinned Git `HEAD`
        /// SHAs and replaying pre-snapshot mounted-VC mutations cleanly.
        pub fn from_snapshot(snap: SimHostSnapshot) -> Result<Self> {
            let (repo_temp, repo_root) = match &snap.repo_root {
                Some(dir) => (None, fs::canonicalize(dir)?),
                None => {
                    let temp = TempDir::new()?;
                    let canon = fs::canonicalize(temp.path())?;
                    (Some(temp), canon)
                }
            };
            let work_dir = TempDir::new()?;
            let work_root = fs::canonicalize(work_dir.path())?;

            for rel_dir in &snap.work_dirs {
                let norm = path::normalize(rel_dir)?;
                if norm == "." {
                    continue;
                }
                let target = Self::resolve_confined(&work_root, ".", &norm)?;
                fs::create_dir_all(target)?;
            }
            for (rel_file, bytes) in &snap.work_files {
                let norm = path::normalize(rel_file)?;
                if norm == "." {
                    return Err(TineError::InvalidInput(
                        "snapshot work_files cannot contain `.`".into(),
                    ));
                }
                let target = Self::resolve_confined(&work_root, ".", &norm)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(target, bytes)?;
            }

            let mut vc_state = BTreeMap::new();
            for (name, rt) in snap.vc_state {
                vc_state.insert(
                    name,
                    SimVcRepoRuntime {
                        data: rt.data,
                        changed_paths_by_rev: rt.changed_paths_by_rev,
                    },
                );
            }

            let mut mounted_vcs = BTreeMap::new();
            for m_snap in &snap.mounted_vcs {
                if mounted_vcs.contains_key(&m_snap.name) {
                    return Err(TineError::InvalidInput(format!(
                        "duplicate vc mount repository name `{}`",
                        m_snap.name
                    )));
                }
                let source = match m_snap.kind.as_str() {
                    "plain_dir" => VcMountSource::PlainDir(m_snap.path.clone()),
                    "git" => {
                        let current_head = resolve_git_head_sha(&m_snap.path)?;
                        if current_head != m_snap.pinned_head_sha {
                            return Err(TineError::Conflict(format!(
                                "mounted git repository `{}` HEAD drifted: expected {}, got {}",
                                m_snap.name,
                                m_snap.pinned_head_sha.as_deref().unwrap_or("<unborn>"),
                                current_head.as_deref().unwrap_or("<unborn>"),
                            )));
                        }
                        VcMountSource::Git(m_snap.path.clone())
                    }
                    other => {
                        return Err(TineError::InvalidInput(format!(
                            "unknown mounted vc kind `{other}`"
                        )));
                    }
                };
                let cfg = VcMountConfig {
                    name: m_snap.name.clone(),
                    source,
                    read_only: m_snap.read_only,
                    protected_paths: m_snap.protected_paths.clone(),
                    deny_paths: m_snap.deny_paths.clone(),
                };
                let mounted = MountedVcRepo::open(cfg, snap.fixture.clock_seed)?;
                mounted_vcs.insert(m_snap.name.clone(), mounted);
            }

            for rec in &snap.host_call_log.records {
                if rec.capability == "vc"
                    && rec.result.is_ok()
                    && matches!(rec.method.as_str(), "commit" | "submit")
                    && let Some(repo_name) = rec.args.get("repo").and_then(Value::as_str)
                    && let Some(mounted) = mounted_vcs.get_mut(repo_name)
                {
                    mounted.dispatch(&rec.method, &rec.args)?;
                }
            }

            Ok(Self {
                _repo_temp_dir: repo_temp,
                repo_root,
                work_dir,
                work_root,
                fixture: snap.fixture,
                clock_mode: snap.clock_mode,
                clock_ms: Mutex::new(snap.clock_ms),
                rng_state: Mutex::new(snap.rng_state),
                next_agent_id: Mutex::new(snap.next_agent_id),
                spawned: Mutex::new(snap.spawned),
                agent_messages: Mutex::new(snap.agent_messages),
                transcript: Mutex::new(snap.transcript),
                vc_state: Mutex::new(vc_state),
                mounted_vcs: Mutex::new(mounted_vcs),
                mounted_vc_configs: Mutex::new(snap.mounted_vcs),
                log: Mutex::new(snap.host_call_log.records),
            })
        }

        /// Builder variant of [`SimHost::mount_vc`].
        pub fn with_vc_mount(mut self, mount: VcMountConfig) -> Result<Self> {
            self.mount_vc(mount)?;
            Ok(self)
        }

        /// Configure the [`ClockMode`] (`Virtual` or `Real`).
        pub fn with_clock_mode(mut self, mode: ClockMode) -> Self {
            self.clock_mode = mode;
            self
        }

        /// Explicitly set the starting clock millisecond counter (or monotonic floor in `Real` mode).
        pub fn with_clock_seed(self, seed_ms: u64) -> Self {
            *self.clock_ms.lock().expect("clock lock") = seed_ms;
            self
        }

        /// Explicitly set the deterministic SplitMix64 PRNG seed.
        pub fn with_rand_seed(self, seed: u64) -> Self {
            *self.rng_state.lock().expect("rng lock") = seed;
            self
        }

        pub fn clock_mode(&self) -> ClockMode {
            self.clock_mode
        }

        pub fn work_path(&self) -> &Path {
            self.work_dir.path()
        }

        pub fn repo_path(&self) -> &Path {
            &self.repo_root
        }

        pub fn allow_exec(&self) -> bool {
            self.fixture.allow_exec
        }

        pub fn take_log(&self) -> HostCallLog {
            let records = self.log.lock().expect("log lock").clone();
            HostCallLog { records }
        }

        fn next_rand_u64(&self) -> u64 {
            let mut state = self.rng_state.lock().expect("rng lock");
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn resolve_confined(base: &Path, root_rel: &str, rel_path: &str) -> Result<PathBuf> {
            let norm_root = path::normalize(root_rel)?;
            let norm_path = path::normalize(rel_path)?;
            if norm_root != "."
                && norm_path != norm_root
                && !norm_path.starts_with(&format!("{norm_root}/"))
            {
                return Err(TineError::PermissionDenied(format!(
                    "path '{norm_path}' escapes narrowed directory '{norm_root}'"
                )));
            }
            if norm_root != "." {
                let _ = path::fs_confinement::resolve_confined_fs(base, &norm_root, false)?;
            }
            path::fs_confinement::resolve_confined_fs(base, &norm_path, false)
        }

        fn handle_fs(&self, base: &Path, writable: bool, method: &str, args: &Value) -> Result<Value> {
            let root = args["root"].as_str().unwrap_or(".");
            match method {
                "glob" => {
                    let pattern = args["pattern"].as_str().unwrap_or("*");
                    let norm_root = path::normalize(root)?;
                    let start_dir = if norm_root != "." {
                        path::fs_confinement::resolve_confined_fs(base, &norm_root, false)?
                    } else {
                        base.to_path_buf()
                    };
                    let glob = Glob::new(pattern)
                        .map_err(|e| TineError::InvalidInput(e.to_string()))?
                        .compile_matcher();
                    let mut matches = Vec::new();
                    let mut visited = std::collections::HashSet::new();
                    if start_dir.is_dir() {
                        collect_files(base, &start_dir, &mut visited, &mut matches)?;
                    } else if start_dir.is_file() {
                        matches.push(norm_root.clone());
                    }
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
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    let s = fs::read_to_string(target)?;
                    Ok(Value::String(s))
                }
                "read" => {
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    let bytes = fs::read(target)?;
                    Ok(Value::Array(
                        bytes.into_iter().map(|b| Value::Int(i64::from(b))).collect(),
                    ))
                }
                "metadata" => {
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    let meta = fs::metadata(target)?;
                    let mut obj = BTreeMap::new();
                    obj.insert("is_file".to_string(), Value::Bool(meta.is_file()));
                    obj.insert("is_dir".to_string(), Value::Bool(meta.is_dir()));
                    obj.insert("len".to_string(), u64_to_json_int(meta.len(), "len")?);
                    Ok(Value::Object(obj))
                }
                "exists" => {
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    Ok(Value::Bool(target.exists()))
                }
                "read_dir" => {
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    let mut entries = Vec::new();
                    for entry in fs::read_dir(&target)? {
                        let entry = entry?;
                        let entry_path = entry.path();
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let rel = entry_path
                            .strip_prefix(base)
                            .unwrap_or(&entry_path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        let ft = entry.file_type()?;
                        let (is_file, is_dir) = if ft.is_symlink() {
                            let Ok(canon) = fs::canonicalize(&entry_path) else {
                                continue;
                            };
                            if !canon.starts_with(base) {
                                continue;
                            }
                            match fs::metadata(&entry_path) {
                                Ok(m) => (m.is_file(), m.is_dir()),
                                Err(_) => continue,
                            }
                        } else {
                            (ft.is_file(), ft.is_dir())
                        };
                        let mut obj = BTreeMap::new();
                        obj.insert("name".to_string(), Value::String(name.clone()));
                        obj.insert("path".to_string(), Value::String(rel));
                        obj.insert("is_file".to_string(), Value::Bool(is_file));
                        obj.insert("is_dir".to_string(), Value::Bool(is_dir));
                        entries.push((name, Value::Object(obj)));
                    }
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    Ok(Value::Array(entries.into_iter().map(|(_, v)| v).collect()))
                }
                "file" => {
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let _ = Self::resolve_confined(base, root, p)?;
                    let mut obj = BTreeMap::new();
                    obj.insert("path".to_string(), Value::String(path::normalize(p)?));
                    obj.insert("writable".to_string(), Value::Bool(writable));
                    Ok(Value::Object(obj))
                }
                "subdir" => {
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    if !target.is_dir() {
                        return Err(TineError::NotFound(format!("directory not found: {p}")));
                    }
                    let mut obj = BTreeMap::new();
                    obj.insert("root".to_string(), Value::String(path::normalize(p)?));
                    obj.insert("writable".to_string(), Value::Bool(writable));
                    Ok(Value::Object(obj))
                }
                "write" => {
                    if !writable {
                        return Err(TineError::PermissionDenied("read-only capability".into()));
                    }
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let contents = args["contents"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing contents".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(target, contents)?;
                    Ok(Value::Null)
                }
                "write_bytes" => {
                    if !writable {
                        return Err(TineError::PermissionDenied("read-only capability".into()));
                    }
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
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
                    let target = Self::resolve_confined(base, root, p)?;
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(target, bytes)?;
                    Ok(Value::Null)
                }
                "create_dir_all" => {
                    if !writable {
                        return Err(TineError::PermissionDenied("read-only capability".into()));
                    }
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    fs::create_dir_all(target)?;
                    Ok(Value::Null)
                }
                "remove_file" => {
                    if !writable {
                        return Err(TineError::PermissionDenied("read-only capability".into()));
                    }
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let target = Self::resolve_confined(base, root, p)?;
                    fs::remove_file(target)?;
                    Ok(Value::Null)
                }
                "rename" => {
                    if !writable {
                        return Err(TineError::PermissionDenied("read-only capability".into()));
                    }
                    let from = args["from"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing from".into()))?;
                    let to = args["to"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing to".into()))?;
                    let t_from = Self::resolve_confined(base, root, from)?;
                    let t_to = Self::resolve_confined(base, root, to)?;
                    if let Some(parent) = t_to.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::rename(t_from, t_to)?;
                    Ok(Value::Null)
                }
                _ => Err(TineError::Host(format!("unknown fs method: {method}"))),
            }
        }

        fn reply_for_agent(&self, prompt: &str) -> Result<Value> {
            for rule in &self.fixture.agents {
                if rule.prompt_contains.is_empty() || prompt.contains(&rule.prompt_contains) {
                    let mut m = BTreeMap::new();
                    m.insert("found".to_string(), Value::Bool(rule.found));
                    m.insert("summary".to_string(), Value::String(rule.summary.clone()));
                    m.insert("text".to_string(), Value::String(rule.text.clone()));
                    m.insert("status".to_string(), Value::String(rule.status.clone()));
                    m.insert("ok".to_string(), Value::Bool(rule.ok));
                    m.insert("data".to_string(), rule.data.clone());
                    return Ok(Value::Object(m));
                }
            }
            Err(TineError::Host(format!(
                "no scripted reply in fixture for spawned agent prompt: {prompt}"
            )))
        }

        fn dispatch(&self, req: &HostRequest) -> Result<Value> {
            match req.capability.as_str() {
                "repo" => self.handle_fs(&self.repo_root, false, &req.method, &req.args),
                "work" => self.handle_fs(&self.work_root, true, &req.method, &req.args),
                "agents" => match req.method.as_str() {
                    "spawn" => {
                        let prompt = req.args["prompt"]
                            .as_str()
                            .ok_or_else(|| TineError::InvalidInput("missing prompt".into()))?
                            .to_string();
                        let mut id_gen = self.next_agent_id.lock().expect("id lock");
                        let id = format!("agent-{}", *id_gen);
                        *id_gen += 1;
                        self.spawned.lock().expect("spawned lock").insert(id.clone(), prompt);
                        let mut obj = BTreeMap::new();
                        obj.insert("id".to_string(), Value::String(id));
                        Ok(Value::Object(obj))
                    }
                    "send" => {
                        let id = req.args["id"]
                            .as_str()
                            .ok_or_else(|| TineError::InvalidInput("missing agent id".into()))?
                            .to_string();
                        let msg = req.args["message"]
                            .as_str()
                            .ok_or_else(|| TineError::InvalidInput("missing message".into()))?
                            .to_string();
                        self.agent_messages
                            .lock()
                            .expect("msg lock")
                            .entry(id)
                            .or_default()
                            .push(msg);
                        Ok(Value::Null)
                    }
                    "wait" => {
                        let id = req.args["id"]
                            .as_str()
                            .ok_or_else(|| TineError::InvalidInput("missing agent id".into()))?;
                        let prompt = self
                            .spawned
                            .lock()
                            .expect("spawned lock")
                            .get(id)
                            .cloned()
                            .ok_or_else(|| TineError::NotFound(format!("unknown agent {id}")))?;
                        self.reply_for_agent(&prompt)
                    }
                    "join_all" => {
                        let ids = req.args["ids"]
                            .as_array()
                            .ok_or_else(|| TineError::InvalidInput("missing ids".into()))?;
                        let mut out = Vec::with_capacity(ids.len());
                        for id_val in ids {
                            let id = id_val.as_str().unwrap_or("");
                            let prompt = self
                                .spawned
                                .lock()
                                .expect("spawned lock")
                                .get(id)
                                .cloned()
                                .ok_or_else(|| {
                                    TineError::NotFound(format!("unknown agent {id}"))
                                })?;
                            let report = self.reply_for_agent(&prompt)?;
                            let mut item = BTreeMap::new();
                            item.insert("ok".to_string(), Value::Bool(true));
                            item.insert("report".to_string(), report);
                            out.push(Value::Object(item));
                        }
                        Ok(Value::Array(out))
                    }
                    "join_any" => {
                        let ids = req.args["ids"]
                            .as_array()
                            .ok_or_else(|| TineError::InvalidInput("missing ids".into()))?;
                        if ids.is_empty() {
                            return Err(TineError::InvalidInput("empty ids in join_any".into()));
                        }
                        let id = ids[0].as_str().unwrap_or("");
                        let prompt = self
                            .spawned
                            .lock()
                            .expect("spawned lock")
                            .get(id)
                            .cloned()
                            .ok_or_else(|| TineError::NotFound(format!("unknown agent {id}")))?;
                        let report = self.reply_for_agent(&prompt)?;
                        let mut obj = BTreeMap::new();
                        obj.insert("index".to_string(), Value::Int(0));
                        obj.insert("report".to_string(), report);
                        Ok(Value::Object(obj))
                    }
                    _ => Err(TineError::Host(format!(
                        "unknown agents method: {}",
                        req.method
                    ))),
                },
                "judge" => match req.method.as_str() {
                    "ask" | "judge" | "noul" | "choice" | "score" => {
                        let input_val = req.args.get("input").cloned().unwrap_or(Value::Null);
                        let input_str = match &input_val {
                            Value::String(s) => s.clone(),
                            other => crate::json::to_string(other),
                        };
                        let questions = match req.args.get("questions") {
                            Some(Value::Array(arr)) => arr.clone(),
                            None => {
                                if req.method == "noul" {
                                    let mut q = BTreeMap::new();
                                    q.insert("id".to_string(), Value::String("q1".to_string()));
                                    q.insert("type".to_string(), Value::String("noul".to_string()));
                                    q.insert("prompt".to_string(), Value::String(input_str.clone()));
                                    vec![Value::Object(q)]
                                } else {
                                    return Err(TineError::InvalidInput("missing questions".into()));
                                }
                            }
                            Some(_) => {
                                return Err(TineError::InvalidInput("questions must be an array".into()));
                            }
                        };
                        let mut answers = BTreeMap::new();
                        let mut all_calibrated = true;
                        let mut backend_name = "sim".to_string();
                        let mut metadata_reasons = BTreeMap::new();
                        for (idx, qv) in questions.iter().enumerate() {
                            let qobj = qv.as_object().ok_or_else(|| {
                                TineError::InvalidInput("question entry must be an object".into())
                            })?;
                            let id = qobj
                                .get("id")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("q{}", idx + 1));
                            let qtype = qobj
                                .get("type")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .unwrap_or_else(|| "noul".to_string());
                            let prompt = qobj
                                .get("prompt")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let matched = self.fixture.judge.iter().find(|r| {
                                (r.state_contains.is_empty()
                                    || input_str.contains(&r.state_contains))
                                    && (r.question_contains.is_empty()
                                        || prompt.contains(&r.question_contains))
                                    && (r.id_contains.is_empty() || id.contains(&r.id_contains))
                            });
                            let rule = matched.ok_or_else(|| {
                                TineError::Host(format!(
                                    "no scripted judge reply for question: {prompt}"
                                ))
                            })?;
                            if !rule.backend.is_empty() {
                                backend_name = rule.backend.clone();
                            }
                            if !rule.calibrated {
                                all_calibrated = false;
                            }
                            if !rule.reason.is_empty() {
                                metadata_reasons.insert(
                                    format!("{id}_reason"),
                                    Value::String(rule.reason.clone()),
                                );
                            }
                            let eff_type = if rule.kind.is_empty() {
                                qtype.clone()
                            } else {
                                rule.kind.clone()
                            };
                            let answer_val = rule.answer_value.clone().unwrap_or_else(|| {
                                if eff_type == "noul" {
                                    Value::String(
                                        if rule.answer { "yes" } else { "no" }.to_string(),
                                    )
                                } else {
                                    Value::Bool(rule.answer)
                                }
                            });
                            let prob = rule
                                .prob
                                .unwrap_or(if rule.answer { 0.99 } else { 0.01 });
                            let mut aobj = BTreeMap::new();
                            aobj.insert("id".to_string(), Value::String(id.clone()));
                            aobj.insert("type".to_string(), Value::String(eff_type));
                            aobj.insert("answer".to_string(), answer_val);
                            aobj.insert("prob".to_string(), Value::Float(prob));
                            aobj.insert("calibrated".to_string(), Value::Bool(rule.calibrated));
                            answers.insert(id, Value::Object(aobj));
                        }
                        let mut obj = BTreeMap::new();
                        obj.insert("answers".to_string(), Value::Object(answers));
                        obj.insert("calibrated".to_string(), Value::Bool(all_calibrated));
                        obj.insert("backend".to_string(), Value::String(backend_name));
                        obj.insert("cached".to_string(), Value::Bool(false));
                        obj.insert("latency_ms".to_string(), Value::Int(1));
                        if !metadata_reasons.is_empty() {
                            obj.insert("metadata".to_string(), Value::Object(metadata_reasons));
                        }
                        Ok(Value::Object(obj))
                    }
                    "check_command" => {
                        let cmd = req
                            .args
                            .get("command")
                            .and_then(Value::as_str)
                            .or_else(|| req.args.get("input").and_then(Value::as_str))
                            .ok_or_else(|| TineError::InvalidInput("missing command".into()))?;
                        let mut obj = BTreeMap::new();
                        if let Some(rule) = self.fixture.check_command.iter().find(|r| {
                            r.cmd_contains.is_empty() || cmd.contains(&r.cmd_contains)
                        }) {
                            obj.insert("decision".to_string(), Value::String(rule.decision.clone()));
                            obj.insert("allowed".to_string(), Value::Bool(rule.allowed));
                            obj.insert("fast_path".to_string(), Value::Bool(rule.fast_path));
                            obj.insert("cached".to_string(), Value::Bool(rule.cached));
                            if let Some(fc) = rule.fail_closed {
                                obj.insert("fail_closed".to_string(), Value::Bool(fc));
                            }
                            obj.insert(
                                "latency_us".to_string(),
                                u64_to_json_int(rule.latency_us, "latency_us")?,
                            );
                            if let Some(reason) = &rule.reason {
                                obj.insert("reason".to_string(), reason.clone());
                            }
                            if let Some(md) = &rule.metadata {
                                let mut mobj = BTreeMap::new();
                                if let Some(pi) = md.prompt_injection {
                                    mobj.insert("prompt_injection".to_string(), Value::Bool(pi));
                                }
                                if let Some(pe) = md.parse_error {
                                    mobj.insert("parse_error".to_string(), Value::Bool(pe));
                                }
                                obj.insert("metadata".to_string(), Value::Object(mobj));
                            }
                        } else {
                            let blocked = cmd.contains("rm -rf") || cmd.contains("sudo ");
                            obj.insert(
                                "decision".to_string(),
                                Value::String(if blocked { "block" } else { "allow" }.to_string()),
                            );
                            obj.insert("allowed".to_string(), Value::Bool(!blocked));
                            obj.insert("fast_path".to_string(), Value::Bool(true));
                            obj.insert("cached".to_string(), Value::Bool(false));
                            obj.insert("latency_us".to_string(), Value::Int(10));
                            if blocked {
                                obj.insert(
                                    "reason".to_string(),
                                    Value::String("blocked by sim policy".to_string()),
                                );
                            }
                            let mut mobj = BTreeMap::new();
                            mobj.insert("prompt_injection".to_string(), Value::Bool(false));
                            mobj.insert("parse_error".to_string(), Value::Bool(false));
                            obj.insert("metadata".to_string(), Value::Object(mobj));
                        }
                        Ok(Value::Object(obj))
                    }
                    _ => Err(TineError::Host(format!(
                        "unknown judge method: {}",
                        req.method
                    ))),
                },
                "exec" => match req.method.as_str() {
                    "run" | "bash" | "exec" => {
                        if !self.fixture.allow_exec {
                            return Err(TineError::PermissionDenied(
                                "exec is not permitted in this grant".into(),
                            ));
                        }
                        let cmd = req
                            .args
                            .get("command")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let rule = self
                            .fixture
                            .exec
                            .iter()
                            .find(|r| r.cmd_contains.is_empty() || cmd.contains(&r.cmd_contains))
                            .ok_or_else(|| {
                                TineError::Host(format!("no scripted exec reply for cmd: {cmd}"))
                            })?;
                        let status = rule.status.unwrap_or(rule.exit_code);
                        let output = if let Some(out) = &rule.output {
                            out.clone()
                        } else if rule.stderr.is_empty() {
                            rule.stdout.clone()
                        } else if rule.stdout.is_empty() {
                            rule.stderr.clone()
                        } else {
                            format!("{}\n{}", rule.stdout, rule.stderr)
                        };
                        let lines = if output.is_empty() {
                            0
                        } else {
                            output.lines().count() as u64
                        };
                        let job_id = if rule.job_id.is_empty() {
                            "sim-job-1".to_string()
                        } else {
                            rule.job_id.clone()
                        };
                        let mut obj = BTreeMap::new();
                        obj.insert("job_id".to_string(), Value::String(job_id));
                        obj.insert("status".to_string(), Value::Int(i64::from(status)));
                        obj.insert(
                            "duration_ms".to_string(),
                            u64_to_json_int(rule.duration_ms.unwrap_or(1), "duration_ms")?,
                        );
                        obj.insert("output".to_string(), Value::String(output));
                        obj.insert("lines".to_string(), u64_to_json_int(lines, "lines")?);
                        obj.insert("truncated".to_string(), Value::Bool(rule.truncated));
                        if let Some(out_file) = &rule.out_file {
                            obj.insert("out_file".to_string(), Value::String(out_file.clone()));
                        } else {
                            obj.insert("out_file".to_string(), Value::Null);
                        }
                        obj.insert(
                            "files_changed".to_string(),
                            Value::Array(
                                rule.files_changed
                                    .iter()
                                    .cloned()
                                    .map(Value::String)
                                    .collect(),
                            ),
                        );
                        Ok(Value::Object(obj))
                    }
                    _ => Err(TineError::Host(format!(
                        "unknown exec method: {}",
                        req.method
                    ))),
                },
                "transcript" => match req.method.as_str() {
                    "read" => {
                        let raw = self.transcript.lock().expect("transcript lock").clone();
                        if raw.trim().is_empty() {
                            Ok(Value::Array(Vec::new()))
                        } else if let Ok(val) = crate::json::parse(&raw)
                            && crate::reply_schema::decode_transcript_read(&val).is_ok()
                        {
                            Ok(val)
                        } else {
                            let mut turn = BTreeMap::new();
                            turn.insert("id".to_string(), Value::String("t0".to_string()));
                            turn.insert("role".to_string(), Value::String("user".to_string()));
                            turn.insert(
                                "parts".to_string(),
                                Value::Array(vec![Value::String(raw)]),
                            );
                            Ok(Value::Array(vec![Value::Object(turn)]))
                        }
                    }
                    "propose_edits" => {
                        let arg_val = req
                            .args
                            .get("arg")
                            .ok_or_else(|| TineError::InvalidInput("missing arg".into()))?;
                        if !arg_val.is_array() {
                            return Err(TineError::InvalidInput("arg must be an array".into()));
                        }
                        crate::reply_schema::decode_transcript_read(arg_val).map_err(|e| {
                            TineError::InvalidInput(format!("invalid transcript turns: {e}"))
                        })?;
                        let proposed_canonical = crate::json::to_string(arg_val);
                        let proposed_sha = crate::hash::sha256_str(&proposed_canonical);
                        let mut guard = self.transcript.lock().expect("transcript lock");
                        let current_canonical = if guard.trim().is_empty() {
                            "[]".to_string()
                        } else if let Ok(parsed) = crate::json::parse(&guard) {
                            crate::json::to_string(&parsed)
                        } else {
                            guard.clone()
                        };
                        let (status, sha256) =
                            if !self.fixture.transcript_accept_propose
                                || current_canonical == proposed_canonical
                            {
                                ("unchanged", crate::hash::sha256_str(&current_canonical))
                            } else {
                                *guard = proposed_canonical;
                                ("adopted", proposed_sha)
                            };
                        let mut obj = BTreeMap::new();
                        obj.insert("status".to_string(), Value::String(status.to_string()));
                        obj.insert("sha256".to_string(), Value::String(sha256));
                        Ok(Value::Object(obj))
                    }
                    "stats" => {
                        let raw = self.transcript.lock().expect("transcript lock").clone();
                        let mut obj = BTreeMap::new();
                        if let Some(st) = &self.fixture.transcript_stats {
                            obj.insert(
                                "invalidated_tokens".to_string(),
                                u64_to_json_int(st.invalidated_tokens, "invalidated_tokens")?,
                            );
                            obj.insert(
                                "preserved_prefix_tokens".to_string(),
                                u64_to_json_int(
                                    st.preserved_prefix_tokens,
                                    "preserved_prefix_tokens",
                                )?,
                            );
                            obj.insert(
                                "estimated_recache_microusd".to_string(),
                                u64_to_json_int(
                                    st.estimated_recache_microusd,
                                    "estimated_recache_microusd",
                                )?,
                            );
                            obj.insert("stats".to_string(), Value::Object(st.stats.clone()));
                            obj.insert(
                                "formatted".to_string(),
                                Value::String(st.formatted.clone()),
                            );
                        } else {
                            let turn_count = if raw.trim().is_empty() {
                                0u64
                            } else if let Ok(val) = crate::json::parse(&raw)
                                && let Ok(turns) = crate::reply_schema::decode_transcript_read(&val)
                            {
                                u64::try_from(turns.len()).unwrap_or(u64::MAX)
                            } else {
                                1u64
                            };
                            let tokens = turn_count.saturating_mul(64);
                            let mut stats_map = BTreeMap::new();
                            stats_map.insert(
                                "turns".to_string(),
                                u64_to_json_int(turn_count, "turns")?,
                            );
                            obj.insert("invalidated_tokens".to_string(), Value::Int(0));
                            obj.insert(
                                "preserved_prefix_tokens".to_string(),
                                u64_to_json_int(tokens, "preserved_prefix_tokens")?,
                            );
                            obj.insert("estimated_recache_microusd".to_string(), Value::Int(0));
                            obj.insert("stats".to_string(), Value::Object(stats_map));
                            obj.insert(
                                "formatted".to_string(),
                                Value::String(format!("turns={turn_count} preserved={tokens}")),
                            );
                        }
                        Ok(Value::Object(obj))
                    }
                    _ => Err(TineError::Host(format!(
                        "unknown transcript method: {}",
                        req.method
                    ))),
                },
                "clock" => match req.method.as_str() {
                    "now" => {
                        let mut c = self.clock_ms.lock().expect("clock lock");
                        let val = match self.clock_mode {
                            ClockMode::Virtual => {
                                let v = *c;
                                *c = c.wrapping_add(1);
                                v
                            }
                            ClockMode::Real => {
                                let epoch_ms = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                                    .unwrap_or(0);
                                let v = (*c).max(epoch_ms);
                                *c = v;
                                v
                            }
                        };
                        let ts_i64 = i64::try_from(val).unwrap_or(i64::MAX);
                        Ok(Value::Int(ts_i64))
                    }
                    _ => Err(TineError::Host(format!(
                        "unknown clock method: {}",
                        req.method
                    ))),
                },
                "rand" => match req.method.as_str() {
                    "u64" => Ok(Value::String(self.next_rand_u64().to_string())),
                    "range" => {
                        let low = req.args["low"]
                            .as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                            .or_else(|| req.args["low"].as_u64())
                            .ok_or_else(|| TineError::InvalidInput("missing low".into()))?;
                        let high = req.args["high"]
                            .as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                            .or_else(|| req.args["high"].as_u64())
                            .ok_or_else(|| TineError::InvalidInput("missing high".into()))?;
                        if low >= high {
                            return Err(TineError::InvalidInput("invalid rand range".into()));
                        }
                        let span = high - low;
                        let val = low + (self.next_rand_u64() % span);
                        Ok(Value::String(val.to_string()))
                    }
                    _ => Err(TineError::Host(format!(
                        "unknown rand method: {}",
                        req.method
                    ))),
                },
                "vc" => self.handle_vc(&req.method, &req.args),
                other => Err(TineError::Host(format!("unknown capability: {other}"))),
            }
        }

        fn handle_vc(&self, method: &str, args: &Value) -> Result<Value> {
            let repo_name = args["repo"]
                .as_str()
                .ok_or_else(|| TineError::InvalidInput("missing vc repo".into()))?;
            if let Some(mounted) = self
                .mounted_vcs
                .lock()
                .expect("mounted vc lock")
                .get_mut(repo_name)
            {
                return mounted.dispatch(method, args);
            }
            let mut vc = self.vc_state.lock().expect("vc lock");
            let Some(repo_runtime) = vc.get_mut(repo_name) else {
                return Err(TineError::from_wot_code(
                    "not_found",
                    format!("repository not found: {repo_name}"),
                ));
            };
            let deny_paths = repo_runtime.data.deny_paths.clone();

            match method {
                "repo" => {
                    let mut obj = BTreeMap::new();
                    obj.insert("repo".to_string(), Value::String(repo_name.to_string()));
                    obj.insert("writable".to_string(), Value::Bool(true));
                    Ok(Value::Object(obj))
                }
                "at" => {
                    let rev = args["rev"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing vc rev".into()))?;
                    if !repo_runtime.data.revisions.contains_key(rev) {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found in `{repo_name}`"),
                        ));
                    }
                    let writable = args["writable"].as_bool().unwrap_or(false);
                    let mut obj = BTreeMap::new();
                    obj.insert("rev".to_string(), Value::String(rev.to_string()));
                    obj.insert("writable".to_string(), Value::Bool(writable));
                    Ok(Value::Object(obj))
                }
                "subdir" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    let files = repo_runtime.data.revisions.get(rev).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found in `{repo_name}`"),
                        )
                    })?;
                    let p = args["path"].as_str().unwrap_or(".");
                    let norm = vc_confine_path(&root, p)?;
                    if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm) {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to directory `{norm}`"),
                        ));
                    }
                    if norm != "." {
                        let prefix = format!("{norm}/");
                        if !files.keys().any(|k| {
                            k.starts_with(&prefix)
                                && !is_skipped_walk_path(k)
                                && !vc_path_denied(&deny_paths, k)
                        }) {
                            return Err(TineError::from_wot_code(
                                "not_found",
                                format!("directory not found: {norm}"),
                            ));
                        }
                    }
                    let writable = args["writable"].as_bool().unwrap_or(false);
                    let mut obj = BTreeMap::new();
                    obj.insert("root".to_string(), Value::String(norm));
                    obj.insert("writable".to_string(), Value::Bool(writable));
                    Ok(Value::Object(obj))
                }
                "read" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let norm = vc_confine_path(&root, p)?;
                    if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm) {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{norm}`"),
                        ));
                    }
                    let files = repo_runtime.data.revisions.get(rev).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found"),
                        )
                    })?;
                    let content = files.get(&norm).ok_or_else(|| {
                        TineError::from_wot_code("not_found", format!("file not found: {norm}"))
                    })?;
                    Ok(Value::Array(
                        content
                            .as_bytes()
                            .iter()
                            .map(|b| Value::Int(i64::from(*b)))
                            .collect(),
                    ))
                }
                "list" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    let p = args["path"].as_str().unwrap_or(".");
                    let norm = vc_confine_path(&root, p)?;
                    if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm) {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{norm}`"),
                        ));
                    }
                    let files = repo_runtime.data.revisions.get(rev).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found"),
                        )
                    })?;
                    let prefix = if norm == "." {
                        String::new()
                    } else {
                        format!("{norm}/")
                    };
                    let mut children: BTreeMap<String, (&str, u64)> = BTreeMap::new();
                    for (fpath, content) in files {
                        if is_skipped_walk_path(fpath) || vc_path_denied(&deny_paths, fpath) {
                            continue;
                        }
                        if let Some(rest) = fpath.strip_prefix(&prefix) {
                            if let Some((dir_name, _)) = rest.split_once('/') {
                                children.entry(dir_name.to_string()).or_insert(("dir", 0));
                            } else {
                                children.insert(rest.to_string(), ("file", content.len() as u64));
                            }
                        }
                    }
                    if norm != "." && children.is_empty() {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            format!("directory not found: {norm}"),
                        ));
                    }
                    let mut out = Vec::with_capacity(children.len());
                    for (name, (kind, size)) in children {
                        let mut obj = BTreeMap::new();
                        obj.insert("name".to_string(), Value::String(name));
                        obj.insert("kind".to_string(), Value::String(kind.to_string()));
                        obj.insert("size".to_string(), u64_to_json_int(size, "size")?);
                        out.push(Value::Object(obj));
                    }
                    Ok(Value::Array(out))
                }
                "stat" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let norm = vc_confine_path(&root, p)?;
                    if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm) {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{norm}`"),
                        ));
                    }
                    let files = repo_runtime.data.revisions.get(rev).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found"),
                        )
                    })?;
                    let mut obj = BTreeMap::new();
                    if let Some(content) = files.get(&norm) {
                        obj.insert("kind".to_string(), Value::String("file".to_string()));
                        obj.insert(
                            "size".to_string(),
                            usize_to_json_int(content.len(), "size")?,
                        );
                        obj.insert("executable".to_string(), Value::Bool(false));
                        Ok(Value::Object(obj))
                    } else if norm == "."
                        || files.keys().any(|k| {
                            k.starts_with(&format!("{norm}/"))
                                && !is_skipped_walk_path(k)
                                && !vc_path_denied(&deny_paths, k)
                        })
                    {
                        obj.insert("kind".to_string(), Value::String("dir".to_string()));
                        obj.insert("size".to_string(), Value::Int(0));
                        obj.insert("executable".to_string(), Value::Bool(false));
                        Ok(Value::Object(obj))
                    } else {
                        Err(TineError::from_wot_code(
                            "not_found",
                            format!("path not found: {norm}"),
                        ))
                    }
                }
                "diff" => {
                    let a = args["a"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing rev a".into()))?;
                    let b = args["b"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing rev b".into()))?;
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    if root != "."
                        && (is_skipped_walk_path(&root) || vc_path_denied(&deny_paths, &root))
                    {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{root}`"),
                        ));
                    }
                    let tree_a = repo_runtime.data.revisions.get(a).ok_or_else(|| {
                        TineError::from_wot_code("not_found", format!("revision `{a}` not found"))
                    })?;
                    let tree_b = repo_runtime.data.revisions.get(b).ok_or_else(|| {
                        TineError::from_wot_code("not_found", format!("revision `{b}` not found"))
                    })?;
                    let mut all_paths: std::collections::BTreeSet<&str> =
                        std::collections::BTreeSet::new();
                    for k in tree_a.keys().chain(tree_b.keys()) {
                        if vc_under_root(&root, k)
                            && !is_skipped_walk_path(k)
                            && !vc_path_denied(&deny_paths, k)
                        {
                            all_paths.insert(k.as_str());
                        }
                    }
                    let mut out = String::new();
                    for p in all_paths {
                        let ca = tree_a.get(p).map(String::as_str);
                        let cb = tree_b.get(p).map(String::as_str);
                        if ca != cb {
                            let body = crate::diff::unified_diff_file(ca, cb, p);
                            out.push_str(&body);
                        }
                    }
                    Ok(Value::String(out))
                }
                "search" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    if root != "."
                        && (is_skipped_walk_path(&root) || vc_path_denied(&deny_paths, &root))
                    {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{root}`"),
                        ));
                    }
                    let regex_str = args["regex"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing regex".into()))?;
                    let re = crate::regex::Regex::new(regex_str)?;
                    let filter_paths: Option<Vec<String>> = match &args["paths"] {
                        Value::Null => None,
                        Value::Array(arr) => {
                            let mut ps = Vec::with_capacity(arr.len());
                            for v in arr {
                                let raw = v.as_str().ok_or_else(|| {
                                    TineError::InvalidInput("expected string path".into())
                                })?;
                                let norm = vc_confine_path(&root, raw)?;
                                if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm)
                                {
                                    return Err(TineError::from_wot_code(
                                        "acl_denied",
                                        format!("access denied to `{norm}`"),
                                    ));
                                }
                                ps.push(norm);
                            }
                            Some(ps)
                        }
                        _ => {
                            return Err(TineError::InvalidInput("paths must be array or null".into()));
                        }
                    };
                    let files = repo_runtime.data.revisions.get(rev).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found"),
                        )
                    })?;
                    let mut hits = Vec::new();
                    for (fpath, content) in files {
                        if !vc_under_root(&root, fpath)
                            || is_skipped_walk_path(fpath)
                            || vc_path_denied(&deny_paths, fpath)
                        {
                            continue;
                        }
                        if let Some(ref fps) = filter_paths
                            && !fps.iter().any(|fp| vc_under_root(fp, fpath))
                        {
                            continue;
                        }
                        for (idx, line) in content.lines().enumerate() {
                            if re.is_match(line) {
                                let mut obj = BTreeMap::new();
                                obj.insert("path".to_string(), Value::String(fpath.clone()));
                                obj.insert(
                                    "line_no".to_string(),
                                    usize_to_json_int(idx + 1, "line_no")?,
                                );
                                obj.insert("text".to_string(), Value::String(line.to_string()));
                                hits.push(Value::Object(obj));
                            }
                        }
                    }
                    Ok(Value::Array(hits))
                }
                "log" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    if !repo_runtime.data.revisions.is_empty()
                        && !repo_runtime.data.revisions.contains_key(rev)
                    {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            format!("revision `{rev}` not found"),
                        ));
                    }
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    let filter_path = if let Some(raw_p) = args["path"].as_str() {
                        let norm = vc_confine_path(&root, raw_p)?;
                        if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm) {
                            return Err(TineError::from_wot_code(
                                "acl_denied",
                                format!("access denied to `{norm}`"),
                            ));
                        }
                        Some(norm)
                    } else {
                        if root != "."
                            && (is_skipped_walk_path(&root) || vc_path_denied(&deny_paths, &root))
                        {
                            return Err(TineError::from_wot_code(
                                "acl_denied",
                                format!("access denied to `{root}`"),
                            ));
                        }
                        None
                    };
                    let target_prefix = filter_path.as_deref().unwrap_or(&root);
                    let limit =
                        usize::try_from(args["limit"].as_u64().unwrap_or(50)).unwrap_or(usize::MAX);
                    let log_slice: &[crate::cx::LogEntry] = if rev != "main@tip"
                        && let Some(pos) = repo_runtime.data.log.iter().position(|e| e.rev == rev)
                    {
                        &repo_runtime.data.log[pos..]
                    } else {
                        &repo_runtime.data.log
                    };
                    let filtered_entries: Vec<&crate::cx::LogEntry> = log_slice
                        .iter()
                        .filter(|e| {
                            if target_prefix == "." {
                                if let Some(paths) = repo_runtime.changed_paths_by_rev.get(&e.rev) {
                                    paths.is_empty()
                                        || paths.iter().any(|p| {
                                            !is_skipped_walk_path(p)
                                                && !vc_path_denied(&deny_paths, p)
                                        })
                                } else {
                                    true
                                }
                            } else if let Some(paths) = repo_runtime.changed_paths_by_rev.get(&e.rev) {
                                paths.iter().any(|p| {
                                    vc_under_root(target_prefix, p)
                                        && !is_skipped_walk_path(p)
                                        && !vc_path_denied(&deny_paths, p)
                                })
                            } else {
                                repo_runtime.data.revisions.get(rev).is_some_and(|files| {
                                    files.keys().any(|k| {
                                        vc_under_root(target_prefix, k)
                                            && !is_skipped_walk_path(k)
                                            && !vc_path_denied(&deny_paths, k)
                                    })
                                })
                            }
                        })
                        .take(limit)
                        .collect();
                    let mut out = Vec::with_capacity(filtered_entries.len());
                    for e in filtered_entries {
                        let mut obj = BTreeMap::new();
                        obj.insert("seq".to_string(), u64_to_json_int(e.seq, "seq")?);
                        obj.insert("rev".to_string(), Value::String(e.rev.clone()));
                        obj.insert("by".to_string(), Value::String(e.by.clone()));
                        obj.insert("desc".to_string(), Value::String(e.desc.clone()));
                        obj.insert("ts".to_string(), u64_to_json_int(e.ts, "ts")?);
                        out.push(Value::Object(obj));
                    }
                    Ok(Value::Array(out))
                }
                "blame" => {
                    let rev = args["rev"].as_str().unwrap_or("main@tip");
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    let p = args["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                    let norm = vc_confine_path(&root, p)?;
                    if is_skipped_walk_path(&norm) || vc_path_denied(&deny_paths, &norm) {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{norm}`"),
                        ));
                    }
                    let mut out = Vec::new();
                    if let Some(lines) = repo_runtime.data.blame.get(&norm) {
                        for b in lines {
                            let mut obj = BTreeMap::new();
                            obj.insert("line_no".to_string(), Value::Int(i64::from(b.line_no)));
                            obj.insert(
                                "main_seq".to_string(),
                                u64_to_json_int(b.main_seq, "main_seq")?,
                            );
                            obj.insert("rev".to_string(), Value::String(b.rev.clone()));
                            obj.insert("by".to_string(), Value::String(b.by.clone()));
                            out.push(Value::Object(obj));
                        }
                    } else {
                        let files = repo_runtime.data.revisions.get(rev).ok_or_else(|| {
                            TineError::from_wot_code(
                                "not_found",
                                format!("revision `{rev}` not found"),
                            )
                        })?;
                        let content = files.get(&norm).ok_or_else(|| {
                            TineError::from_wot_code("not_found", format!("file not found: {norm}"))
                        })?;
                        for (i, _) in content.lines().enumerate() {
                            let mut obj = BTreeMap::new();
                            obj.insert("line_no".to_string(), usize_to_json_int(i + 1, "line_no")?);
                            obj.insert("main_seq".to_string(), Value::Int(1));
                            obj.insert("rev".to_string(), Value::String(rev.to_string()));
                            obj.insert("by".to_string(), Value::String("operator".to_string()));
                            out.push(Value::Object(obj));
                        }
                    }
                    Ok(Value::Array(out))
                }
                "findings" => {
                    let change_id = args["change_id"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                    let diags = repo_runtime
                        .data
                        .findings
                        .get(change_id)
                        .map(|list| {
                            list.iter()
                                .filter(|d| {
                                    let norm_or_raw = path::normalize(&d.path)
                                        .unwrap_or_else(|_| d.path.clone());
                                    !is_skipped_walk_path(&norm_or_raw)
                                        && !vc_path_denied(&deny_paths, &norm_or_raw)
                                })
                                .map(|d| {
                                    let mut obj = BTreeMap::new();
                                    obj.insert("path".to_string(), Value::String(d.path.clone()));
                                    obj.insert(
                                        "start_line".to_string(),
                                        Value::Int(i64::from(d.start_line)),
                                    );
                                    obj.insert(
                                        "end_line".to_string(),
                                        Value::Int(i64::from(d.end_line)),
                                    );
                                    obj.insert(
                                        "severity".to_string(),
                                        Value::String(d.severity.clone()),
                                    );
                                    obj.insert(
                                        "rule_id".to_string(),
                                        Value::String(d.rule_id.clone()),
                                    );
                                    obj.insert(
                                        "message".to_string(),
                                        Value::String(d.message.clone()),
                                    );
                                    Value::Object(obj)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(Value::Array(diags))
                }
                "status" => {
                    let change_id = args["change_id"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                    let st = repo_runtime.data.statuses.get(change_id).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("change `{change_id}` not found"),
                        )
                    })?;
                    let mut obj = BTreeMap::new();
                    obj.insert("status".to_string(), Value::String(st.status.clone()));
                    obj.insert("rev_id".to_string(), Value::String(st.rev_id.clone()));
                    obj.insert(
                        "conflicts".to_string(),
                        Value::Array(st.conflicts.iter().cloned().map(Value::String).collect()),
                    );
                    Ok(Value::Object(obj))
                }
                "commit" => {
                    if !args["writable"].as_bool().unwrap_or(false) {
                        return Err(TineError::from_wot_code(
                            "grant_denied",
                            "cannot commit using a read-only vc handle",
                        ));
                    }
                    let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                    if root != "."
                        && (is_skipped_walk_path(&root) || vc_path_denied(&deny_paths, &root))
                    {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("access denied to `{root}`"),
                        ));
                    }
                    let base_rev = args["base_rev"].as_str().unwrap_or("main@tip");
                    let change_id_in = args["change_id"].as_str().unwrap_or("");
                    let expected_change_rev = args["expected_change_rev"].as_str().unwrap_or("");
                    let desc = args["description"].as_str().unwrap_or("").to_string();
                    if !expected_change_rev.is_empty() && !change_id_in.is_empty() {
                        let existing = repo_runtime.data.statuses.get(change_id_in).ok_or_else(|| {
                            TineError::from_wot_code(
                                "not_found",
                                format!("change `{change_id_in}` not found"),
                            )
                        })?;
                        if existing.rev_id != expected_change_rev {
                            return Err(TineError::from_wot_code(
                                "cas_mismatch",
                                format!(
                                    "expected change rev `{expected_change_rev}`, current is `{}`",
                                    existing.rev_id
                                ),
                            ));
                        }
                    }
                    let mut tree = repo_runtime
                        .data
                        .revisions
                        .get(base_rev)
                        .cloned()
                        .ok_or_else(|| {
                            TineError::from_wot_code(
                                "not_found",
                                format!("base revision `{base_rev}` not found"),
                            )
                        })?;
                    let edits = args["edits"]
                        .as_array()
                        .ok_or_else(|| TineError::InvalidInput("missing edits".into()))?;
                    let mut changed_paths = std::collections::BTreeSet::new();
                    for edit in edits {
                        let p = edit["path"]
                            .as_str()
                            .ok_or_else(|| TineError::InvalidInput("missing edit path".into()))?;
                        let norm = vc_confine_path(&root, p)?;
                        if path::is_protected_vc_path(&norm)
                            || is_skipped_walk_path(&norm)
                            || vc_path_denied(&deny_paths, &norm)
                        {
                            return Err(TineError::from_wot_code(
                                "acl_denied",
                                format!("cannot modify protected or denied path `{norm}`"),
                            ));
                        }
                        if edit["content"].is_null() {
                            tree.remove(&norm);
                        } else {
                            let arr = edit["content"].as_array().ok_or_else(|| {
                                TineError::InvalidInput("edit content must be bytes or null".into())
                            })?;
                            let mut bytes = Vec::with_capacity(arr.len());
                            for v in arr {
                                let b = v
                                    .as_u64()
                                    .and_then(|u| u8::try_from(u).ok())
                                    .ok_or_else(|| {
                                        TineError::InvalidInput("invalid byte in edit".into())
                                    })?;
                                bytes.push(b);
                            }
                            let text = String::from_utf8(bytes)
                                .map_err(|e| TineError::InvalidInput(e.to_string()))?;
                            tree.insert(norm.clone(), text);
                        }
                        changed_paths.insert(norm);
                    }
                    let mut next_num = repo_runtime
                        .data
                        .log
                        .iter()
                        .map(|e| e.seq)
                        .max()
                        .unwrap_or(0)
                        + 1;
                    while repo_runtime
                        .data
                        .revisions
                        .contains_key(&format!("rev:sim-{next_num}"))
                    {
                        next_num += 1;
                    }
                    let out_change_id = if change_id_in.is_empty() {
                        format!("change:sim-{next_num}")
                    } else {
                        change_id_in.to_string()
                    };
                    let new_rev_id = format!("rev:sim-{next_num}");
                    repo_runtime.data.revisions.insert(new_rev_id.clone(), tree);
                    repo_runtime
                        .changed_paths_by_rev
                        .insert(new_rev_id.clone(), changed_paths.into_iter().collect());
                    repo_runtime.data.statuses.insert(
                        out_change_id.clone(),
                        crate::cx::ChangeStatus {
                            status: "open".to_string(),
                            rev_id: new_rev_id.clone(),
                            conflicts: Vec::new(),
                        },
                    );
                    repo_runtime.data.log.insert(
                        0,
                        crate::cx::LogEntry {
                            seq: next_num,
                            rev: new_rev_id.clone(),
                            by: "operator".to_string(),
                            desc,
                            ts: self.fixture.clock_seed.saturating_add(next_num),
                        },
                    );
                    let mut obj = BTreeMap::new();
                    obj.insert("change_id".to_string(), Value::String(out_change_id));
                    obj.insert("rev_id".to_string(), Value::String(new_rev_id));
                    Ok(Value::Object(obj))
                }
                "check" => {
                    let change_id = args["change_id"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                    let run = if let Some(c) = repo_runtime.data.checks.get(change_id) {
                        c.clone()
                    } else if repo_runtime.data.statuses.contains_key(change_id) {
                        crate::cx::CheckRun {
                            passed: true,
                            action_result_ids: vec!["chk-sim-1".to_string()],
                        }
                    } else {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            format!("change `{change_id}` not found"),
                        ));
                    };
                    let mut obj = BTreeMap::new();
                    obj.insert("passed".to_string(), Value::Bool(run.passed));
                    obj.insert(
                        "action_result_ids".to_string(),
                        Value::Array(
                            run.action_result_ids
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                    Ok(Value::Object(obj))
                }
                "submit" => {
                    if !args["writable"].as_bool().unwrap_or(false) {
                        return Err(TineError::from_wot_code(
                            "grant_denied",
                            "cannot submit using a read-only vc handle",
                        ));
                    }
                    let change_id = args["change_id"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                    let expected_rev = args["expected_rev"].as_str().unwrap_or("");
                    let status = repo_runtime.data.statuses.get(change_id).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("change `{change_id}` not found"),
                        )
                    })?;
                    if !expected_rev.is_empty() && status.rev_id != expected_rev {
                        return Err(TineError::from_wot_code(
                            "cas_mismatch",
                            format!(
                                "expected change rev `{expected_rev}`, current is `{}`",
                                status.rev_id
                            ),
                        ));
                    }
                    let sub = if let Some(s) = repo_runtime.data.submits.get(change_id) {
                        s.clone()
                    } else {
                        let main_seq = repo_runtime.data.log.iter().map(|e| e.seq).max().unwrap_or(0);
                        crate::cx::SubmitStatus {
                            state: "landed".to_string(),
                            main_seq: Some(main_seq),
                        }
                    };
                    if sub.state == "landed"
                        && let Some(rev_tree) =
                            repo_runtime.data.revisions.get(&status.rev_id).cloned()
                    {
                        repo_runtime
                            .data
                            .revisions
                            .insert("main@tip".to_string(), rev_tree);
                        if let Some(st) = repo_runtime.data.statuses.get_mut(change_id) {
                            st.status = "landed".to_string();
                        }
                    }
                    let mut obj = BTreeMap::new();
                    obj.insert("state".to_string(), Value::String(sub.state));
                    if let Some(seq) = sub.main_seq {
                        obj.insert("main_seq".to_string(), u64_to_json_int(seq, "main_seq")?);
                    } else {
                        obj.insert("main_seq".to_string(), Value::Null);
                    }
                    Ok(Value::Object(obj))
                }
                other => Err(TineError::Host(format!("unknown vc method: {other}"))),
            }
        }
    }

    impl HostBackend for SimHost {
        fn call(&self, req: HostRequest) -> Result<Value> {
            let res = self.dispatch(&req);
            self.log.lock().expect("log lock").push(HostCallRecord {
                capability: req.capability,
                method: req.method,
                args: req.args,
                result: res.clone(),
            });
            res
        }
    }

    fn collect_files(
        root: &Path,
        dir: &Path,
        visited: &mut std::collections::HashSet<PathBuf>,
        out: &mut Vec<String>,
    ) -> Result<()> {
        let Ok(canon_dir) = fs::canonicalize(dir) else {
            return Ok(());
        };
        if !canon_dir.starts_with(root) || !visited.insert(canon_dir) {
            return Ok(());
        }
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| {
            let is_sym = fs::symlink_metadata(e.path())
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true);
            (is_sym, e.file_name())
        });
        for entry in entries {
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
                    collect_files(root, &path, visited, out)?;
                } else if canon.is_file()
                    && let Ok(rel_p) = path.strip_prefix(root)
                {
                    out.push(rel_p.to_string_lossy().replace('\\', "/"));
                }
            } else if meta.is_dir() {
                collect_files(root, &path, visited, out)?;
            } else if meta.is_file()
                && let Ok(rel_p) = path.strip_prefix(root)
            {
                out.push(rel_p.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(())
    }

    fn collect_work_snapshot(
        root: &Path,
        dir: &Path,
        visited: &mut std::collections::HashSet<PathBuf>,
        work_files: &mut BTreeMap<String, Vec<u8>>,
        work_dirs: &mut Vec<String>,
    ) -> Result<()> {
        let Ok(canon_dir) = fs::canonicalize(dir) else {
            return Ok(());
        };
        if !canon_dir.starts_with(root) || !visited.insert(canon_dir) {
            return Ok(());
        }
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| {
            let is_sym = fs::symlink_metadata(e.path())
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true);
            (is_sym, e.file_name())
        });
        for entry in entries {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let Ok(rel_p) = path.strip_prefix(root) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if meta.file_type().is_symlink() {
                let Ok(canon) = fs::canonicalize(&path) else {
                    continue;
                };
                if !canon.starts_with(root) {
                    continue;
                }
                if canon.is_dir() {
                    work_dirs.push(rel);
                    collect_work_snapshot(root, &path, visited, work_files, work_dirs)?;
                } else if canon.is_file() {
                    work_files.insert(rel, fs::read(&canon)?);
                }
            } else if meta.is_dir() {
                work_dirs.push(rel);
                collect_work_snapshot(root, &path, visited, work_files, work_dirs)?;
            } else if meta.is_file() {
                work_files.insert(rel, fs::read(&path)?);
            }
        }
        Ok(())
    }

    fn resolve_git_head_sha(dir: &Path) -> Result<Option<String>> {
        let rev_parse = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .args(["rev-parse", "--verify", "HEAD"])
            .output()
            .map_err(|e| TineError::Unavailable(format!("failed to invoke git: {e}")))?;
        if rev_parse.status.success() {
            let sha = String::from_utf8_lossy(&rev_parse.stdout).trim().to_string();
            if sha.is_empty() {
                Ok(None)
            } else {
                Ok(Some(sha))
            }
        } else {
            let check = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("LC_ALL", "C")
                .args(["rev-parse", "--git-dir"])
                .output()
                .map_err(|e| TineError::Unavailable(format!("failed to invoke git: {e}")))?;
            if !check.status.success() {
                let stderr = String::from_utf8_lossy(&check.stderr).trim().to_string();
                return Err(TineError::InvalidInput(format!(
                    "not a valid git repository `{}`: {stderr}",
                    dir.display()
                )));
            }
            Ok(None)
        }
    }

    fn snapshot_mount_config(mount: &VcMountConfig) -> Result<SimVcMountSnapshot> {
        let (kind, raw_path, pinned_head_sha) = match &mount.source {
            VcMountSource::PlainDir(dir) => (
                "plain_dir".to_string(),
                fs::canonicalize(dir).unwrap_or_else(|_| dir.clone()),
                None,
            ),
            VcMountSource::Git(dir) => {
                let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
                let head = resolve_git_head_sha(&canon)?;
                ("git".to_string(), canon, head)
            }
        };
        Ok(SimVcMountSnapshot {
            name: mount.name.clone(),
            kind,
            path: raw_path,
            read_only: mount.read_only,
            protected_paths: mount.protected_paths.clone(),
            deny_paths: mount.deny_paths.clone(),
            pinned_head_sha,
        })
    }
}
