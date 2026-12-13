//! Appendix A.4 `eh-tine` protocol multiplexer (`check`, `start`, `resume`, `snapshot`,
//! `restore`, `stop`, `module_get`/`module_reply`) over §2.2 framed streams.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tine_bc::BcModule;
use tine_check::{CheckOptions, ModuleProvider, check_source_with_provider};
use tine_std::error::TineError;
use tine_std::host::HostCallLog;
use tine_std::json::Value as TineJsonValue;
use tine_vm::{
    CapTable,FnExecMode, LimitKind, MeteredHeap, PathTable, Vm, VmLimits, VmOutcome,
    VmSnapshotData, value::CapId,
};

use crate::fastpath::{FastPathConfig, FastPathManager, SourceBundle};
use crate::frame::{FrameCodec, FrameError, FrameLimits, RawFrame};
use crate::local_caps::{
    DEFAULT_CLOCK_SEED, DEFAULT_RAND_SEED, LocalCaps, LocalCapsConfig, is_local_capability,
};
use crate::modules::{ModuleEntry, ModuleRegistry, StreamModuleProvider};
use crate::overlay::{
    FsBlobStore, MemoryBlobStore, OverlayBlobStore, OverlayFs, OverlayGrantConfig, OverlayManifest,
    OverlayRestoreError, commit_manifest_to, validate_blake3_hash,
};

/// Configuration for [`HostServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostServerConfig {
    pub frame_limits: FrameLimits,
    #[serde(alias = "fast_path")]
    pub fastpath: FastPathConfig,
    /// Optional content-addressed directory (`FsBlobStore`) for spilled CoW overlay blobs.
    /// When `None`, an in-memory [`MemoryBlobStore`] is used.
    pub blob_store_dir: Option<PathBuf>,
    /// When `true`, `done` schedules off-critical-path background compilation (`§4.5`).
    /// When `false`, fast-path promotion only occurs via explicit calls.
    pub auto_promote_fastpath: bool,
    /// When `true`, background fastpath compilation waits for completion before returning
    /// (useful for deterministic tests); defaults to `false` (off critical path).
    pub wait_fastpath_on_done: bool,
    /// Opt-in §6 replay mode: store only `{"object_id": "blake3:..."}` in `replay_log` for
    /// `vc.read` replies that include a BLAKE3 `object_id`, saving raw bytes in `blob_store`.
    pub vc_replay_by_object_id: bool,
}

/// Attenuation grant configuration for `cx.vc` (`eh_grant.vc`: `repos`, `ro`, `rw`, `deny`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcGrantConfig {
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub ro: Vec<String>,
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

impl VcGrantConfig {
    fn norm_prefix(raw: &str) -> Result<String, String> {
        tine_std::path::normalize(raw).map_err(|e| e.to_string())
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
        if tine_std::path::is_protected_vc_path(&norm) {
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

        let mut rw = Vec::with_capacity(child.rw.len());
        for p in &child.rw {
            let norm = Self::norm_prefix(p)?;
            if tine_std::path::is_protected_vc_path(&norm) {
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

fn default_true() -> bool {
    true
}

/// Resource limits parsed from `start` / `restore` frames with defaults matching [`VmLimits`].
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
        let d = VmLimits::default();
        Self {
            max_fuel: d.max_fuel,
            max_memory_bytes: d.max_memory_bytes,
            max_recursion_depth: d.max_recursion_depth,
            max_output_bytes: d.max_output_bytes,
            default_max_host_calls: d.default_max_host_calls,
            max_host_calls_per_cap: d.max_host_calls_per_cap,
            max_time_ms: None,
        }
    }
}

impl HostLimits {
    pub fn to_vm_limits(&self) -> VmLimits {
        VmLimits {
            max_fuel: self.max_fuel,
            max_memory_bytes: self.max_memory_bytes,
            max_recursion_depth: self.max_recursion_depth,
            max_output_bytes: self.max_output_bytes,
            default_max_host_calls: self.default_max_host_calls,
            max_host_calls_per_cap: self.max_host_calls_per_cap.clone(),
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

#[derive(Debug, Deserialize)]
struct CheckReq {
    #[serde(default)]
    id: Option<JsonValue>,
    source: String,
    #[serde(default = "default_true")]
    require_entrypoint: bool,
}

#[derive(Debug, Deserialize)]
struct StartReq {
    session_id: String,
    source: String,
    #[serde(default)]
    grant: GrantConfig,
    #[serde(default)]
    limits: HostLimits,
    #[serde(default = "default_clock_seed")]
    clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    rand_seed: u64,
    #[serde(default = "default_true")]
    require_entrypoint: bool,
}

#[derive(Debug, Deserialize)]
struct ResumeReq {
    session_id: String,
    reply: ResumeReplyMsg,
}

#[derive(Debug, Deserialize)]
struct ResumeReplyMsg {
    ok: bool,
    #[serde(default)]
    value: Option<JsonValue>,
    #[serde(default)]
    error: Option<JsonValue>,
}

#[derive(Debug, Deserialize)]
struct SessionIdReq {
    session_id: String,
}

#[derive(Debug, Deserialize)]
struct RestoreReq {
    session_id: String,
    source: String,
    #[serde(default)]
    grant: GrantConfig,
    #[serde(default)]
    limits: HostLimits,
    #[serde(default = "default_clock_seed")]
    clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    rand_seed: u64,
    #[serde(default)]
    clock_ms: Option<u64>,
    #[serde(default)]
    rng_state: Option<JsonValue>,
    #[serde(default)]
    replay_log: Option<HostCallLog>,
    #[serde(default = "default_true")]
    require_entrypoint: bool,
    #[serde(default = "default_true")]
    allow_migrate: bool,
    #[serde(default)]
    work_overlay: Option<OverlayManifest>,
}

#[derive(Debug, Deserialize)]
struct OverlayCommitReq {
    manifest: OverlayManifest,
    target_dir: PathBuf,
}

#[derive(Debug, Deserialize)]
struct ModuleReplyMsg {
    name: String,
    #[serde(default)]
    found: Option<bool>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    blake3_hash: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn default_clock_seed() -> u64 {
    DEFAULT_CLOCK_SEED
}

fn default_rand_seed() -> u64 {
    DEFAULT_RAND_SEED
}

enum SessionVm {
    /// Standard VM execution when no functions in `PathTable` use `FnExecMode::Compiled`.
    Direct(Vm<'static>),
    /// Fast-path-enabled VM stored as detached `VmSnapshotData` between suspensions so a
    /// scoped [`crate::fastpath::HostFastPathHandler`] can be attached during each run slice.
    WithFastPath {
        module: BcModule,
        data: VmSnapshotData,
        fn_keys: HashMap<u32, String>,
    },
}

struct SessionState {
    vm: SessionVm,
    local_caps: LocalCaps,
    grant: GrantConfig,
    bundle: SourceBundle,
    bytecode_hash: String,
    max_time_ms: Option<u64>,
    started_at: Instant,
    pending_brain_req: Option<tine_std::host::HostRequest>,
}

/// Stateful Appendix A.4 protocol multiplexer managing concurrent Tine sessions.
pub struct HostServer {
    codec: FrameCodec,
    config: HostServerConfig,
    modules: ModuleRegistry,
    fastpath: FastPathManager,
    blob_store: Arc<dyn OverlayBlobStore>,
    sessions: HashMap<String, SessionState>,
    pending_in: VecDeque<RawFrame>,
}

impl HostServer {
    pub fn new(config: HostServerConfig) -> Self {
        Self::with_modules_and_fastpath(
            config.clone(),
            ModuleRegistry::new(),
            FastPathManager::new(config.fastpath.clone()),
        )
    }

    pub fn with_modules_and_fastpath(
        config: HostServerConfig,
        modules: ModuleRegistry,
        fastpath: FastPathManager,
    ) -> Self {
        let codec = FrameCodec::new(config.frame_limits);
        let blob_store: Arc<dyn OverlayBlobStore> = match &config.blob_store_dir {
            Some(dir) => Arc::new(FsBlobStore::new(dir.clone())),
            None => Arc::new(MemoryBlobStore::new()),
        };
        Self {
            codec,
            config,
            modules,
            fastpath,
            blob_store,
            sessions: HashMap::new(),
            pending_in: VecDeque::new(),
        }
    }

    pub fn codec(&self) -> &FrameCodec {
        &self.codec
    }

    pub fn modules(&self) -> &ModuleRegistry {
        &self.modules
    }

    pub fn fastpath(&self) -> &FastPathManager {
        &self.fastpath
    }

    pub fn blob_store(&self) -> &Arc<dyn OverlayBlobStore> {
        &self.blob_store
    }

    pub fn set_blob_store(&mut self, store: Arc<dyn OverlayBlobStore>) {
        self.blob_store = store;
    }

    pub fn has_session(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    pub fn active_session_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.sessions.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Runs the §2.2 handshake and serves Appendix A.4 frames until clean EOF.
    ///
    /// Framing violations return `Err(FrameError)` immediately so the caller closes the connection.
    pub fn serve<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), FrameError> {
        self.codec.server_handshake(reader, writer)?;

        loop {
            let next_frame = if let Some(queued) = self.pending_in.pop_front() {
                Some(queued)
            } else {
                self.codec.read_frame_opt(reader)?
            };
            let Some(frame) = next_frame else {
                return Ok(());
            };

            let responses = self.handle_frame_streaming(&frame, reader, writer)?;
            for resp in responses {
                self.codec.write_frame(writer, &resp.header, &resp.payload)?;
            }
        }
    }

    /// Dispatches a single frame without a stream (using local/registered [`ModuleRegistry`]).
    pub fn handle_frame(&mut self, frame: &RawFrame) -> Vec<RawFrame> {
        let registry = self.modules.clone();
        self.dispatch_frame(frame, &registry)
    }

    fn handle_frame_streaming<R: Read, W: Write>(
        &mut self,
        frame: &RawFrame,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<Vec<RawFrame>, FrameError> {
        let session_id_opt = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        let modules = self.modules.clone();
        let codec = self.codec;
        let mut buffered: VecDeque<RawFrame> = VecDeque::new();
        let stream_err: std::cell::RefCell<Option<FrameError>> = std::cell::RefCell::new(None);
        let provider = StreamModuleProvider::new(&modules, |mod_name| {
            let mut req_header = serde_json::json!({
                "op": "module_get",
                "name": mod_name,
            });
            if let Some(ref sid) = session_id_opt
                && let Some(obj) = req_header.as_object_mut()
            {
                obj.insert("session_id".to_string(), JsonValue::String(sid.clone()));
            }
            if let Err(e) = codec.write_frame(writer, &req_header, &[]) {
                *stream_err.borrow_mut() = Some(e.clone());
                return Err(e.to_string());
            }

            loop {
                let incoming = match codec.read_frame(reader) {
                    Ok(f) => f,
                    Err(e) => {
                        *stream_err.borrow_mut() = Some(e.clone());
                        return Err(e.to_string());
                    }
                };
                if incoming.op() == Some("module_reply") {
                    match parse_module_reply(&incoming.header, mod_name) {
                        Ok(Some(opt_entry)) => return Ok(opt_entry),
                        Ok(None) => {
                            // `module_reply` was for a different module; cache if valid and keep waiting.
                            if let Ok(reply) =
                                serde_json::from_value::<ModuleReplyMsg>(incoming.header.clone())
                                && let Some(src) = reply.source
                            {
                                let ver = reply.version.unwrap_or_else(|| "1".to_string());
                                let _ = modules.register_checked(
                                    reply.name,
                                    ver,
                                    src,
                                    reply.blake3_hash.as_deref(),
                                );
                            }
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    buffered.push_back(incoming);
                }
            }
        });

        let out = self.dispatch_frame(frame, &provider);
        drop(provider);
        self.pending_in.extend(buffered);
        if let Some(err) = stream_err.into_inner() {
            return Err(err);
        }
        Ok(out)
    }

    fn dispatch_frame(&mut self, frame: &RawFrame, provider: &dyn ModuleProvider) -> Vec<RawFrame> {
        let Some(op) = frame.op() else {
            return vec![error_frame(
                None,
                "invalid_request",
                "missing string `op` field in frame header",
            )];
        };

        match op {
            "check" => vec![self.op_check(frame, provider)],
            "start" => vec![self.op_start(frame, provider)],
            "resume" => vec![self.op_resume(frame)],
            "snapshot" => vec![self.op_snapshot(frame)],
            "restore" => vec![self.op_restore(frame, provider)],
            "stop" => {
                self.op_stop(frame);
                Vec::new()
            }
            "overlay_commit" => vec![self.op_overlay_commit(frame)],
            "module_reply" => match serde_json::from_value::<ModuleReplyMsg>(frame.header.clone()) {
                Ok(reply) => {
                    if let Some(src) = reply.source {
                        let ver = reply.version.unwrap_or_else(|| "1".to_string());
                        if let Err(e) = self.modules.register_checked(
                            reply.name,
                            ver,
                            src,
                            reply.blake3_hash.as_deref(),
                        ) {
                            return vec![error_frame(None, "invalid_request", e)];
                        }
                    }
                    Vec::new()
                }
                Err(e) => vec![error_frame(
                    None,
                    "invalid_request",
                    format!("invalid module_reply: {e}"),
                )],
            },
            other => {
                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                vec![error_frame(
                    sid,
                    "invalid_request",
                    format!("unknown op `{other}`"),
                )]
            }
        }
    }

    fn op_check(&self, frame: &RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let req: CheckReq = match serde_json::from_value(frame.header.clone()) {
            Ok(r) => r,
            Err(e) => {
                return error_frame(
                    None,
                    "invalid_request",
                    format!("invalid check request: {e}"),
                );
            }
        };

        let opts = CheckOptions {
            require_entrypoint: req.require_entrypoint,
        };
        let out = check_source_with_provider(&req.source, provider, opts);

        if out.has_errors() {
            let errors = convert_diagnostics(&out);
            let mut header = serde_json::json!({
                "op": "checked",
                "ok": false,
                "errors": errors,
            });
            attach_optional_id(&mut header, req.id);
            return RawFrame::json(header);
        }

        match tine_bc::compile_program(&out.program) {
            Ok(bc) => {
                let hash = bc.blake3_hash();
                let mut header = serde_json::json!({
                    "op": "checked",
                    "ok": true,
                    "errors": [],
                    "bytecode_hash": hash,
                });
                attach_optional_id(&mut header, req.id);
                RawFrame::json(header)
            }
            Err(e) => {
                let lc = out.source_map.line_col(e.span.start);
                let snippet = line_or_span_snippet(&out.source_map, e.span, lc.line);
                let errors = vec![CheckDiagnostic {
                    code: "T9000".to_string(),
                    message: e.message,
                    line: lc.line,
                    col: lc.col,
                    snippet,
                    help: None,
                }];
                let mut header = serde_json::json!({
                    "op": "checked",
                    "ok": false,
                    "errors": errors,
                });
                attach_optional_id(&mut header, req.id);
                RawFrame::json(header)
            }
        }
    }

    fn op_start(&mut self, frame: &RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let req: StartReq = match serde_json::from_value(frame.header.clone()) {
            Ok(r) => r,
            Err(e) => {
                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                return error_frame(sid, "invalid_request", format!("invalid start request: {e}"));
            }
        };
        let sid = req.session_id.clone();

        if self.sessions.contains_key(&sid) {
            return error_frame(
                Some(&sid),
                "session_exists",
                format!("session `{sid}` is already active"),
            );
        }

        let bc_module = match self.compile_source(&req.source, req.require_entrypoint, provider) {
            Ok(bc) => bc,
            Err((msg, errors)) => {
                let mut h = serde_json::json!({
                    "op": "error",
                    "session_id": sid,
                    "kind": "compile",
                    "message": msg,
                });
                if let Some(errs) = errors
                    && let Some(obj) = h.as_object_mut()
                {
                    obj.insert("errors".to_string(), serde_json::to_value(errs).unwrap_or(JsonValue::Null));
                }
                return RawFrame::json(h);
            }
        };

        let mut local_caps = match LocalCaps::new(LocalCapsConfig {
            repo_root: req.grant.repo_dir.clone(),
            work_root: req.grant.work_dir.clone(),
            clock_seed: req.clock_seed,
            rand_seed: req.rand_seed,
            allow_clock: req.grant.allow_clock,
            allow_rand: req.grant.allow_rand,
        }) {
            Ok(c) => c,
            Err(e) => {
                return error_frame(Some(&sid), "grant_error", e.to_string());
            }
        };

        if let Some(ref ov_cfg) = req.grant.work_overlay {
            let Some(base_dir) = ov_cfg
                .base_dir
                .clone()
                .or_else(|| req.grant.work_dir.clone())
                .or_else(|| req.grant.repo_dir.clone())
            else {
                return error_frame(
                    Some(&sid),
                    "grant_error",
                    "work_overlay requires base_dir, work_dir, or repo_dir",
                );
            };
            let overlay = match OverlayFs::new(
                &base_dir,
                self.blob_store.clone(),
                ov_cfg.max_bytes,
                ov_cfg.max_entries,
                ov_cfg.verify_base_hash,
            ) {
                Ok(ov) => ov,
                Err(e) => return error_frame(Some(&sid), "grant_error", e.to_string()),
            };
            local_caps = local_caps.with_work_overlay(overlay);
        }

        let vm_limits = req.limits.to_vm_limits();
        let bundle = SourceBundle {
            main_source: req.source.clone(),
            lib_sources: self.modules.source_map(),
        };
        let bytecode_hash = bc_module.blake3_hash();
        let (path_table, fn_keys) = self.fastpath.build_path_table(&bc_module, &bundle);
        let has_compiled = path_table.modes.contains(&FnExecMode::Compiled);

        let mut vm = match Vm::new(bc_module, req.grant.allow_exec, vm_limits) {
            Ok(v) => v,
            Err(e) => return error_frame(Some(&sid), "vm_error", e.to_string()),
        };
        vm.set_path_table(path_table);

        let session_vm = if has_compiled {
            let (module, data) = detach_vm_to_snapshot_data(vm, bytecode_hash.clone());
            SessionVm::WithFastPath {
                module,
                data,
                fn_keys,
            }
        } else {
            SessionVm::Direct(vm)
        };

        self.sessions.insert(
            sid.clone(),
            SessionState {
                vm: session_vm,
                local_caps,
                grant: req.grant,
                bundle,
                bytecode_hash,
                max_time_ms: req.limits.max_time_ms,
                started_at: Instant::now(),
                pending_brain_req: None,
            },
        );

        self.drive_session(&sid)
    }

    fn op_resume(&mut self, frame: &RawFrame) -> RawFrame {
        let req: ResumeReq = match serde_json::from_value(frame.header.clone()) {
            Ok(r) => r,
            Err(e) => {
                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                return error_frame(
                    sid,
                    "invalid_request",
                    format!("invalid resume request: {e}"),
                );
            }
        };
        let sid = req.session_id.clone();

        let Some(mut sess) = self.sessions.remove(&sid) else {
            return error_frame(
                Some(&sid),
                "session_not_found",
                format!("session `{sid}` not found or already terminated"),
            );
        };

        let reply = match parse_host_reply(req.reply) {
            Ok(r) => r,
            Err(msg) => {
                self.sessions.insert(sid.clone(), sess);
                return error_frame(Some(&sid), "invalid_request", msg);
            }
        };

        let pending_req = sess.pending_brain_req.take().or_else(|| {
            sess.pending_vm_request().map(|vm_req| vm_req.to_host_request())
        });
        if let Some(pending_req) = pending_req {
            let log_reply = if self.config.vc_replay_by_object_id
                && pending_req.capability == "vc"
                && pending_req.method == "read"
                && let Ok(TineJsonValue::Object(ref map)) = reply
                && let (Some(TineJsonValue::String(oid)), Some(TineJsonValue::Array(arr))) =
                    (map.get("object_id"), map.get("bytes"))
            {
                let mut raw_bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(b) = item.as_u64().and_then(|u| u8::try_from(u).ok()) else {
                        self.sessions.insert(sid.clone(), sess);
                        return error_frame(
                            Some(&sid),
                            "invalid_request",
                            "invalid byte array in vc.read reply",
                        );
                    };
                    raw_bytes.push(b);
                }
                if let Err(e) = validate_blake3_hash(oid) {
                    self.sessions.insert(sid.clone(), sess);
                    return error_frame(Some(&sid), "invalid_request", e.to_string());
                }
                let actual_hash = match self.blob_store.put(&raw_bytes) {
                    Ok(h) => h,
                    Err(e) => {
                        self.sessions.insert(sid.clone(), sess);
                        return error_frame(Some(&sid), "blob_store_error", e.to_string());
                    }
                };
                if actual_hash != *oid {
                    self.sessions.insert(sid.clone(), sess);
                    return error_frame(
                        Some(&sid),
                        "invalid_request",
                        format!("vc.read object_id mismatch: header `{oid}`, actual `{actual_hash}`"),
                    );
                }
                let mut compact = BTreeMap::new();
                compact.insert(
                    "object_id".to_string(),
                    TineJsonValue::String(oid.clone()),
                );
                Ok(TineJsonValue::Object(compact))
            } else {
                reply.clone()
            };
            sess.local_caps.record_external(pending_req, log_reply);
        }

        let resume_res = match &mut sess.vm {
            SessionVm::Direct(vm) => {
                let outcome = vm.resume(reply);
                Ok(outcome)
            }
            SessionVm::WithFastPath {
                module,
                data,
                fn_keys,
            } => {
                let taken = std::mem::replace(data, dummy_snapshot_data());
                let mut vm = match taken.into_vm(module.clone()) {
                    Ok(v) => v,
                    Err(e) => {
                        return error_frame(Some(&sid), "vm_error", e.to_string());
                    }
                };
                let mut handler =
                    self.fastpath
                        .handler_for_session(module.clone(), fn_keys.clone(), vm.limits.clone());
                vm.set_fastpath_handler(&mut handler);
                let outcome = vm.resume(reply);
                let (_, new_data) = detach_vm_to_snapshot_data(vm, sess.bytecode_hash.clone());
                *data = new_data;
                Ok(outcome)
            }
        };

        match resume_res {
            Ok(initial_outcome) => {
                self.sessions.insert(sid.clone(), sess);
                self.drive_session_with_initial(&sid, Some(initial_outcome))
            }
            Err(err_frame) => err_frame,
        }
    }

    fn op_snapshot(&mut self, frame: &RawFrame) -> RawFrame {
        let req: SessionIdReq = match serde_json::from_value(frame.header.clone()) {
            Ok(r) => r,
            Err(e) => {
                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                return error_frame(
                    sid,
                    "invalid_request",
                    format!("invalid snapshot request: {e}"),
                );
            }
        };
        let sid = &req.session_id;
        let Some(sess) = self.sessions.get(sid) else {
            return error_frame(
                Some(sid),
                "session_not_found",
                format!("session `{sid}` not found or already terminated"),
            );
        };

        let snap_bytes = match &sess.vm {
            SessionVm::Direct(vm) => tine_snap::snapshot_vm(vm),
            SessionVm::WithFastPath { module, data, .. } => {
                match data.clone().into_vm(module.clone()) {
                    Ok(vm) => tine_snap::snapshot_vm(&vm),
                    Err(e) => {
                        return error_frame(Some(sid), "vm_error", e.to_string());
                    }
                }
            }
        };

        let bytes = match snap_bytes {
            Ok(b) => b,
            Err(e) => return error_frame(Some(sid), "snapshot_error", e.to_string()),
        };

        let meta = match tine_snap::inspect(&bytes) {
            Ok(m) => m,
            Err(e) => return error_frame(Some(sid), "snapshot_error", e.to_string()),
        };

        let mut header = serde_json::json!({
            "op": "snapshot",
            "session_id": sid,
            "version": meta.version,
            "bytecode_hash": meta.bytecode_hash,
            "hasher_id": meta.hasher_id,
            "fuel_used": meta.fuel_used,
            "clock_ms": sess.local_caps.clock_ms(),
            "rng_state": sess.local_caps.rng_state().to_string(),
            "replay_log": sess.local_caps.log(),
        });
        if let Some(manifest) = sess.local_caps.overlay_manifest()
            && let Some(obj) = header.as_object_mut()
        {
            obj.insert(
                "work_overlay".to_string(),
                serde_json::to_value(manifest).unwrap_or(JsonValue::Null),
            );
        }
        RawFrame::new(header, bytes)
    }

    fn op_restore(&mut self, frame: &RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let req: RestoreReq = match serde_json::from_value(frame.header.clone()) {
            Ok(r) => r,
            Err(e) => {
                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                return error_frame(
                    sid,
                    "invalid_request",
                    format!("invalid restore request: {e}"),
                );
            }
        };
        let sid = req.session_id.clone();

        if self.sessions.contains_key(&sid) {
            return error_frame(
                Some(&sid),
                "session_exists",
                format!("session `{sid}` is already active"),
            );
        }
        if frame.payload.is_empty() {
            return error_frame(
                Some(&sid),
                "snapshot_mismatch",
                "restore frame missing snapshot RawPayload bytes",
            );
        }

        let bc_module = match self.compile_source(&req.source, req.require_entrypoint, provider) {
            Ok(bc) => bc,
            Err((msg, errors)) => {
                let mut h = serde_json::json!({
                    "op": "error",
                    "session_id": sid,
                    "kind": "compile",
                    "message": msg,
                });
                if let Some(errs) = errors
                    && let Some(obj) = h.as_object_mut()
                {
                    obj.insert("errors".to_string(), serde_json::to_value(errs).unwrap_or(JsonValue::Null));
                }
                return RawFrame::json(h);
            }
        };
        let actual_hash = bc_module.blake3_hash();

        let meta = match tine_snap::inspect(&frame.payload) {
            Ok(m) => m,
            Err(e) => {
                return error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    format!("invalid snapshot header/checksum: {e}"),
                );
            }
        };
        if meta.bytecode_hash != actual_hash {
            return error_frame(
                Some(&sid),
                "snapshot_mismatch",
                format!(
                    "bytecode hash mismatch: snapshot has `{}`, source compiled to `{actual_hash}`",
                    meta.bytecode_hash
                ),
            );
        }

        let snap_bytes = if req.allow_migrate {
            match tine_snap::migrate_to_latest(&frame.payload, bc_module.functions.len()) {
                Ok(b) => b,
                Err(e) => {
                    return error_frame(
                        Some(&sid),
                        "snapshot_mismatch",
                        format!("snapshot migration failed: {e}"),
                    );
                }
            }
        } else {
            frame.payload.clone()
        };

        let vm: Vm<'static> = match tine_snap::restore_vm(&snap_bytes, bc_module) {
            Ok(v) => v,
            Err(e) => {
                return error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    format!("snapshot restore rejected: {e}"),
                );
            }
        };

        let clock_ms = req.clock_ms.unwrap_or(req.clock_seed);
        let rng_state = req
            .rng_state
            .as_ref()
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .unwrap_or(req.rand_seed);

        let mut local_caps = match LocalCaps::from_restored(
            req.grant.repo_dir.clone(),
            req.grant.work_dir.clone(),
            clock_ms,
            rng_state,
            req.grant.allow_clock,
            req.grant.allow_rand,
            req.replay_log.unwrap_or_default(),
        ) {
            Ok(c) => c,
            Err(e) => return error_frame(Some(&sid), "grant_error", e.to_string()),
        };

        if req.work_overlay.is_some() || req.grant.work_overlay.is_some() {
            let ov_cfg = req.grant.work_overlay.clone().unwrap_or_default();
            let Some(base_dir) = ov_cfg
                .base_dir
                .clone()
                .or_else(|| req.grant.work_dir.clone())
                .or_else(|| req.grant.repo_dir.clone())
            else {
                return error_frame(
                    Some(&sid),
                    "grant_error",
                    "work_overlay requires base_dir, work_dir, or repo_dir",
                );
            };
            let overlay = if let Some(manifest) = req.work_overlay {
                match OverlayFs::from_manifest(
                    &base_dir,
                    self.blob_store.clone(),
                    manifest,
                    ov_cfg.max_bytes,
                    ov_cfg.max_entries,
                    ov_cfg.verify_base_hash,
                ) {
                    Ok(ov) => ov,
                    Err(e) => {
                        let kind = match e {
                            OverlayRestoreError::BaseDrift { .. } => "overlay_base_drift",
                            OverlayRestoreError::BlobMissing { .. } => "overlay_blob_missing",
                            OverlayRestoreError::LimitExceeded(_) => "overlay_limit_exceeded",
                            OverlayRestoreError::InvalidManifest(_)
                            | OverlayRestoreError::Io(_) => "overlay_error",
                        };
                        return error_frame(Some(&sid), kind, e.to_string());
                    }
                }
            } else {
                match OverlayFs::new(
                    &base_dir,
                    self.blob_store.clone(),
                    ov_cfg.max_bytes,
                    ov_cfg.max_entries,
                    ov_cfg.verify_base_hash,
                ) {
                    Ok(ov) => ov,
                    Err(e) => return error_frame(Some(&sid), "grant_error", e.to_string()),
                }
            };
            local_caps = local_caps.with_work_overlay(overlay);
        }

        let bundle = SourceBundle {
            main_source: req.source.clone(),
            lib_sources: self.modules.source_map(),
        };
        let has_compiled = vm.path_table.modes.contains(&FnExecMode::Compiled);

        let session_vm = if has_compiled {
            let fn_keys = match self.fastpath.ensure_restored_path_table(
                &vm.path_table,
                &vm.module,
                &bundle,
            ) {
                Ok(keys) => keys,
                Err(e) => {
                    return error_frame(
                        Some(&sid),
                        "snapshot_mismatch",
                        format!("restored fast-path dependency unavailable: {e:?}"),
                    );
                }
            };
            let (module, data) = detach_vm_to_snapshot_data(vm, actual_hash.clone());
            SessionVm::WithFastPath {
                module,
                data,
                fn_keys,
            }
        } else {
            SessionVm::Direct(vm)
        };

        self.sessions.insert(
            sid.clone(),
            SessionState {
                vm: session_vm,
                local_caps,
                grant: req.grant,
                bundle,
                bytecode_hash: actual_hash,
                max_time_ms: req.limits.max_time_ms,
                started_at: Instant::now(),
                pending_brain_req: None,
            },
        );

        self.drive_session(&sid)
    }

    fn op_stop(&mut self, frame: &RawFrame) {
        if let Some(sid) = frame.header.get("session_id").and_then(|v| v.as_str()) {
            self.sessions.remove(sid);
        }
    }

    fn op_overlay_commit(&self, frame: &RawFrame) -> RawFrame {
        let req: OverlayCommitReq = match serde_json::from_value(frame.header.clone()) {
            Ok(r) => r,
            Err(e) => {
                return error_frame(
                    None,
                    "invalid_request",
                    format!("invalid overlay_commit request: {e}"),
                );
            }
        };
        match commit_manifest_to(self.blob_store.as_ref(), &req.manifest, &req.target_dir) {
            Ok(stats) => RawFrame::json(serde_json::json!({
                "op": "overlay_committed",
                "files_written": stats.files_written,
                "dirs_created": stats.dirs_created,
                "files_removed": stats.files_removed,
            })),
            Err(e) => error_frame(None, "overlay_commit_error", e.to_string()),
        }
    }

    fn compile_source(
        &self,
        source: &str,
        require_entrypoint: bool,
        provider: &dyn ModuleProvider,
    ) -> Result<BcModule, (String, Option<Vec<CheckDiagnostic>>)> {
        let out = check_source_with_provider(
            source,
            provider,
            CheckOptions { require_entrypoint },
        );
        if out.has_errors() {
            let errs = convert_diagnostics(&out);
            let msg = out.render("main.rs");
            return Err((msg, Some(errs)));
        }
        tine_bc::compile_program(&out.program).map_err(|e| (e.to_string(), None))
    }

    fn drive_session(&mut self, sid: &str) -> RawFrame {
        self.drive_session_with_initial(sid, None)
    }

    fn drive_session_with_initial(
        &mut self,
        sid: &str,
        mut next_outcome: Option<VmOutcome>,
    ) -> RawFrame {
        let Some(mut sess) = self.sessions.remove(sid) else {
            return error_frame(
                Some(sid),
                "session_not_found",
                format!("session `{sid}` not found"),
            );
        };

        loop {
            if let Some(max_ms) = sess.max_time_ms
                && sess.started_at.elapsed().as_millis() as u64 >= max_ms
            {
                let (fuel_used, peak_mem) = sess.fuel_and_peak_mem();
                // Limit hit: discard session immediately so it cannot be resumed.
                return limit_frame(sid, "time", fuel_used, peak_mem);
            }

            let outcome = if let Some(out) = next_outcome.take() {
                out
            } else {
                match &mut sess.vm {
                    SessionVm::Direct(vm) => vm.run(),
                    SessionVm::WithFastPath {
                        module,
                        data,
                        fn_keys,
                    } => {
                        let taken = std::mem::replace(data, dummy_snapshot_data());
                        let mut vm = match taken.into_vm(module.clone()) {
                            Ok(v) => v,
                            Err(e) => return error_frame(Some(sid), "vm_error", e.to_string()),
                        };
                        let mut handler = self.fastpath.handler_for_session(
                            module.clone(),
                            fn_keys.clone(),
                            vm.limits.clone(),
                        );
                        vm.set_fastpath_handler(&mut handler);
                        let out = vm.run();
                        let (_, new_data) =
                            detach_vm_to_snapshot_data(vm, sess.bytecode_hash.clone());
                        *data = new_data;
                        out
                    }
                }
            };

            match outcome {
                VmOutcome::HostCall(req) => {
                    if is_local_capability(&req.capability) {
                        let host_req = req.to_host_request();
                        let reply = sess.local_caps.dispatch(&host_req);
                        next_outcome = Some(sess.resume_vm(reply, &self.fastpath));
                        continue;
                    }

                    // Check capability grant for brain-forwarded calls.
                    let denied = match req.capability.as_str() {
                        "exec" if !sess.grant.allow_exec => {
                            Some("cx.exec is not granted at Tier 0".to_string())
                        }
                        "agents" if !sess.grant.allow_agents => {
                            Some("cx.agents is not granted for this session".to_string())
                        }
                        "judge" if !sess.grant.allow_judge => {
                            Some("cx.judge is not granted for this session".to_string())
                        }
                        "transcript" if !sess.grant.allow_transcript => {
                            Some("cx.transcript is not granted for this session".to_string())
                        }
                        "vc" if !sess.grant.allow_vc => {
                            Some("cx.vc is not granted for this session".to_string())
                        }
                        "vc" => {
                            let args_json = req.args.to_serde_json();
                            if (req.method == "commit" || req.method == "submit")
                                && args_json.get("writable").and_then(|v| v.as_bool()) == Some(false)
                            {
                                Some(format!(
                                    "cannot {} using a read-only vc handle",
                                    req.method
                                ))
                            } else if let Some(ref vc_grant) = sess.grant.vc {
                                vc_grant.authorize(&req.method, &args_json).err()
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(reason) = denied {
                        let host_req = req.to_host_request();
                        let err = Err(TineError::PermissionDenied(reason));
                        sess.local_caps.record_external(host_req, err.clone());
                        next_outcome = Some(sess.resume_vm(err, &self.fastpath));
                        continue;
                    }

                    let host_req = req.to_host_request();
                    let args_json = host_req.args.to_serde_json();
                    let cap = host_req.capability.clone();
                    let method = host_req.method.clone();
                    sess.pending_brain_req = Some(host_req);
                    self.sessions.insert(sid.to_string(), sess);
                    return RawFrame::json(serde_json::json!({
                        "op": "host_call",
                        "session_id": sid,
                        "capability": cap,
                        "method": method,
                        "args": args_json,
                    }));
                }
                VmOutcome::Finished(_) => {
                    let replay_log = sess.local_caps.log().clone();
                    let overlay_manifest = sess.local_caps.overlay_manifest();
                    let overlay_diff = sess.local_caps.overlay_diff().ok().flatten();
                    let bundle = sess.bundle.clone();
                    let (module, stdout, stderr, fuel_used, peak_mem, fn_fuel_stats) =
                        sess.finish_stats();
                    if self.config.auto_promote_fastpath && self.fastpath.config().enabled {
                        if self.config.wait_fastpath_on_done {
                            let _ = self.fastpath.promote_candidates_blocking(
                                &module,
                                &bundle,
                                &fn_fuel_stats,
                                fuel_used,
                            );
                        } else {
                            self.fastpath.schedule_candidates_background(
                                &module,
                                &bundle,
                                &fn_fuel_stats,
                                fuel_used,
                            );
                        }
                    }
                    let mut header = serde_json::json!({
                        "op": "done",
                        "session_id": sid,
                        "stdout": stdout,
                        "stderr": stderr,
                        "fuel_used": fuel_used,
                        "peak_memory_bytes": peak_mem,
                        "fn_fuel_stats": fn_fuel_stats,
                        "replay_log": replay_log,
                    });
                    if let Some(manifest) = overlay_manifest
                        && let Some(obj) = header.as_object_mut()
                    {
                        obj.insert(
                            "work_overlay".to_string(),
                            serde_json::to_value(manifest).unwrap_or(JsonValue::Null),
                        );
                        if let Some(diff) = overlay_diff {
                            obj.insert(
                                "work_overlay_diff".to_string(),
                                serde_json::to_value(diff).unwrap_or(JsonValue::Null),
                            );
                        }
                    }
                    return RawFrame::json(header);
                }
                VmOutcome::LimitExceeded(kind) => {
                    let (fuel_used, peak_mem) = sess.fuel_and_peak_mem();
                    // Session is NOT re-inserted -> discarded immediately per Appendix A.5.
                    return limit_frame(sid, limit_kind_str(kind), fuel_used, peak_mem);
                }
                VmOutcome::Panic(p) => {
                    let (_, stdout, stderr, fuel_used, _, _) = sess.finish_stats();
                    // Session discarded on panic.
                    return RawFrame::json(serde_json::json!({
                        "op": "error",
                        "session_id": sid,
                        "kind": "panic",
                        "message": p.message,
                        "fn_idx": p.fn_idx,
                        "pc": p.pc,
                        "stdout": stdout,
                        "stderr": stderr,
                        "fuel_used": fuel_used,
                    }));
                }
                VmOutcome::Error(e) => {
                    // Session discarded on internal VM error.
                    return error_frame(Some(sid), "vm_error", e.to_string());
                }
            }
        }
    }
}

impl SessionState {
    fn pending_vm_request(&self) -> Option<&tine_vm::HostCallRequest> {
        match &self.vm {
            SessionVm::Direct(vm) => vm.pending_host_call.as_ref().map(|p| &p.request),
            SessionVm::WithFastPath { data, .. } => {
                data.pending_host_call.as_ref().map(|p| &p.request)
            }
        }
    }

    fn resume_vm(
        &mut self,
        reply: Result<TineJsonValue, TineError>,
        fastpath: &FastPathManager,
    ) -> VmOutcome {
        match &mut self.vm {
            SessionVm::Direct(vm) => vm.resume(reply),
            SessionVm::WithFastPath {
                module,
                data,
                fn_keys,
            } => {
                let taken = std::mem::replace(data, dummy_snapshot_data());
                let mut vm = match taken.into_vm(module.clone()) {
                    Ok(v) => v,
                    Err(e) => return VmOutcome::Error(e),
                };
                let mut handler =
                    fastpath.handler_for_session(module.clone(), fn_keys.clone(), vm.limits.clone());
                vm.set_fastpath_handler(&mut handler);
                let out = vm.resume(reply);
                let (_, new_data) = detach_vm_to_snapshot_data(vm, self.bytecode_hash.clone());
                *data = new_data;
                out
            }
        }
    }

    fn fuel_and_peak_mem(&self) -> (u64, u64) {
        match &self.vm {
            SessionVm::Direct(vm) => (vm.fuel_used, vm.heap.peak_bytes),
            SessionVm::WithFastPath { data, .. } => (data.fuel_used, data.heap.peak_bytes),
        }
    }

    fn finish_stats(
        self,
    ) -> (
        BcModule,
        String,
        String,
        u64,
        u64,
        Vec<tine_vm::FnFuelStats>,
    ) {
        match self.vm {
            SessionVm::Direct(vm) => (
                vm.module,
                vm.stdout,
                vm.stderr,
                vm.fuel_used,
                vm.heap.peak_bytes,
                vm.fn_fuel_stats,
            ),
            SessionVm::WithFastPath { module, data, .. } => (
                module,
                data.stdout,
                data.stderr,
                data.fuel_used,
                data.heap.peak_bytes,
                data.fn_fuel_stats,
            ),
        }
    }
}

/// Serves Appendix A.4 protocol over process `stdin` / `stdout` using §2.2 framing.
pub fn serve_stdio(server: &mut HostServer) -> Result<(), FrameError> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    server.serve(&mut reader, &mut writer)
}

/// Serves Appendix A.4 protocol over `stdin` / `stdout` with default [`HostServerConfig`].
pub fn serve_stdio_default() -> Result<(), FrameError> {
    let mut server = HostServer::new(HostServerConfig::default());
    serve_stdio(&mut server)
}

fn detach_vm_to_snapshot_data(mut vm: Vm<'_>, bytecode_hash: String) -> (BcModule, VmSnapshotData) {
    let module = std::mem::replace(&mut vm.module, empty_bc_module());
    let path_table = std::mem::replace(&mut vm.path_table, PathTable::all_vm(0));
    let caps = std::mem::replace(
        &mut vm.caps,
        CapTable {
            entries: Vec::new(),
            root_cx: CapId(0),
            calls_by_capability: BTreeMap::new(),
        },
    );
    let heap = std::mem::replace(&mut vm.heap, MeteredHeap::new(0));
    let frames = std::mem::take(&mut vm.frames);
    let const_vals = std::mem::take(&mut vm.const_vals);
    let pending_host_call = vm.pending_host_call.take();
    let stdout = std::mem::take(&mut vm.stdout);
    let stderr = std::mem::take(&mut vm.stderr);
    let fn_fuel_stats = std::mem::take(&mut vm.fn_fuel_stats);

    let data = VmSnapshotData {
        bytecode_hash,
        hasher_id: tine_std::collections::HASHER_ID.to_string(),
        path_table,
        limits: vm.limits.clone(),
        allow_exec: vm.allow_exec,
        fuel_used: vm.fuel_used,
        host_calls_used: vm.host_calls_used,
        output_bytes_used: vm.output_bytes_used,
        caps,
        heap,
        frames,
        const_vals,
        pending_host_call,
        stdout,
        stderr,
        fn_fuel_stats,
        finished: vm.finished,
    };
    (module, data)
}

fn dummy_snapshot_data() -> VmSnapshotData {
    VmSnapshotData {
        bytecode_hash: String::new(),
        hasher_id: tine_std::collections::HASHER_ID.to_string(),
        path_table: PathTable::all_vm(0),
        limits: VmLimits::default(),
        allow_exec: false,
        fuel_used: 0,
        host_calls_used: 0,
        output_bytes_used: 0,
        caps: CapTable {
            entries: Vec::new(),
            root_cx: CapId(0),
            calls_by_capability: BTreeMap::new(),
        },
        heap: MeteredHeap::new(0),
        frames: Vec::new(),
        const_vals: Vec::new(),
        pending_host_call: None,
        stdout: String::new(),
        stderr: String::new(),
        fn_fuel_stats: Vec::new(),
        finished: false,
    }
}

fn empty_bc_module() -> BcModule {
    BcModule {
        format_version: tine_bc::FORMAT_VERSION,
        entry_fn: None,
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        vtables: Vec::new(),
        functions: Vec::new(),
        consts: Vec::new(),
        strings: Vec::new(),
        bytes_pool: Vec::new(),
    }
}

fn parse_module_reply(
    header: &JsonValue,
    expected_name: &str,
) -> Result<Option<Option<ModuleEntry>>, String> {
    let reply: ModuleReplyMsg =
        serde_json::from_value(header.clone()).map_err(|e| format!("invalid module_reply: {e}"))?;
    if reply.name != expected_name {
        return Ok(None);
    }
    if let Some(err) = reply.error {
        return Err(err);
    }
    let found = reply.found.unwrap_or_else(|| reply.source.is_some());
    if !found {
        return Ok(Some(None));
    }
    let src = reply
        .source
        .ok_or_else(|| format!("module_reply for `{expected_name}` marked found without source"))?;
    let ver = reply.version.unwrap_or_else(|| "1".to_string());
    let entry = ModuleEntry::new(reply.name, ver, src);
    if let Some(expected_hash) = reply.blake3_hash
        && entry.blake3_hash != expected_hash
    {
        return Err(format!(
            "module_reply hash mismatch for `{expected_name}`: expected `{expected_hash}`, got `{}`",
            entry.blake3_hash
        ));
    }
    Ok(Some(Some(entry)))
}

fn parse_host_reply(msg: ResumeReplyMsg) -> Result<Result<TineJsonValue, TineError>, String> {
    if msg.ok {
        let jv = msg.value.unwrap_or(JsonValue::Null);
        Ok(Ok(TineJsonValue::from_serde_json(jv)))
    } else {
        let err = match msg.error {
            None | Some(JsonValue::Null) => TineError::Host("host call failed".into()),
            Some(JsonValue::String(s)) => TineError::Host(s),
            Some(JsonValue::Object(map)) => {
                if let (Some(var), Some(m)) = (
                    map.get("variant").and_then(|v| v.as_str()),
                    map.get("message").and_then(|v| v.as_str()),
                ) {
                    build_tine_error(var, m.to_string())
                } else if let Some(code) = map.get("code").and_then(|v| v.as_str()) {
                    let msg = map
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or(code)
                        .to_string();
                    TineError::from_grove_code(code, msg)
                } else if let Ok(te) = serde_json::from_value::<TineError>(JsonValue::Object(map.clone())) {
                    te
                } else {
                    let msg_str = map
                        .get("message")
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| JsonValue::Object(map).to_string());
                    TineError::Host(msg_str)
                }
            }
            Some(other) => TineError::Host(other.to_string()),
        };
        Ok(Err(err))
    }
}

fn build_tine_error(variant: &str, msg: String) -> TineError {
    match variant {
        "Io" => TineError::Io(msg),
        "PermissionDenied" => TineError::PermissionDenied(msg),
        "NotFound" => TineError::NotFound(msg),
        "InvalidInput" => TineError::InvalidInput(msg),
        "Json" => TineError::Json(msg),
        "Regex" => TineError::Regex(msg),
        "Csv" => TineError::Csv(msg),
        "Patch" => TineError::Patch(msg),
        "Host" => TineError::Host(msg),
        "Limit" => TineError::Limit(msg),
        "Conflict" => TineError::Conflict(msg),
        "Rejected" => TineError::Rejected(msg),
        "TooLarge" => TineError::TooLarge(msg),
        "Unavailable" => TineError::Unavailable(msg),
        "Other" => TineError::Other(msg),
        _ => TineError::Custom(msg),
    }
}

fn convert_diagnostics(out: &tine_check::CheckOutput) -> Vec<CheckDiagnostic> {
    out.diagnostics
        .iter()
        .map(|d| {
            let (start_lc, _) = out.source_map.span_lines(d.span);
            let snippet = line_or_span_snippet(&out.source_map, d.span, start_lc.line);
            CheckDiagnostic {
                code: d.code.clone(),
                message: d.message.clone(),
                line: start_lc.line,
                col: start_lc.col,
                snippet,
                help: d.help.clone(),
            }
        })
        .collect()
}

fn line_or_span_snippet(
    source_map: &tine_syntax::SourceMap,
    span: tine_syntax::Span,
    line: u32,
) -> String {
    let raw = source_map.snippet(span);
    if !raw.is_empty() && !raw.contains('\n') {
        return raw.to_string();
    }
    source_map.line_text(line).unwrap_or(raw).to_string()
}

fn attach_optional_id(header: &mut JsonValue, id: Option<JsonValue>) {
    if let Some(id_val) = id
        && let Some(obj) = header.as_object_mut()
    {
        obj.insert("id".to_string(), id_val);
    }
}

fn limit_kind_str(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Fuel => "fuel",
        LimitKind::Memory => "memory",
        LimitKind::RecursionDepth => "recursion_depth",
        LimitKind::Output => "output",
        LimitKind::HostCalls => "host_calls",
    }
}

fn limit_frame(sid: &str, kind: &str, fuel_used: u64, peak_memory_bytes: u64) -> RawFrame {
    RawFrame::json(serde_json::json!({
        "op": "limit",
        "session_id": sid,
        "kind": kind,
        "fuel_used": fuel_used,
        "peak_memory_bytes": peak_memory_bytes,
    }))
}

fn error_frame(sid: Option<&str>, kind: &str, message: impl Into<String>) -> RawFrame {
    let mut header = serde_json::json!({
        "op": "error",
        "kind": kind,
        "message": message.into(),
    });
    if let Some(s) = sid
        && let Some(obj) = header.as_object_mut()
    {
        obj.insert("session_id".to_string(), JsonValue::String(s.to_string()));
    }
    RawFrame::json(header)
}
