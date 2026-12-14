//! Appendix A.4 `eh-tine` protocol multiplexer (`check`, `start`, `resume`, `snapshot`,
//! `restore`, `stop`, `module_get`/`module_reply`) over §2.2 framed streams.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tine_bc::BcModule;
use tine_check::{CheckOptions, ModuleProvider, check_source_with_provider};
pub use tine_proto::{
    CapProfile, CheckDiagnostic, FsGrantConfig, GrantConfig, HostLimits, VcGrantConfig,
};
use tine_proto::protocol::DiagnosticSpan;
use tine_proto::{
    CheckReq, ModuleReplyMsg, OverlayCommitReq, ReadFrameOutcome, RestoreReq, SessionIdReq,
    StartReq,
};
use tine_std::error::TineError;
use tine_std::host::HostCallLog;
use tine_std::json::Value as TineJsonValue;
use tine_std::reply_schema::{
    ParsedHostReply, ReplyDecodeError, ReplyValidateOpts, validate_host_reply,
};
use tine_vm::{
    HeapObj, LimitKind, MeteredHeap, PendingHostCall, PendingHostCallKind, Value, Vm, VmError,
    VmLimits, VmOutcome,
};

use crate::frame::{FrameCodec, FrameError, FrameLimits, RawFrame};
use crate::local_caps::{LocalCaps, LocalCapsConfig, is_local_capability};
use crate::modules::{ModuleEntry, ModuleRegistry};
use crate::overlay::{
    FsBlobStore, MemoryBlobStore, OverlayBlobStore, OverlayFs, OverlayRestoreError,
    commit_manifest_to, validate_blake3_hash,
};

/// Default bounded LRU capacity for compiled [`BcModule`] entries.
pub const DEFAULT_BYTECODE_CACHE_CAPACITY: usize = 256;

/// Maximum UTF-8 byte length for error message fields emitted in `done.result.error` and `error` frames (`P12`).
pub const MAX_ERROR_MESSAGE_BYTES: usize = 64 * 1024;

fn default_bytecode_cache_capacity() -> usize {
    DEFAULT_BYTECODE_CACHE_CAPACITY
}

/// Configuration for [`HostServer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HostServerConfig {
    pub frame_limits: FrameLimits,
    /// Optional content-addressed directory (`FsBlobStore`) for spilled CoW overlay blobs.
    /// When `None`, an in-memory [`MemoryBlobStore`] is used.
    pub blob_store_dir: Option<PathBuf>,
    /// Opt-in §6 replay mode: store only `{"object_id": "blake3:..."}` in `replay_log` for
    /// `vc.read` replies that include a BLAKE3 `object_id`, saving raw bytes in `blob_store`.
    pub vc_replay_by_object_id: bool,
    /// Maximum number of compiled `BcModule` entries held in the bounded LRU bytecode cache.
    #[serde(default = "default_bytecode_cache_capacity")]
    pub bytecode_cache_capacity: usize,
    /// Worker thread pool size for [`HostServer::serve`] (`0` = auto `available_parallelism().clamp(2, 8)`).
    #[serde(default)]
    pub worker_threads: usize,
    /// Whether sessions record full `replay_log` entries by default (`false` for lean memory).
    #[serde(default)]
    pub default_record_replay_log: bool,
}

impl Default for HostServerConfig {
    fn default() -> Self {
        Self {
            frame_limits: FrameLimits::default(),
            blob_store_dir: None,
            vc_replay_by_object_id: false,
            bytecode_cache_capacity: DEFAULT_BYTECODE_CACHE_CAPACITY,
            worker_threads: 0,
            default_record_replay_log: false,
        }
    }
}

fn effective_worker_threads(configured: usize) -> usize {
    if configured > 0 {
        configured
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4)
    }
}

fn host_limits_to_vm_limits(limits: &HostLimits) -> VmLimits {
    VmLimits {
        max_fuel: limits.max_fuel,
        max_memory_bytes: limits.max_memory_bytes,
        max_recursion_depth: limits.max_recursion_depth,
        max_output_bytes: limits.max_output_bytes,
        default_max_host_calls: limits.default_max_host_calls,
        max_host_calls_per_cap: limits.max_host_calls_per_cap.clone(),
    }
}

// ── Bounded LRU Bytecode Cache (R5) ──────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SourceCacheKey {
    source_blake3: [u8; 32],
    profile: CapProfile,
    require_entrypoint: bool,
    modules_fingerprint: [u8; 32],
}

struct CachedBytecodeEntry {
    module: Arc<BcModule>,
    tick: u64,
    source_keys: Vec<SourceCacheKey>,
}

struct BytecodeCache {
    capacity: usize,
    hits: u64,
    misses: u64,
    tick: u64,
    by_hash: HashMap<String, CachedBytecodeEntry>,
    source_to_hash: HashMap<SourceCacheKey, String>,
    lru_ticks: BTreeMap<u64, String>,
}

impl BytecodeCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            hits: 0,
            misses: 0,
            tick: 0,
            by_hash: HashMap::new(),
            source_to_hash: HashMap::new(),
            lru_ticks: BTreeMap::new(),
        }
    }

    fn touch(&mut self, hash: &str) -> Option<Arc<BcModule>> {
        self.tick = self.tick.wrapping_add(1);
        let new_tick = self.tick;
        let entry = self.by_hash.get_mut(hash)?;
        let old_tick = entry.tick;
        entry.tick = new_tick;
        let mod_arc = Arc::clone(&entry.module);
        self.lru_ticks.remove(&old_tick);
        self.lru_ticks.insert(new_tick, hash.to_string());
        Some(mod_arc)
    }

    fn get_by_source(&mut self, key: &SourceCacheKey) -> Option<(String, Arc<BcModule>)> {
        if self.capacity == 0 {
            self.misses += 1;
            return None;
        }
        if let Some(hash) = self.source_to_hash.get(key).cloned()
            && let Some(mod_arc) = self.touch(&hash)
        {
            self.hits += 1;
            return Some((hash, mod_arc));
        }
        self.source_to_hash.remove(key);
        self.misses += 1;
        None
    }

    fn get_by_hash(&mut self, hash: &str) -> Option<Arc<BcModule>> {
        if self.capacity == 0 {
            self.misses += 1;
            return None;
        }
        if let Some(mod_arc) = self.touch(hash) {
            self.hits += 1;
            return Some(mod_arc);
        }
        self.misses += 1;
        None
    }

    fn insert(
        &mut self,
        source_key: Option<SourceCacheKey>,
        hash: String,
        module: Arc<BcModule>,
    ) -> Arc<BcModule> {
        if self.capacity == 0 {
            return module;
        }
        if self.by_hash.contains_key(&hash) {
            if let Some(sk) = source_key {
                self.source_to_hash.insert(sk.clone(), hash.clone());
                if let Some(entry) = self.by_hash.get_mut(&hash)
                    && !entry.source_keys.contains(&sk)
                {
                    entry.source_keys.push(sk);
                }
            }
            return self.touch(&hash).unwrap_or(module);
        }

        while self.by_hash.len() >= self.capacity {
            let Some((_, oldest_hash)) = self.lru_ticks.pop_first() else {
                break;
            };
            if let Some(evicted) = self.by_hash.remove(&oldest_hash) {
                for sk in evicted.source_keys {
                    if self.source_to_hash.get(&sk).is_some_and(|h| h == &oldest_hash) {
                        self.source_to_hash.remove(&sk);
                    }
                }
            }
        }

        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let mut source_keys = Vec::new();
        if let Some(sk) = source_key {
            self.source_to_hash.insert(sk.clone(), hash.clone());
            source_keys.push(sk);
        }
        self.lru_ticks.insert(tick, hash.clone());
        self.by_hash.insert(
            hash,
            CachedBytecodeEntry {
                module: Arc::clone(&module),
                tick,
                source_keys,
            },
        );
        module
    }
}

// ── Session State & Shared Server Context ────────────────────────────────

struct SessionState {
    vm: Vm,
    local_caps: LocalCaps,
    grant: GrantConfig,
    profile: CapProfile,
    deadline: Option<Instant>,
    pending_brain_req: Option<tine_std::host::HostRequest>,
    next_call_seq: u64,
    active_call_id: Option<String>,
    limit_exhausted: Option<LimitKind>,
}

#[derive(Clone, Copy)]
struct ServerCtx<'a> {
    config: &'a HostServerConfig,
    modules: &'a ModuleRegistry,
    blob_store: &'a Arc<dyn OverlayBlobStore>,
    bytecode_cache: &'a Mutex<BytecodeCache>,
}

/// Stateful Appendix A.4 protocol multiplexer managing concurrent Tine sessions.
pub struct HostServer {
    codec: FrameCodec,
    config: HostServerConfig,
    modules: ModuleRegistry,
    blob_store: Arc<dyn OverlayBlobStore>,
    bytecode_cache: Arc<Mutex<BytecodeCache>>,
    sessions: HashMap<String, SessionState>,
}

impl HostServer {
    /// Constructs a [`HostServer`] with the given configuration.
    pub fn try_new(config: HostServerConfig) -> Result<Self, String> {
        Ok(Self::new(config))
    }

    pub fn new(config: HostServerConfig) -> Self {
        Self::with_modules(config, ModuleRegistry::new())
    }

    pub fn with_modules(config: HostServerConfig, modules: ModuleRegistry) -> Self {
        let codec = FrameCodec::new(config.frame_limits);
        let blob_store: Arc<dyn OverlayBlobStore> = match &config.blob_store_dir {
            Some(dir) => Arc::new(FsBlobStore::new(dir.clone())),
            None => Arc::new(MemoryBlobStore::new()),
        };
        let cache_cap = config.bytecode_cache_capacity;
        Self {
            codec,
            config,
            modules,
            blob_store,
            bytecode_cache: Arc::new(Mutex::new(BytecodeCache::new(cache_cap))),
            sessions: HashMap::new(),
        }
    }

    pub fn codec(&self) -> &FrameCodec {
        &self.codec
    }

    pub fn modules(&self) -> &ModuleRegistry {
        &self.modules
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

    /// Returns `(hits, misses)` recorded by the bounded LRU bytecode cache.
    pub fn bytecode_cache_stats(&self) -> (u64, u64) {
        let cache = self.bytecode_cache.lock().expect("bytecode cache lock");
        (cache.hits, cache.misses)
    }

    /// Returns the number of [`BcModule`] entries currently held in the bytecode cache.
    pub fn cached_bytecode_count(&self) -> usize {
        self.bytecode_cache
            .lock()
            .expect("bytecode cache lock")
            .by_hash
            .len()
    }

    /// Returns the `Arc::strong_count` of the [`BcModule`] held by an idle session.
    pub fn session_bytecode_ref_count(&self, session_id: &str) -> Option<usize> {
        self.sessions
            .get(session_id)
            .map(|sess| Arc::strong_count(&sess.vm.module))
    }

    fn ctx(&self) -> ServerCtx<'_> {
        ServerCtx {
            config: &self.config,
            modules: &self.modules,
            blob_store: &self.blob_store,
            bytecode_cache: &self.bytecode_cache,
        }
    }

    /// Runs the §2.2 handshake and serves Appendix A.4 frames concurrently until clean EOF.
    ///
    /// Framing violations return `Err(FrameError)` immediately and preempt active VMs.
    pub fn serve<R: Read, W: Write + Send>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), FrameError> {
        self.codec.server_handshake(reader, writer)?;
        let codec = self.codec;
        let worker_count = effective_worker_threads(self.config.worker_threads);
        let ctx = ServerCtx {
            config: &self.config,
            modules: &self.modules,
            blob_store: &self.blob_store,
            bytecode_cache: &self.bytecode_cache,
        };

        enum SessionSlot {
            Idle(Box<SessionState>),
            Running { cancel: Arc<AtomicBool> },
        }

        enum WorkerJob {
            Check {
                frame: RawFrame,
            },
            OverlayCommit {
                frame: RawFrame,
            },
            Start {
                req: StartReq,
                payload: Vec<u8>,
                cancel: Arc<AtomicBool>,
            },
            Restore {
                req: RestoreReq,
                payload: Vec<u8>,
                cancel: Arc<AtomicBool>,
            },
            Resume {
                sid: String,
                sess: Box<SessionState>,
                call_id: Option<String>,
                id_hint: Option<JsonValue>,
                raw_reply: JsonValue,
                payload: Vec<u8>,
                cancel: Arc<AtomicBool>,
            },
            Snapshot {
                sid: String,
                sess: Box<SessionState>,
                cancel: Arc<AtomicBool>,
            },
        }

        struct WorkQueueState {
            jobs: VecDeque<WorkerJob>,
            closed: bool,
            aborted: bool,
        }

        type ModuleWaiterTx = mpsc::Sender<Result<Option<ModuleEntry>, String>>;
        struct PendingModuleGets {
            closed: bool,
            waiters: HashMap<String, Vec<ModuleWaiterTx>>,
        }

        struct ScopedStreamModuleProvider<'a> {
            modules: &'a ModuleRegistry,
            pending: &'a Mutex<PendingModuleGets>,
            out_tx: &'a mpsc::Sender<RawFrame>,
            session_id: Option<&'a str>,
        }

        impl<'a> ModuleProvider for ScopedStreamModuleProvider<'a> {
            fn load_module(&self, name: &str) -> Result<Option<String>, String> {
                if let Some(entry) = self.modules.get(name) {
                    return Ok(Some(entry.source));
                }

                let rx = {
                    let mut guard = self.pending.lock().expect("pending module gets lock");
                    if let Some(entry) = self.modules.get(name) {
                        return Ok(Some(entry.source));
                    }
                    if guard.closed {
                        return Err("stream closed while waiting for module_reply".to_string());
                    }
                    let (tx, rx) = mpsc::channel();
                    guard
                        .waiters
                        .entry(name.to_string())
                        .or_default()
                        .push(tx);
                    rx
                };

                let mut req_header = serde_json::json!({
                    "op": "module_get",
                    "name": name,
                });
                if let Some(sid) = self.session_id
                    && let Some(obj) = req_header.as_object_mut()
                {
                    obj.insert("session_id".to_string(), JsonValue::String(sid.to_string()));
                }
                if self.out_tx.send(RawFrame::json(req_header)).is_err() {
                    return Err("output stream closed while requesting module".to_string());
                }

                match rx.recv() {
                    Ok(Ok(Some(entry))) => {
                        if !entry.verify_hash() {
                            return Err(format!(
                                "module `{name}` failed blake3_hash verification"
                            ));
                        }
                        let src = entry.source.clone();
                        self.modules.register_entry(entry)?;
                        Ok(Some(src))
                    }
                    Ok(Ok(None)) => Ok(None),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err("stream closed while waiting for module_reply".to_string()),
                }
            }
        }

        let initial_slots: HashMap<String, SessionSlot> = self
            .sessions
            .drain()
            .map(|(k, v)| (k, SessionSlot::Idle(Box::new(v))))
            .collect();
        let active = Mutex::new(initial_slots);
        let queue_pair = (
            Mutex::new(WorkQueueState {
                jobs: VecDeque::new(),
                closed: false,
                aborted: false,
            }),
            Condvar::new(),
        );
        let pending_module_gets = Mutex::new(PendingModuleGets {
            closed: false,
            waiters: HashMap::new(),
        });

        let (out_tx, out_rx) = mpsc::channel::<RawFrame>();

        let reader_res: Result<(), FrameError> = std::thread::scope(|scope| {
            // Dedicated Writer thread: drains `out_rx` until all senders drop.
            let active_for_writer = &active;
            scope.spawn(move || {
                while let Ok(resp) = out_rx.recv() {
                    if let Err(err) = codec.write_frame(writer, &resp.header, &resp.payload) {
                        match err {
                            FrameError::Io(_) | FrameError::UnexpectedEof => {
                                // On abrupt pipe disconnect (e.g., BrokenPipe), preempt active VMs
                                // so workers don't spin without a consumer, then stop writing.
                                if let Ok(guard) = active_for_writer.lock() {
                                    for slot in guard.values() {
                                        if let SessionSlot::Running { cancel } = slot {
                                            cancel.store(true, Ordering::Release);
                                        }
                                    }
                                }
                                break;
                            }
                            other => {
                                // Per-session frame size/encoding failure (e.g. `FrameTooLarge`):
                                // `encode_frame` failed before writing any bytes, so the stream
                                // boundary stays intact for all healthy sibling sessions.
                                let sid = resp
                                    .header
                                    .get("session_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                let id = resp.header.get("id").cloned();
                                if resp.op() == Some("host_call")
                                    && let Some(ref sid_str) = sid
                                    && let Ok(mut guard) = active_for_writer.lock()
                                    && matches!(guard.get(sid_str), Some(SessionSlot::Idle(_)))
                                {
                                    guard.remove(sid_str);
                                }
                                let kind = match &other {
                                    FrameError::FrameTooLarge { .. } => "frame_too_large",
                                    _ => other.wire_kind(),
                                };
                                let mut fallback = error_frame(
                                    sid.as_deref(),
                                    kind,
                                    truncate_utf8_bytes(&other.to_string(), 1024),
                                );
                                attach_optional_id(&mut fallback.header, id);
                                if let Err(fb_err) =
                                    codec.write_frame(writer, &fallback.header, &fallback.payload)
                                {
                                    if matches!(
                                        fb_err,
                                        FrameError::Io(_) | FrameError::UnexpectedEof
                                    ) {
                                        if let Ok(guard) = active_for_writer.lock() {
                                            for slot in guard.values() {
                                                if let SessionSlot::Running { cancel } = slot {
                                                    cancel.store(true, Ordering::Release);
                                                }
                                            }
                                        }
                                        break;
                                    }
                                    let bare = serde_json::json!({
                                        "op": "error",
                                        "kind": kind,
                                        "message": "response frame exceeded frame limits",
                                    });
                                    if let Err(bare_err) = codec.write_frame(writer, &bare, &[]) {
                                        if matches!(
                                            bare_err,
                                            FrameError::Io(_) | FrameError::UnexpectedEof
                                        ) {
                                            if let Ok(guard) = active_for_writer.lock() {
                                                for slot in guard.values() {
                                                    if let SessionSlot::Running { cancel } = slot {
                                                        cancel.store(true, Ordering::Release);
                                                    }
                                                }
                                            }
                                            break;
                                        }
                                        eprintln!(
                                            "tine_host writer warning: failed encoding fallback error frame ({other}): {bare_err}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            });

            // Bounded Worker pool.
            for _ in 0..worker_count {
                let worker_out = out_tx.clone();
                let queue_ref = &queue_pair;
                let active_ref = &active;
                let pending_ref = &pending_module_gets;
                scope.spawn(move || {
                    let (q_lock, q_cvar) = queue_ref;
                    loop {
                        let job = {
                            let mut q = q_lock.lock().expect("work queue lock");
                            loop {
                                if q.aborted {
                                    return;
                                }
                                if let Some(job) = q.jobs.pop_front() {
                                    break job;
                                }
                                if q.closed {
                                    return;
                                }
                                q = q_cvar.wait(q).expect("work queue condvar");
                            }
                        };

                        match job {
                            WorkerJob::Check { frame } => {
                                let sid_hint = frame
                                    .header
                                    .get("session_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                let provider = ScopedStreamModuleProvider {
                                    modules: ctx.modules,
                                    pending: pending_ref,
                                    out_tx: &worker_out,
                                    session_id: sid_hint.as_deref(),
                                };
                                let resp = op_check_with_ctx(ctx, frame, &provider);
                                let _ = worker_out.send(resp);
                            }
                            WorkerJob::OverlayCommit { frame } => {
                                let resp = op_overlay_commit_with_ctx(ctx, frame);
                                let _ = worker_out.send(resp);
                            }
                            WorkerJob::Start {
                                req,
                                payload,
                                cancel,
                            } => {
                                let sid = req.session_id.clone();
                                if cancel.load(Ordering::Acquire) {
                                    let mut guard = active_ref.lock().expect("active lock");
                                    guard.remove(&sid);
                                    continue;
                                }
                                let provider = ScopedStreamModuleProvider {
                                    modules: ctx.modules,
                                    pending: pending_ref,
                                    out_tx: &worker_out,
                                    session_id: Some(&sid),
                                };
                                match build_start_session(ctx, req, payload, &provider) {
                                    Err(err_frame) => {
                                        active_ref.lock().expect("active lock").remove(&sid);
                                        if !cancel.load(Ordering::Acquire) {
                                            let _ = worker_out.send(err_frame);
                                        }
                                    }
                                    Ok(sess) => {
                                        let (sess_opt, frame_opt) = drive_session_loop(
                                            &sid,
                                            sess,
                                            None,
                                            Some(Arc::clone(&cancel)),
                                        );
                                        let mut guard = active_ref.lock().expect("active lock");
                                        if cancel.load(Ordering::Acquire) {
                                            guard.remove(&sid);
                                            drop(guard);
                                        } else if let Some(s) = sess_opt {
                                            guard.insert(sid, SessionSlot::Idle(Box::new(s)));
                                            drop(guard);
                                            if let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        } else {
                                            guard.remove(&sid);
                                            drop(guard);
                                            if let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        }
                                    }
                                }
                            }
                            WorkerJob::Restore {
                                req,
                                payload,
                                cancel,
                            } => {
                                let sid = req.session_id.clone();
                                if cancel.load(Ordering::Acquire) {
                                    active_ref.lock().expect("active lock").remove(&sid);
                                    continue;
                                }
                                let provider = ScopedStreamModuleProvider {
                                    modules: ctx.modules,
                                    pending: pending_ref,
                                    out_tx: &worker_out,
                                    session_id: Some(&sid),
                                };
                                match build_restore_session(ctx, req, payload, &provider) {
                                    Err(err_frame) => {
                                        active_ref.lock().expect("active lock").remove(&sid);
                                        if !cancel.load(Ordering::Acquire) {
                                            let _ = worker_out.send(err_frame);
                                        }
                                    }
                                    Ok(sess) => {
                                        let (sess_opt, frame_opt) = drive_session_loop(
                                            &sid,
                                            sess,
                                            None,
                                            Some(Arc::clone(&cancel)),
                                        );
                                        let mut guard = active_ref.lock().expect("active lock");
                                        if cancel.load(Ordering::Acquire) {
                                            guard.remove(&sid);
                                            drop(guard);
                                        } else if let Some(s) = sess_opt {
                                            guard.insert(sid, SessionSlot::Idle(Box::new(s)));
                                            drop(guard);
                                            if let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        } else {
                                            guard.remove(&sid);
                                            drop(guard);
                                            if let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        }
                                    }
                                }
                            }
                            WorkerJob::Resume {
                                sid,
                                mut sess,
                                call_id,
                                id_hint,
                                raw_reply,
                                payload,
                                cancel,
                            } => {
                                if cancel.load(Ordering::Acquire) {
                                    active_ref.lock().expect("active lock").remove(&sid);
                                    continue;
                                }
                                match resume_session_with_call_id(
                                    ctx,
                                    &sid,
                                    &mut sess,
                                    call_id.as_deref(),
                                    id_hint,
                                    &raw_reply,
                                    payload,
                                    Some(Arc::clone(&cancel)),
                                ) {
                                    ResumeOutcome::Evict(err_frame) => {
                                        // Evict failed `Resume` session immediately — never
                                        // re-insert into `SessionSlot::Idle` after failure.
                                        active_ref.lock().expect("active lock").remove(&sid);
                                        if !cancel.load(Ordering::Acquire) {
                                            let _ = worker_out.send(err_frame);
                                        }
                                    }
                                    ResumeOutcome::KeepIdle(err_frame) => {
                                        // Keep session intact and idle on call_id mismatch or limit_exhausted.
                                        let mut guard = active_ref.lock().expect("active lock");
                                        if cancel.load(Ordering::Acquire) {
                                            guard.remove(&sid);
                                            drop(guard);
                                        } else {
                                            guard.insert(sid, SessionSlot::Idle(sess));
                                            drop(guard);
                                            let _ = worker_out.send(err_frame);
                                        }
                                    }
                                    ResumeOutcome::Continue(initial_outcome) => {
                                        let (sess_opt, frame_opt) = drive_session_loop(
                                            &sid,
                                            *sess,
                                            Some(initial_outcome),
                                            Some(Arc::clone(&cancel)),
                                        );
                                        let mut guard = active_ref.lock().expect("active lock");
                                        if cancel.load(Ordering::Acquire) {
                                            guard.remove(&sid);
                                            drop(guard);
                                        } else if let Some(s) = sess_opt {
                                            guard.insert(sid, SessionSlot::Idle(Box::new(s)));
                                            drop(guard);
                                            if let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        } else {
                                            guard.remove(&sid);
                                            drop(guard);
                                            if let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        }
                                    }
                                }
                            }
                            WorkerJob::Snapshot { sid, sess, cancel } => {
                                if cancel.load(Ordering::Acquire) {
                                    active_ref.lock().expect("active lock").remove(&sid);
                                    continue;
                                }
                                let snap_frame = build_snapshot_frame(&sid, &sess);
                                let mut guard = active_ref.lock().expect("active lock");
                                if cancel.load(Ordering::Acquire) {
                                    guard.remove(&sid);
                                    drop(guard);
                                } else {
                                    guard.insert(sid, SessionSlot::Idle(sess));
                                    drop(guard);
                                    let _ = worker_out.send(snap_frame);
                                }
                            }
                        }
                    }
                });
            }

            // Reader loop on the `serve` caller thread.
            let enqueue = |job: WorkerJob| {
                let (q_lock, q_cvar) = &queue_pair;
                let mut q = q_lock.lock().expect("work queue lock");
                q.jobs.push_back(job);
                q_cvar.notify_one();
            };

            let res = loop {
                match codec.read_frame_partitioned(reader) {
                    Ok(ReadFrameOutcome::Eof) => {
                        // Clean EOF: no more module_reply frames can arrive; let queued
                        // non-blocked jobs finish, then flush writer.
                        let mut p = pending_module_gets
                            .lock()
                            .expect("pending module gets lock");
                        p.closed = true;
                        for (_, waiters) in p.waiters.drain() {
                            for tx in waiters {
                                let _ = tx.send(Err(
                                    "stream closed while waiting for module_reply".to_string(),
                                ));
                            }
                        }
                        drop(p);

                        let (q_lock, q_cvar) = &queue_pair;
                        let mut q = q_lock.lock().expect("work queue lock");
                        q.closed = true;
                        q_cvar.notify_all();
                        break Ok(());
                    }
                    Ok(ReadFrameOutcome::RecoverableError(rec)) => {
                        let mut hdr = rec.to_error_header();
                        bound_header_message(&mut hdr);
                        let _ = out_tx.send(RawFrame::json(hdr));
                        continue;
                    }
                    Err(e) => {
                        // Fatal framing/IO error: cancel all running sessions, abort queue,
                        // wake waiters, and send a best-effort final error frame.
                        if let Ok(guard) = active.lock() {
                            for slot in guard.values() {
                                if let SessionSlot::Running { cancel } = slot {
                                    cancel.store(true, Ordering::Release);
                                }
                            }
                        }
                        if let Ok(mut p) = pending_module_gets.lock() {
                            p.closed = true;
                            for (_, waiters) in p.waiters.drain() {
                                for tx in waiters {
                                    let _ = tx.send(Err(e.to_string()));
                                }
                            }
                        }
                        let (q_lock, q_cvar) = &queue_pair;
                        let mut q = q_lock.lock().expect("work queue lock");
                        q.aborted = true;
                        q.closed = true;
                        q.jobs.clear();
                        q_cvar.notify_all();
                        drop(q);

                        if !is_eof_or_broken_pipe(&e) {
                            let _ = out_tx.send(error_frame(None, e.wire_kind(), e.to_string()));
                        }
                        break Err(e);
                    }
                    Ok(ReadFrameOutcome::Frame(frame)) => {
                        let sid_hint = frame
                            .header
                            .get("session_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                        let id_hint = frame.header.get("id").cloned();
                        let Some(op) = frame.op().map(str::to_owned) else {
                            let _ = out_tx.send(error_frame_with_id(
                                sid_hint.as_deref(),
                                id_hint,
                                "invalid_request",
                                "missing string `op` field in frame header",
                            ));
                            continue;
                        };
                        match op.as_str() {
                            "ping" => {
                                let _ = out_tx.send(pong_frame(&codec, id_hint));
                            }
                            "stop" | "stop_session" => {
                                if let Some(sid) = sid_hint.as_deref() {
                                    let mut guard = active.lock().expect("active lock");
                                    match guard.get(sid) {
                                        Some(SessionSlot::Idle(_)) => {
                                            guard.remove(sid);
                                        }
                                        Some(SessionSlot::Running { cancel }) => {
                                            cancel.store(true, Ordering::Release);
                                        }
                                        None => {}
                                    }
                                }
                            }
                            "module_reply" => {
                                let reply: ModuleReplyMsg =
                                    match serde_json::from_value(frame.header) {
                                        Ok(r) => r,
                                        Err(e) => {
                                            let _ = out_tx.send(error_frame_with_id(
                                                sid_hint.as_deref(),
                                                id_hint,
                                                "invalid_request",
                                                format!("invalid module_reply: {e}"),
                                            ));
                                            continue;
                                        }
                                    };
                                let mod_name = reply.name.clone();
                                let resolved: Result<Option<ModuleEntry>, String> =
                                    if let Some(err) = reply.error {
                                        Err(err)
                                    } else {
                                        let found =
                                            reply.found.unwrap_or_else(|| reply.source.is_some());
                                        if !found {
                                            Ok(None)
                                        } else if let Some(src) = reply.source {
                                            let ver = reply
                                                .version
                                                .unwrap_or_else(|| "1".to_string());
                                            match self.modules.register_checked(
                                                reply.name,
                                                ver,
                                                src,
                                                reply.blake3_hash.as_deref(),
                                            ) {
                                                Ok(entry) => Ok(Some(entry)),
                                                Err(e) => Err(e),
                                            }
                                        } else {
                                            Err(format!(
                                                "module_reply for `{mod_name}` marked found without source"
                                            ))
                                        }
                                    };

                                let waiters = {
                                    let mut p = pending_module_gets
                                        .lock()
                                        .expect("pending module gets lock");
                                    p.waiters.remove(&mod_name).unwrap_or_default()
                                };
                                if let Err(ref e) = resolved
                                    && waiters.is_empty()
                                {
                                    let _ = out_tx.send(error_frame_with_id(
                                        sid_hint.as_deref(),
                                        id_hint,
                                        "invalid_request",
                                        e.clone(),
                                    ));
                                }
                                for tx in waiters {
                                    let _ = tx.send(resolved.clone());
                                }
                            }
                            "check" => {
                                enqueue(WorkerJob::Check { frame });
                            }
                            "overlay_commit" => {
                                enqueue(WorkerJob::OverlayCommit { frame });
                            }
                            "start" | "start_session" => {
                                let req: StartReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame_with_id(
                                            sid_hint.as_deref(),
                                            id_hint,
                                            "invalid_request",
                                            format!("invalid start request: {e}"),
                                        ));
                                        continue;
                                    }
                                };
                                let cancel = Arc::new(AtomicBool::new(false));
                                {
                                    let mut guard = active.lock().expect("active lock");
                                    if guard.contains_key(&req.session_id) {
                                        let sid = req.session_id;
                                        drop(guard);
                                        let _ = out_tx.send(error_frame_with_id(
                                            Some(&sid),
                                            id_hint,
                                            "session_exists",
                                            format!("session `{sid}` is already active"),
                                        ));
                                        continue;
                                    }
                                    guard.insert(
                                        req.session_id.clone(),
                                        SessionSlot::Running {
                                            cancel: Arc::clone(&cancel),
                                        },
                                    );
                                }
                                enqueue(WorkerJob::Start {
                                    req,
                                    payload: frame.payload,
                                    cancel,
                                });
                            }
                            "restore" => {
                                let req: RestoreReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame_with_id(
                                            sid_hint.as_deref(),
                                            id_hint,
                                            "invalid_request",
                                            format!("invalid restore request: {e}"),
                                        ));
                                        continue;
                                    }
                                };
                                let cancel = Arc::new(AtomicBool::new(false));
                                {
                                    let mut guard = active.lock().expect("active lock");
                                    if guard.contains_key(&req.session_id) {
                                        let sid = req.session_id;
                                        drop(guard);
                                        let _ = out_tx.send(error_frame_with_id(
                                            Some(&sid),
                                            id_hint,
                                            "session_exists",
                                            format!("session `{sid}` is already active"),
                                        ));
                                        continue;
                                    }
                                    guard.insert(
                                        req.session_id.clone(),
                                        SessionSlot::Running {
                                            cancel: Arc::clone(&cancel),
                                        },
                                    );
                                }
                                enqueue(WorkerJob::Restore {
                                    req,
                                    payload: frame.payload,
                                    cancel,
                                });
                            }
                            "resume" => {
                                let (sid, call_id, id_hint_res, raw_reply) =
                                    match parse_resume_header(frame.header) {
                                        Ok(parsed) => parsed,
                                        Err(err_frame) => {
                                            let _ = out_tx.send(err_frame);
                                            continue;
                                        }
                                    };
                                let cancel = Arc::new(AtomicBool::new(false));
                                let taken_sess = {
                                    let mut guard = active.lock().expect("active lock");
                                    match guard.get(&sid) {
                                        None => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame_with_id(
                                                Some(&sid),
                                                id_hint_res,
                                                "session_not_found",
                                                format!(
                                                    "session `{sid}` not found or already terminated"
                                                ),
                                            ));
                                            continue;
                                        }
                                        Some(SessionSlot::Running { .. }) => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame_with_id(
                                                Some(&sid),
                                                id_hint_res,
                                                "session_busy",
                                                format!("session `{sid}` is currently running"),
                                            ));
                                            continue;
                                        }
                                        Some(SessionSlot::Idle(_)) => {
                                            let Some(SessionSlot::Idle(s)) = guard.insert(
                                                sid.clone(),
                                                SessionSlot::Running {
                                                    cancel: Arc::clone(&cancel),
                                                },
                                            ) else {
                                                unreachable!();
                                            };
                                            s
                                        }
                                    }
                                };
                                enqueue(WorkerJob::Resume {
                                    sid,
                                    sess: taken_sess,
                                    call_id,
                                    id_hint: id_hint_res,
                                    raw_reply,
                                    payload: frame.payload,
                                    cancel,
                                });
                            }
                            "snapshot" => {
                                let req: SessionIdReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame_with_id(
                                            sid_hint.as_deref(),
                                            id_hint,
                                            "invalid_request",
                                            format!("invalid snapshot request: {e}"),
                                        ));
                                        continue;
                                    }
                                };
                                let sid = req.session_id;
                                let cancel = Arc::new(AtomicBool::new(false));
                                let taken_sess = {
                                    let mut guard = active.lock().expect("active lock");
                                    match guard.get(&sid) {
                                        None => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame_with_id(
                                                Some(&sid),
                                                id_hint,
                                                "session_not_found",
                                                format!(
                                                    "session `{sid}` not found or already terminated"
                                                ),
                                            ));
                                            continue;
                                        }
                                        Some(SessionSlot::Running { .. }) => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame_with_id(
                                                Some(&sid),
                                                id_hint,
                                                "session_busy",
                                                format!("session `{sid}` is currently running"),
                                            ));
                                            continue;
                                        }
                                        Some(SessionSlot::Idle(_)) => {
                                            let Some(SessionSlot::Idle(s)) = guard.insert(
                                                sid.clone(),
                                                SessionSlot::Running {
                                                    cancel: Arc::clone(&cancel),
                                                },
                                            ) else {
                                                unreachable!();
                                            };
                                            s
                                        }
                                    }
                                };
                                enqueue(WorkerJob::Snapshot {
                                    sid,
                                    sess: taken_sess,
                                    cancel,
                                });
                            }
                            other => {
                                let _ = out_tx.send(error_frame_with_id(
                                    sid_hint.as_deref(),
                                    id_hint,
                                    "invalid_request",
                                    format!("unknown op `{other}`"),
                                ));
                            }
                        }
                    }
                }
            };

            drop(out_tx);
            res
        });

        // Reclaim any remaining idle sessions into `self.sessions`.
        if let Ok(mut guard) = active.into_inner() {
            for (k, slot) in guard.drain() {
                if let SessionSlot::Idle(sess) = slot {
                    self.sessions.insert(k, *sess);
                }
            }
        }

        reader_res
    }

    /// Dispatches a single frame without a stream (using local/registered [`ModuleRegistry`]).
    pub fn handle_frame(&mut self, frame: &RawFrame) -> Vec<RawFrame> {
        let registry = self.modules.clone();
        self.dispatch_frame_owned(frame.clone(), &registry)
    }

    fn dispatch_frame_owned(
        &mut self,
        frame: RawFrame,
        provider: &dyn ModuleProvider,
    ) -> Vec<RawFrame> {
        let Some(op) = frame.op() else {
            return vec![error_frame(
                None,
                "invalid_request",
                "missing string `op` field in frame header",
            )];
        };

        match op {
            "ping" => vec![pong_frame(&self.codec, frame.header.get("id").cloned())],
            "check" => vec![op_check_with_ctx(self.ctx(), frame, provider)],
            "start" | "start_session" => vec![self.op_start(frame, provider)],
            "resume" => vec![self.op_resume(frame)],
            "snapshot" => vec![self.op_snapshot(frame)],
            "restore" => vec![self.op_restore(frame, provider)],
            "stop" | "stop_session" => {
                if let Some(sid) = frame.header.get("session_id").and_then(|v| v.as_str()) {
                    self.sessions.remove(sid);
                }
                Vec::new()
            }
            "overlay_commit" => vec![op_overlay_commit_with_ctx(self.ctx(), frame)],
            "module_reply" => match serde_json::from_value::<ModuleReplyMsg>(frame.header) {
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

    fn op_start(&mut self, frame: RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: StartReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame(
                    sid_hint.as_deref(),
                    "invalid_request",
                    format!("invalid start request: {e}"),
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

        let ctx = self.ctx();
        let sess = match build_start_session(ctx, req, frame.payload, provider) {
            Ok(s) => s,
            Err(err_frame) => return err_frame,
        };
        let (sess_opt, resp_opt) = drive_session_loop(&sid, sess, None, None);
        match resp_opt {
            Some(resp) => {
                if let Some(s) = sess_opt {
                    self.sessions.insert(sid, s);
                }
                resp
            }
            None => error_frame(Some(&sid), "cancelled", "session cancelled"),
        }
    }

    fn op_resume(&mut self, frame: RawFrame) -> RawFrame {
        let (sid, call_id, id_hint, raw_reply) = match parse_resume_header(frame.header) {
            Ok(parsed) => parsed,
            Err(err_frame) => return err_frame,
        };

        let Some(mut sess) = self.sessions.remove(&sid) else {
            return error_frame_with_id(
                Some(&sid),
                id_hint,
                "session_not_found",
                format!("session `{sid}` not found or already terminated"),
            );
        };

        let ctx = self.ctx();
        match resume_session_with_call_id(
            ctx,
            &sid,
            &mut sess,
            call_id.as_deref(),
            id_hint,
            &raw_reply,
            frame.payload,
            None,
        ) {
            // Do NOT re-insert `sess` into `self.sessions` on fatal resume error (evict zombie session).
            ResumeOutcome::Evict(err_frame) => err_frame,
            ResumeOutcome::KeepIdle(err_frame) => {
                self.sessions.insert(sid, sess);
                err_frame
            }
            ResumeOutcome::Continue(initial_outcome) => {
                let (sess_opt, resp_opt) =
                    drive_session_loop(&sid, sess, Some(initial_outcome), None);
                match resp_opt {
                    Some(resp) => {
                        if let Some(s) = sess_opt {
                            self.sessions.insert(sid, s);
                        }
                        resp
                    }
                    None => error_frame(Some(&sid), "cancelled", "session cancelled"),
                }
            }
        }
    }

    fn op_snapshot(&mut self, frame: RawFrame) -> RawFrame {
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: SessionIdReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame(
                    sid_hint.as_deref(),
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
        build_snapshot_frame(sid, sess)
    }

    fn op_restore(&mut self, frame: RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: RestoreReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame(
                    sid_hint.as_deref(),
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

        let ctx = self.ctx();
        let sess = match build_restore_session(ctx, req, frame.payload, provider) {
            Ok(s) => s,
            Err(err_frame) => return err_frame,
        };
        let (sess_opt, resp_opt) = drive_session_loop(&sid, sess, None, None);
        match resp_opt {
            Some(resp) => {
                if let Some(s) = sess_opt {
                    self.sessions.insert(sid, s);
                }
                resp
            }
            None => error_frame(Some(&sid), "cancelled", "session cancelled"),
        }
    }
}

// ── Shared Stateless Handlers (used by both `handle_frame` and `serve`) ──

fn op_check_with_ctx(
    ctx: ServerCtx<'_>,
    frame: RawFrame,
    provider: &dyn ModuleProvider,
) -> RawFrame {
    let id_hint = frame.header.get("id").cloned();
    let req: CheckReq = match serde_json::from_value(frame.header) {
        Ok(r) => r,
        Err(e) => {
            return error_frame_with_id(
                None,
                id_hint,
                "invalid_request",
                format!("invalid check request: {e}"),
            );
        }
    };

    let profile = req.profile.unwrap_or_default();
    let source_blake3 = *blake3::hash(req.source.as_bytes()).as_bytes();
    let pre_fp = ctx.modules.fingerprint();
    let key = SourceCacheKey {
        source_blake3,
        profile,
        require_entrypoint: req.require_entrypoint,
        modules_fingerprint: pre_fp,
    };

    if let Some((hash, _)) = ctx
        .bytecode_cache
        .lock()
        .expect("bytecode cache lock")
        .get_by_source(&key)
    {
        let mut header = serde_json::json!({
            "op": "checked",
            "ok": true,
            "errors": [],
            "bytecode_hash": hash,
        });
        attach_optional_id(&mut header, req.id);
        return RawFrame::json(header);
    }

    let opts = CheckOptions {
        require_entrypoint: req.require_entrypoint,
        profile,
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
            let post_fp = ctx.modules.fingerprint();
            let post_key = SourceCacheKey {
                source_blake3,
                profile,
                require_entrypoint: req.require_entrypoint,
                modules_fingerprint: post_fp,
            };
            ctx.bytecode_cache
                .lock()
                .expect("bytecode cache lock")
                .insert(Some(post_key), hash.clone(), Arc::new(bc));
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
            let errors = vec![make_check_diagnostic(
                &out.source_map,
                e.span,
                "T9000".to_string(),
                e.message,
                None,
            )];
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

fn op_overlay_commit_with_ctx(ctx: ServerCtx<'_>, frame: RawFrame) -> RawFrame {
    let req: OverlayCommitReq = match serde_json::from_value(frame.header) {
        Ok(r) => r,
        Err(e) => {
            return error_frame(
                None,
                "invalid_request",
                format!("invalid overlay_commit request: {e}"),
            );
        }
    };
    match commit_manifest_to(ctx.blob_store.as_ref(), &req.manifest, &req.target_dir) {
        Ok(stats) => RawFrame::json(serde_json::json!({
            "op": "overlay_committed",
            "files_written": stats.files_written,
            "dirs_created": stats.dirs_created,
            "files_removed": stats.files_removed,
        })),
        Err(e) => error_frame(None, "overlay_commit_error", e.to_string()),
    }
}

fn compile_source_with_profile(
    source: &str,
    require_entrypoint: bool,
    profile: CapProfile,
    provider: &dyn ModuleProvider,
) -> Result<BcModule, (String, Option<Vec<CheckDiagnostic>>)> {
    let out = check_source_with_provider(
        source,
        provider,
        CheckOptions {
            require_entrypoint,
            profile,
        },
    );
    if out.has_errors() {
        let errs = convert_diagnostics(&out);
        let msg = out.render("main.rs");
        return Err((msg, Some(errs)));
    }
    tine_bc::compile_program(&out.program).map_err(|e| (e.to_string(), None))
}

fn compile_error_frame(sid: &str, msg: String, errors: Option<Vec<CheckDiagnostic>>) -> RawFrame {
    let mut h = serde_json::json!({
        "op": "error",
        "session_id": sid,
        "kind": "compile",
        "message": truncate_utf8_bytes(&msg, MAX_ERROR_MESSAGE_BYTES),
    });
    if let Some(errs) = errors
        && let Some(obj) = h.as_object_mut()
    {
        obj.insert(
            "errors".to_string(),
            serde_json::to_value(errs).unwrap_or(JsonValue::Null),
        );
    }
    RawFrame::json(h)
}

#[allow(clippy::too_many_arguments)]
fn resolve_source_or_hash(
    ctx: ServerCtx<'_>,
    sid: &str,
    source: Option<&str>,
    bytecode_hash: Option<&str>,
    profile: CapProfile,
    require_entrypoint: bool,
    provider: &dyn ModuleProvider,
    mismatch_kind: &str,
) -> Result<(String, Arc<BcModule>), RawFrame> {
    if let Some(hash) = bytecode_hash {
        if let Some(bc_arc) = ctx
            .bytecode_cache
            .lock()
            .expect("bytecode cache lock")
            .get_by_hash(hash)
        {
            return Ok((hash.to_string(), bc_arc));
        }
        if let Some(src) = source {
            let bc = compile_source_with_profile(src, require_entrypoint, profile, provider)
                .map_err(|(msg, errs)| compile_error_frame(sid, msg, errs))?;
            let actual_hash = bc.blake3_hash();
            if actual_hash != hash {
                return Err(error_frame(
                    Some(sid),
                    mismatch_kind,
                    format!(
                        "bytecode hash mismatch: expected `{hash}`, source compiled to `{actual_hash}`"
                    ),
                ));
            }
            let source_blake3 = *blake3::hash(src.as_bytes()).as_bytes();
            let post_fp = ctx.modules.fingerprint();
            let key = SourceCacheKey {
                source_blake3,
                profile,
                require_entrypoint,
                modules_fingerprint: post_fp,
            };
            let bc_arc = ctx
                .bytecode_cache
                .lock()
                .expect("bytecode cache lock")
                .insert(Some(key), actual_hash.clone(), Arc::new(bc));
            return Ok((actual_hash, bc_arc));
        }
        return Err(error_frame(
            Some(sid),
            "bytecode_not_cached",
            format!("bytecode `{hash}` is not cached and no source was provided"),
        ));
    }

    if let Some(src) = source {
        let source_blake3 = *blake3::hash(src.as_bytes()).as_bytes();
        let pre_fp = ctx.modules.fingerprint();
        let key = SourceCacheKey {
            source_blake3,
            profile,
            require_entrypoint,
            modules_fingerprint: pre_fp,
        };
        if let Some(hit) = ctx
            .bytecode_cache
            .lock()
            .expect("bytecode cache lock")
            .get_by_source(&key)
        {
            return Ok(hit);
        }
        let bc = compile_source_with_profile(src, require_entrypoint, profile, provider)
            .map_err(|(msg, errs)| compile_error_frame(sid, msg, errs))?;
        let hash = bc.blake3_hash();
        let post_fp = ctx.modules.fingerprint();
        let post_key = SourceCacheKey {
            source_blake3,
            profile,
            require_entrypoint,
            modules_fingerprint: post_fp,
        };
        let bc_arc = ctx
            .bytecode_cache
            .lock()
            .expect("bytecode cache lock")
            .insert(Some(post_key), hash.clone(), Arc::new(bc));
        return Ok((hash, bc_arc));
    }

    Err(error_frame(
        Some(sid),
        "invalid_request",
        "request requires `source`, `bytecode_hash`, or bytecode payload",
    ))
}

fn build_start_session(
    ctx: ServerCtx<'_>,
    req: StartReq,
    payload: Vec<u8>,
    provider: &dyn ModuleProvider,
) -> Result<SessionState, RawFrame> {
    let sid = req.session_id;
    let profile = req.grant.effective_profile();

    let (bytecode_hash, bc_module) = if req.bytecode_in_payload {
        if payload.is_empty() {
            return Err(error_frame(
                Some(&sid),
                "invalid_request",
                "bytecode_in_payload is true but frame payload is empty",
            ));
        }
        let bc = BcModule::decode(&payload).map_err(|e| {
            error_frame(
                Some(&sid),
                "invalid_request",
                format!("invalid bytecode payload: {e}"),
            )
        })?;
        let actual_hash = bc.blake3_hash();
        if let Some(ref exp) = req.bytecode_hash
            && *exp != actual_hash
        {
            return Err(error_frame(
                Some(&sid),
                "invalid_request",
                format!(
                    "bytecode_hash mismatch: expected `{exp}`, payload decoded to `{actual_hash}`"
                ),
            ));
        }
        let bc_arc = ctx
            .bytecode_cache
            .lock()
            .expect("bytecode cache lock")
            .insert(None, actual_hash.clone(), Arc::new(bc));
        (actual_hash, bc_arc)
    } else {
        resolve_source_or_hash(
            ctx,
            &sid,
            req.source.as_deref(),
            req.bytecode_hash.as_deref(),
            profile,
            req.require_entrypoint,
            provider,
            "invalid_request",
        )?
    };

    let record_replay_log = req
        .record_replay_log
        .unwrap_or(ctx.config.default_record_replay_log || ctx.config.vc_replay_by_object_id);

    let mut local_caps = LocalCaps::new(LocalCapsConfig {
        repo_root: req.grant.repo_dir.clone(),
        work_root: req.grant.work_dir.clone(),
        clock_seed: req.clock_seed,
        rand_seed: req.rand_seed,
        allow_clock: req.grant.allow_clock,
        allow_rand: req.grant.allow_rand,
        record_replay_log,
    })
    .and_then(|caps| caps.with_fs_grant(req.grant.fs.clone()))
    .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?;

    if let Some(ref ov_cfg) = req.grant.work_overlay {
        let Some(base_dir) = ov_cfg
            .base_dir
            .clone()
            .or_else(|| req.grant.work_dir.clone())
            .or_else(|| req.grant.repo_dir.clone())
        else {
            return Err(error_frame(
                Some(&sid),
                "grant_error",
                "work_overlay requires base_dir, work_dir, or repo_dir",
            ));
        };
        let overlay = OverlayFs::new(
            &base_dir,
            ctx.blob_store.clone(),
            ov_cfg.max_bytes,
            ov_cfg.max_entries,
            ov_cfg.verify_base_hash,
        )
        .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?;
        local_caps = local_caps.with_work_overlay(overlay);
    }

    let vm_limits = host_limits_to_vm_limits(&req.limits);

    let mut vm = Vm::new_with_profile(
        Arc::clone(&bc_module),
        profile,
        req.grant.allow_exec,
        vm_limits,
    )
    .map_err(|e| error_frame(Some(&sid), "vm_error", e.to_string()))?;
    vm.set_binary_vc_payload(true);

    let deadline = req
        .limits
        .max_time_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    let _ = bytecode_hash;
    Ok(SessionState {
        vm,
        local_caps,
        grant: req.grant,
        profile,
        deadline,
        pending_brain_req: None,
        next_call_seq: 0,
        active_call_id: None,
        limit_exhausted: None,
    })
}

fn build_restore_session(
    ctx: ServerCtx<'_>,
    req: RestoreReq,
    payload: Vec<u8>,
    provider: &dyn ModuleProvider,
) -> Result<SessionState, RawFrame> {
    let sid = req.session_id;
    let profile = req.grant.effective_profile();

    let (actual_hash, bc_module, snap_slice): (String, Arc<BcModule>, &[u8]) =
        if let Some(bc_len) = req.bytecode_len {
            if bc_len == 0 || bc_len > payload.len() {
                return Err(error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    "restore bytecode_len out of payload bounds",
                ));
            }
            let bc_slice = &payload[..bc_len];
            let rest = &payload[bc_len..];
            if rest.is_empty() {
                return Err(error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    "restore frame missing snapshot RawPayload bytes",
                ));
            }
            let bc = BcModule::decode(bc_slice).map_err(|e| {
                error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    format!("invalid bytecode in restore payload: {e}"),
                )
            })?;
            let hash = bc.blake3_hash();
            if let Some(ref exp) = req.bytecode_hash
                && *exp != hash
            {
                return Err(error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    format!(
                        "bytecode hash mismatch: expected `{exp}`, payload decoded to `{hash}`"
                    ),
                ));
            }
            let bc_arc = ctx
                .bytecode_cache
                .lock()
                .expect("bytecode cache lock")
                .insert(None, hash.clone(), Arc::new(bc));
            (hash, bc_arc, rest)
        } else {
            if payload.is_empty() {
                return Err(error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    "restore frame missing snapshot RawPayload bytes",
                ));
            }
            let (hash, bc_arc) = resolve_source_or_hash(
                ctx,
                &sid,
                req.source.as_deref(),
                req.bytecode_hash.as_deref(),
                profile,
                req.require_entrypoint,
                provider,
                "snapshot_mismatch",
            )?;
            (hash, bc_arc, payload.as_slice())
        };

    let meta = tine_snap::inspect(snap_slice).map_err(|e| {
        error_frame(
            Some(&sid),
            "snapshot_mismatch",
            format!("invalid snapshot header/checksum: {e}"),
        )
    })?;
    if meta.bytecode_hash != actual_hash {
        return Err(error_frame(
            Some(&sid),
            "snapshot_mismatch",
            format!(
                "bytecode hash mismatch: snapshot has `{}`, source compiled to `{actual_hash}`",
                meta.bytecode_hash
            ),
        ));
    }

    let migrated;
    let snap_bytes: &[u8] = if req.allow_migrate {
        migrated = tine_snap::migrate_to_latest(snap_slice, bc_module.functions.len()).map_err(
            |e| {
                error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    format!("snapshot migration failed: {e}"),
                )
            },
        )?;
        &migrated
    } else {
        snap_slice
    };

    let mut vm: Vm =
        tine_snap::restore_vm(snap_bytes, Arc::clone(&bc_module)).map_err(|e| {
            error_frame(
                Some(&sid),
                "snapshot_mismatch",
                format!("snapshot restore rejected: {e}"),
            )
        })?;
    vm.set_binary_vc_payload(true);
    let restored_vm_limits = host_limits_to_vm_limits(&req.limits);
    let limit_res = if vm.finished {
        vm.resume_after_limit(restored_vm_limits)
    } else {
        vm.apply_restored_limits(restored_vm_limits)
    };
    limit_res.map_err(|e| {
        error_frame(
            Some(&sid),
            "snapshot_mismatch",
            format!("snapshot restore rejected: {e}"),
        )
    })?;

    let clock_ms = req.clock_ms.unwrap_or(req.clock_seed);
    let rng_state = req
        .rng_state
        .as_ref()
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(req.rand_seed);

    let has_explicit_replay_log = matches!(req.replay_log, Some(ref v) if !v.is_null());
    let restored_log: HostCallLog = match req.replay_log {
        Some(JsonValue::Null) | None => HostCallLog::default(),
        Some(val) => serde_json::from_value(val).map_err(|e| {
            error_frame(
                Some(&sid),
                "invalid_request",
                format!("invalid replay_log in restore: {e}"),
            )
        })?,
    };
    let record_replay_log = req.record_replay_log.unwrap_or(
        ctx.config.default_record_replay_log
            || ctx.config.vc_replay_by_object_id
            || has_explicit_replay_log,
    );

    let mut local_caps = LocalCaps::from_restored_with_recording(
        req.grant.repo_dir.clone(),
        req.grant.work_dir.clone(),
        clock_ms,
        rng_state,
        req.grant.allow_clock,
        req.grant.allow_rand,
        restored_log,
        record_replay_log,
    )
    .and_then(|caps| caps.with_fs_grant(req.grant.fs.clone()))
    .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?;

    if req.work_overlay.is_some() || req.grant.work_overlay.is_some() {
        let ov_cfg = req.grant.work_overlay.clone().unwrap_or_default();
        let Some(base_dir) = ov_cfg
            .base_dir
            .clone()
            .or_else(|| req.grant.work_dir.clone())
            .or_else(|| req.grant.repo_dir.clone())
        else {
            return Err(error_frame(
                Some(&sid),
                "grant_error",
                "work_overlay requires base_dir, work_dir, or repo_dir",
            ));
        };
        let overlay = if let Some(manifest) = req.work_overlay {
            OverlayFs::from_manifest(
                &base_dir,
                ctx.blob_store.clone(),
                manifest,
                ov_cfg.max_bytes,
                ov_cfg.max_entries,
                ov_cfg.verify_base_hash,
            )
            .map_err(|e| {
                let kind = match e {
                    OverlayRestoreError::BaseDrift { .. } => "overlay_base_drift",
                    OverlayRestoreError::BlobMissing { .. } => "overlay_blob_missing",
                    OverlayRestoreError::LimitExceeded(_) => "overlay_limit_exceeded",
                    OverlayRestoreError::InvalidManifest(_) | OverlayRestoreError::Io(_) => {
                        "overlay_error"
                    }
                };
                error_frame(Some(&sid), kind, e.to_string())
            })?
        } else {
            OverlayFs::new(
                &base_dir,
                ctx.blob_store.clone(),
                ov_cfg.max_bytes,
                ov_cfg.max_entries,
                ov_cfg.verify_base_hash,
            )
            .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?
        };
        local_caps = local_caps.with_work_overlay(overlay);
    }

    let deadline = req
        .limits
        .max_time_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    Ok(SessionState {
        vm,
        local_caps,
        grant: req.grant,
        profile,
        deadline,
        pending_brain_req: None,
        next_call_seq: 0,
        active_call_id: None,
        limit_exhausted: None,
    })
}

fn pending_reply_validate_opts(pending: &PendingHostCall) -> ReplyValidateOpts {
    let mut kind = &pending.kind;
    while let PendingHostCallKind::JoinCapReply { inner, .. } = kind {
        kind = inner;
    }
    match kind {
        PendingHostCallKind::AgentsJoinAll { count } => ReplyValidateOpts {
            expected_count: Some(*count),
            ..ReplyValidateOpts::default()
        },
        PendingHostCallKind::AgentsJoinAny { remaining_handles } => ReplyValidateOpts {
            remaining_count: Some(remaining_handles.len()),
            ..ReplyValidateOpts::default()
        },
        PendingHostCallKind::RandShuffle { i, .. } => ReplyValidateOpts {
            rand_range_bounds: Some((0, (*i + 1) as u64)),
            ..ReplyValidateOpts::default()
        },
        PendingHostCallKind::RandRange => {
            let parse_u64 = |v: &TineJsonValue| -> Option<u64> {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            };
            let bounds = parse_u64(&pending.request.args["low"])
                .zip(parse_u64(&pending.request.args["high"]));
            ReplyValidateOpts {
                rand_range_bounds: bounds,
                ..ReplyValidateOpts::default()
            }
        }
        _ => ReplyValidateOpts::default(),
    }
}

enum ResumeOutcome {
    Evict(RawFrame),
    KeepIdle(RawFrame),
    Continue(VmOutcome),
}

fn normalize_error_field(
    err_val: Option<&JsonValue>,
    obj: &serde_json::Map<String, JsonValue>,
) -> JsonValue {
    match err_val {
        Some(JsonValue::String(msg)) => {
            serde_json::json!({ "code": JsonValue::Null, "message": msg })
        }
        Some(JsonValue::Object(err_obj)) => {
            let mut cloned = err_obj.clone();
            if !cloned.contains_key("code")
                && let Some(kind_val) = err_obj.get("kind")
            {
                cloned.insert("code".to_string(), kind_val.clone());
            }
            JsonValue::Object(cloned)
        }
        Some(JsonValue::Null) | None => {
            if let Some(msg) = obj.get("message") {
                let code = obj
                    .get("code")
                    .or_else(|| obj.get("kind"))
                    .cloned()
                    .unwrap_or(JsonValue::Null);
                serde_json::json!({ "code": code, "message": msg })
            } else {
                JsonValue::Null
            }
        }
        Some(other) => other.clone(),
    }
}

fn normalize_legacy_reply(reply: &JsonValue) -> JsonValue {
    if let Some(obj) = reply.as_object()
        && obj.get("ok").and_then(|v| v.as_bool()) == Some(false)
        && !obj.contains_key("error")
        && let Some(msg) = obj.get("message")
    {
        let code = obj
            .get("code")
            .or_else(|| obj.get("kind"))
            .cloned()
            .unwrap_or(JsonValue::Null);
        let mut out = serde_json::Map::new();
        out.insert("ok".to_string(), JsonValue::Bool(false));
        out.insert(
            "error".to_string(),
            serde_json::json!({ "code": code, "message": msg }),
        );
        if let Some(val) = obj.get("value").filter(|v| !v.is_null()) {
            out.insert("value".to_string(), val.clone());
        }
        return JsonValue::Object(out);
    }
    reply.clone()
}

fn normalize_flat_resume_reply(
    ok_val: &JsonValue,
    obj: &serde_json::Map<String, JsonValue>,
) -> JsonValue {
    match ok_val.as_bool() {
        Some(true) => {
            let value = obj
                .get("result")
                .or_else(|| obj.get("value"))
                .cloned()
                .unwrap_or(JsonValue::Null);
            let mut out = serde_json::Map::new();
            out.insert("ok".to_string(), JsonValue::Bool(true));
            out.insert("value".to_string(), value);
            if let Some(err) = obj.get("error").filter(|v| !v.is_null()) {
                out.insert("error".to_string(), err.clone());
            }
            JsonValue::Object(out)
        }
        Some(false) => {
            let error = normalize_error_field(obj.get("error"), obj);
            let mut out = serde_json::Map::new();
            out.insert("ok".to_string(), JsonValue::Bool(false));
            out.insert("error".to_string(), error);
            if let Some(val) = obj
                .get("result")
                .or_else(|| obj.get("value"))
                .filter(|v| !v.is_null())
            {
                out.insert("value".to_string(), val.clone());
            }
            JsonValue::Object(out)
        }
        None => serde_json::json!({ "ok": ok_val.clone() }),
    }
}

fn parse_resume_header(
    header: JsonValue,
) -> Result<(String, Option<String>, Option<JsonValue>, JsonValue), RawFrame> {
    let id_hint = header.get("id").cloned();
    let Some(obj) = header.as_object() else {
        return Err(error_frame_with_id(
            None,
            id_hint,
            "invalid_request",
            "resume frame header must be a JSON/CBOR map",
        ));
    };
    let Some(sid) = obj
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
    else {
        return Err(error_frame_with_id(
            None,
            id_hint,
            "invalid_request",
            "invalid resume request: missing string `session_id`",
        ));
    };
    let call_id = match obj.get("call_id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(error_frame_with_id(
                Some(&sid),
                id_hint,
                "invalid_request",
                "invalid resume request: `call_id` must be a string",
            ));
        }
    };

    let raw_reply = if let Some(reply_val) = obj.get("reply").filter(|v| !v.is_null()) {
        normalize_legacy_reply(reply_val)
    } else if let Some(ok_val) = obj.get("ok") {
        normalize_flat_resume_reply(ok_val, obj)
    } else {
        return Err(error_frame_with_id(
            Some(&sid),
            id_hint,
            "invalid_request",
            "invalid resume request: missing `reply` or `ok`",
        ));
    };

    Ok((sid, call_id, id_hint, raw_reply))
}

#[allow(clippy::too_many_arguments)]
fn resume_session_with_call_id(
    ctx: ServerCtx<'_>,
    sid: &str,
    sess: &mut SessionState,
    call_id: Option<&str>,
    id_hint: Option<JsonValue>,
    raw_reply: &JsonValue,
    payload: Vec<u8>,
    cancel: Option<Arc<AtomicBool>>,
) -> ResumeOutcome {
    if let Some(limit_kind) = sess.limit_exhausted {
        return ResumeOutcome::KeepIdle(error_frame_with_id(
            Some(sid),
            id_hint,
            "limit_exhausted",
            format!(
                "session `{sid}` stopped at recoverable `{}` limit; snapshot and restore with raised limits to continue",
                limit_kind_str(limit_kind)
            ),
        ));
    }
    if let Some(req_call_id) = call_id
        && sess.pending_vm_call().is_some()
        && sess.active_call_id.as_deref() != Some(req_call_id)
    {
        let expected = sess.active_call_id.as_deref().unwrap_or("<none>");
        return ResumeOutcome::KeepIdle(error_frame_with_id(
            Some(sid),
            id_hint,
            "call_id_mismatch",
            format!(
                "resume call_id mismatch for session `{sid}`: expected `{expected}`, got `{req_call_id}`"
            ),
        ));
    }
    match resume_session_once(ctx, sid, sess, raw_reply, payload, cancel) {
        Ok(outcome) => {
            sess.active_call_id = None;
            ResumeOutcome::Continue(outcome)
        }
        Err(mut err) => {
            attach_optional_id(&mut err.header, id_hint);
            ResumeOutcome::Evict(err)
        }
    }
}

fn resume_session_once(
    ctx: ServerCtx<'_>,
    sid: &str,
    sess: &mut SessionState,
    raw_reply: &JsonValue,
    payload: Vec<u8>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<VmOutcome, RawFrame> {
    let Some(pending) = sess.pending_vm_call() else {
        return Err(error_frame(
            Some(sid),
            "vm_error",
            "VM is not suspended on a host call",
        ));
    };
    let cap = pending.request.capability.clone();
    let method = pending.request.method.clone();
    let opts = pending_reply_validate_opts(pending);
    let has_raw_payload = !payload.is_empty();
    let is_recording = sess.local_caps.is_recording();

    // Validate the raw reply envelope AND inner method schema BEFORE touching `record_external`
    // (preventing replay-log poisoning) and BEFORE `vm.resume_with_payload`.
    let parsed = match validate_host_reply(&cap, &method, raw_reply, has_raw_payload, opts) {
        Ok(p) => p,
        Err(ReplyDecodeError::BadReply(msg)) => {
            return Err(error_frame(Some(sid), "bad_reply", msg));
        }
        Err(e @ ReplyDecodeError::GuestError { .. }) => {
            let guest_err: Result<TineJsonValue, TineError> = Err(e.into_tine_error());
            if is_recording && let Some(pending_req) = sess.take_pending_host_request() {
                sess.local_caps
                    .record_external(pending_req, guest_err.clone());
            }
            sess.pending_brain_req = None;
            return Ok(sess.resume_vm_with_payload(guest_err, None, cancel));
        }
    };

    match parsed {
        ParsedHostReply::VcReadRawPayload { object_id } => {
            if ctx.config.vc_replay_by_object_id {
                if let Some(ref oid) = object_id {
                    validate_blake3_hash(oid)
                        .map_err(|e| error_frame(Some(sid), "bad_reply", e.to_string()))?;
                }
                let actual_hash = ctx
                    .blob_store
                    .put(&payload)
                    .map_err(|e| error_frame(Some(sid), "blob_store_error", e.to_string()))?;
                if let Some(ref oid) = object_id
                    && actual_hash != *oid
                {
                    return Err(error_frame(
                        Some(sid),
                        "bad_reply",
                        format!("vc.read object_id mismatch: header `{oid}`, actual `{actual_hash}`"),
                    ));
                }
                if is_recording && let Some(pending_req) = sess.take_pending_host_request() {
                    let mut compact = BTreeMap::new();
                    compact.insert(
                        "object_id".to_string(),
                        TineJsonValue::String(actual_hash),
                    );
                    sess.local_caps
                        .record_external(pending_req, Ok(TineJsonValue::Object(compact)));
                }
            } else if is_recording && let Some(pending_req) = sess.take_pending_host_request() {
                let arr: Vec<TineJsonValue> = payload
                    .iter()
                    .map(|&b| TineJsonValue::Int(i64::from(b)))
                    .collect();
                let logged_val = if let Some(oid) = object_id {
                    let mut m = BTreeMap::new();
                    m.insert("object_id".to_string(), TineJsonValue::String(oid));
                    m.insert("bytes".to_string(), TineJsonValue::Array(arr));
                    TineJsonValue::Object(m)
                } else {
                    TineJsonValue::Array(arr)
                };
                sess.local_caps
                    .record_external(pending_req, Ok(logged_val));
            }

            sess.pending_brain_req = None;
            Ok(sess.resume_vm_with_payload(
                Ok(TineJsonValue::Null),
                Some(payload),
                cancel,
            ))
        }
        ParsedHostReply::Value(val) => {
            let tine_val = TineJsonValue::from_serde_json(val.clone());
            let mut recorded_override: Option<Result<TineJsonValue, TineError>> = None;
            if ctx.config.vc_replay_by_object_id
                && cap == "vc"
                && method == "read"
                && let TineJsonValue::Object(ref map) = tine_val
                && let (Some(TineJsonValue::String(oid)), Some(TineJsonValue::Array(arr))) =
                    (map.get("object_id"), map.get("bytes"))
            {
                let mut raw_bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(b) = item.as_u64().and_then(|u| u8::try_from(u).ok()) else {
                        return Err(error_frame(
                            Some(sid),
                            "bad_reply",
                            "vc.read: expected u8 byte array, got invalid byte",
                        ));
                    };
                    raw_bytes.push(b);
                }
                validate_blake3_hash(oid)
                    .map_err(|e| error_frame(Some(sid), "bad_reply", e.to_string()))?;
                let actual_hash = ctx
                    .blob_store
                    .put(&raw_bytes)
                    .map_err(|e| error_frame(Some(sid), "blob_store_error", e.to_string()))?;
                if actual_hash != *oid {
                    return Err(error_frame(
                        Some(sid),
                        "bad_reply",
                        format!("vc.read object_id mismatch: header `{oid}`, actual `{actual_hash}`"),
                    ));
                }
                if is_recording {
                    let mut compact = BTreeMap::new();
                    compact.insert("object_id".to_string(), TineJsonValue::String(oid.clone()));
                    recorded_override = Some(Ok(TineJsonValue::Object(compact)));
                }
            }

            let reply: Result<TineJsonValue, TineError> = Ok(tine_val);
            if is_recording && let Some(pending_req) = sess.take_pending_host_request() {
                let log_reply = recorded_override.unwrap_or_else(|| reply.clone());
                sess.local_caps.record_external(pending_req, log_reply);
            }
            sess.pending_brain_req = None;

            Ok(sess.resume_vm_with_payload(reply, None, cancel))
        }
    }
}

fn build_snapshot_frame(sid: &str, sess: &SessionState) -> RawFrame {
    let bytes = match tine_snap::snapshot_vm(&sess.vm) {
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

fn drive_session_loop(
    sid: &str,
    mut sess: SessionState,
    mut next_outcome: Option<VmOutcome>,
    cancel: Option<Arc<AtomicBool>>,
) -> (Option<SessionState>, Option<RawFrame>) {
    loop {
        if cancel.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
            return (None, None);
        }
        if let Some(dl) = sess.deadline
            && Instant::now() >= dl
        {
            let (fuel_used, peak_mem) = sess.fuel_and_peak_mem();
            return (
                None,
                Some(limit_frame(
                    sid,
                    limit_kind_str(LimitKind::Time),
                    fuel_used,
                    peak_mem,
                )),
            );
        }

        let outcome = if let Some(out) = next_outcome.take() {
            out
        } else {
            sess.vm.set_cancel_flag(cancel.clone());
            sess.vm.set_deadline(sess.deadline);
            let out = sess.vm.run();
            sess.vm.set_cancel_flag(None);
            out
        };

        match outcome {
            VmOutcome::HostCall(req) => {
                if is_local_capability(&req.capability) {
                    let host_req = req.to_host_request();
                    let reply = sess.local_caps.dispatch(&host_req);
                    next_outcome = Some(sess.resume_vm_with_payload(
                        reply,
                        None,
                        cancel.clone(),
                    ));
                    continue;
                }

                let denied = match req.capability.as_str() {
                    "exec" if !sess.grant.allow_exec => {
                        Some("cx.exec is not granted at Tier 0".to_string())
                    }
                    "agents" if !sess.grant.allow_agents || !sess.profile.has(CapProfile::AGENTS) => {
                        Some("cx.agents is not granted for this session".to_string())
                    }
                    "agents" if req.method == "spawn" => {
                        let args_json = req.args.to_serde_json();
                        authorize_spawn_grants(&sess, &args_json).err()
                    }
                    "judge" if !sess.grant.allow_judge => {
                        Some("cx.judge is not granted for this session".to_string())
                    }
                    "transcript" if !sess.grant.allow_transcript => {
                        Some("cx.transcript is not granted for this session".to_string())
                    }
                    "vc" if !sess.grant.allow_vc || !sess.profile.has(CapProfile::VC) => {
                        Some("cx.vc is not granted for this session".to_string())
                    }
                    "vc" => {
                        let args_json = req.args.to_serde_json();
                        if (req.method == "commit" || req.method == "submit")
                            && !sess.profile.allows_vc_write()
                        {
                            Some(format!(
                                "vc.{} is disabled by capability profile `{}`",
                                req.method, sess.profile
                            ))
                        } else if (req.method == "commit" || req.method == "submit")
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
                    let err = Err(TineError::PermissionDenied(reason));
                    if sess.local_caps.is_recording() {
                        sess.local_caps
                            .record_external(req.to_host_request(), err.clone());
                    }
                    next_outcome = Some(sess.resume_vm_with_payload(
                        err,
                        None,
                        cancel.clone(),
                    ));
                    continue;
                }

                sess.next_call_seq += 1;
                let call_id = format!("call-{}", sess.next_call_seq);
                sess.active_call_id = Some(call_id.clone());
                sess.limit_exhausted = None;

                let args_json = req.args.to_serde_json();
                let cap = req.capability.clone();
                let method = req.method.clone();
                let payload = req.payload;
                sess.pending_brain_req = if sess.local_caps.is_recording() {
                    Some(tine_std::host::HostRequest {
                        capability: cap.clone(),
                        method: method.clone(),
                        args: req.args,
                    })
                } else {
                    None
                };
                let frame = RawFrame::new(
                    serde_json::json!({
                        "op": "host_call",
                        "session_id": sid,
                        "call_id": call_id,
                        "capability": cap,
                        "method": method,
                        "args": args_json,
                    }),
                    payload,
                );
                return (Some(sess), Some(frame));
            }
            VmOutcome::Finished(val) => {
                let result_json = match decode_guest_unit_result(sess.heap(), val) {
                    Ok(GuestUnitResult::Ok) => serde_json::json!({ "ok": true }),
                    Ok(GuestUnitResult::Err { kind, message }) => serde_json::json!({
                        "ok": false,
                        "error": {
                            "kind": kind,
                            "message": message,
                        },
                    }),
                    Err(msg) => {
                        return (None, Some(error_frame(Some(sid), "vm_error", msg)));
                    }
                };
                let replay_log = sess.local_caps.log().clone();
                let overlay_manifest = sess.local_caps.overlay_manifest();
                let overlay_diff = sess.local_caps.overlay_diff().ok().flatten();
                let (_module, stdout, stderr, fuel_used, peak_mem, fn_fuel_stats) =
                    sess.finish_stats();
                let mut header = serde_json::json!({
                    "op": "done",
                    "session_id": sid,
                    "result": result_json,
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
                return (None, Some(RawFrame::json(header)));
            }
            VmOutcome::LimitExceeded(kind) => {
                let (fuel_used, peak_mem) = sess.fuel_and_peak_mem();
                match kind {
                    LimitKind::Fuel | LimitKind::Memory => {
                        sess.active_call_id = None;
                        sess.limit_exhausted = Some(kind);
                        return (
                            Some(sess),
                            Some(recoverable_limit_frame(
                                sid,
                                limit_kind_str(kind),
                                fuel_used,
                                peak_mem,
                            )),
                        );
                    }
                    _ => {
                        return (
                            None,
                            Some(limit_frame(sid, limit_kind_str(kind), fuel_used, peak_mem)),
                        );
                    }
                }
            }
            VmOutcome::Panic(p) => {
                let replay_log = sess.local_caps.log().clone();
                let (_, stdout, stderr, fuel_used, peak_mem, _) = sess.finish_stats();
                return (
                    None,
                    Some(RawFrame::json(serde_json::json!({
                        "op": "error",
                        "session_id": sid,
                        "kind": "panic",
                        "message": truncate_utf8_bytes(&p.message, MAX_ERROR_MESSAGE_BYTES),
                        "fn_idx": p.fn_idx,
                        "pc": p.pc,
                        "stdout": stdout,
                        "stderr": stderr,
                        "fuel_used": fuel_used,
                        "peak_memory_bytes": peak_mem,
                        "replay_log": replay_log,
                    }))),
                );
            }
            VmOutcome::Cancelled => {
                return (None, None);
            }
            VmOutcome::Error(VmError::BadReply(msg)) => {
                return (None, Some(error_frame(Some(sid), "bad_reply", msg)));
            }
            VmOutcome::Error(e) => {
                return (
                    None,
                    Some(error_frame(Some(sid), "vm_error", e.to_string())),
                );
            }
        }
    }
}

impl SessionState {
    fn heap(&self) -> &MeteredHeap {
        &self.vm.heap
    }

    fn pending_vm_call(&self) -> Option<&PendingHostCall> {
        self.vm.pending_host_call.as_ref()
    }

    fn pending_vm_request(&self) -> Option<&tine_vm::HostCallRequest> {
        self.pending_vm_call().map(|p| &p.request)
    }

    fn take_pending_host_request(&mut self) -> Option<tine_std::host::HostRequest> {
        self.pending_brain_req
            .take()
            .or_else(|| self.pending_vm_request().map(|vm_req| vm_req.to_host_request()))
    }

    fn resume_vm_with_payload(
        &mut self,
        reply: Result<TineJsonValue, TineError>,
        payload: Option<Vec<u8>>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> VmOutcome {
        self.vm.set_cancel_flag(cancel);
        self.vm.set_deadline(self.deadline);
        let out = self.vm.resume_with_payload(reply, payload);
        self.vm.set_cancel_flag(None);
        out
    }

    fn fuel_and_peak_mem(&self) -> (u64, u64) {
        (self.vm.fuel_used, self.vm.heap.peak_bytes)
    }

    fn finish_stats(
        self,
    ) -> (
        Arc<BcModule>,
        String,
        String,
        u64,
        u64,
        Vec<tine_vm::FnFuelStats>,
    ) {
        (
            self.vm.module,
            self.vm.stdout,
            self.vm.stderr,
            self.vm.fuel_used,
            self.vm.heap.peak_bytes,
            self.vm.fn_fuel_stats,
        )
    }
}

fn authorize_spawn_grants(sess: &SessionState, args: &JsonValue) -> Result<(), String> {
    if let Some(fs_val) = args.get("fs")
        && !fs_val.is_null()
    {
        let child_fs: FsGrantConfig = serde_json::from_value(fs_val.clone())
            .map_err(|e| format!("invalid child fs grant in agents.spawn: {e}"))?;
        let parent_fs = sess.grant.fs.clone().unwrap_or_default();
        let _ = parent_fs.attenuate(&child_fs)?;
    }

    let Some(grants_val) = args.get("grants") else {
        return Ok(());
    };
    if grants_val.is_null() {
        return Ok(());
    }
    let grants = grants_val
        .as_array()
        .ok_or_else(|| "invalid `grants` array in agents.spawn".to_string())?;

    for item in grants {
        let kind = item
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing `kind` in agents.spawn grant".to_string())?;
        match kind {
            "dir" => {
                let capability = item
                    .get("capability")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing `capability` in dir grant".to_string())?;
                let root = item
                    .get("root")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing `root` in dir grant".to_string())?;
                let writable = item
                    .get("writable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                match capability {
                    "repo" if !sess.profile.has(CapProfile::REPO) => {
                        return Err("cx.repo is not granted for this session".to_string());
                    }
                    "work" if !sess.profile.has(CapProfile::WORK) => {
                        return Err("cx.work is not granted for this session".to_string());
                    }
                    "repo" | "work" => {}
                    other => return Err(format!("unknown dir grant capability `{other}`")),
                }
                let _ = FsGrantConfig::normalize_rule(root)?;
                sess.local_caps
                    .authorize_grant_dir(capability, root, writable)
                    .map_err(|e| e.to_string())?;
            }
            "file" => {
                let capability = item
                    .get("capability")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing `capability` in file grant".to_string())?;
                let path = item
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing `path` in file grant".to_string())?;
                let writable = item
                    .get("writable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                match capability {
                    "repo" if !sess.profile.has(CapProfile::REPO) => {
                        return Err("cx.repo is not granted for this session".to_string());
                    }
                    "work" if !sess.profile.has(CapProfile::WORK) => {
                        return Err("cx.work is not granted for this session".to_string());
                    }
                    "repo" | "work" => {}
                    other => return Err(format!("unknown file grant capability `{other}`")),
                }
                let _ = FsGrantConfig::normalize_rule(path)?;
                sess.local_caps
                    .authorize_grant_file(capability, path, writable)
                    .map_err(|e| e.to_string())?;
            }
            "vc" => {
                if !sess.grant.allow_vc || !sess.profile.has(CapProfile::VC) {
                    return Err("cx.vc is not granted for this session".to_string());
                }
                let writable = item
                    .get("writable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if writable && !sess.profile.allows_vc_write() {
                    return Err(format!(
                        "writable vc grant is disabled by capability profile `{}`",
                        sess.profile
                    ));
                }
                if let Some(ref vc_grant) = sess.grant.vc {
                    if item.get("repo").and_then(|v| v.as_str()).is_some() {
                        vc_grant.authorize("repo", item)?;
                    }
                    let root = item.get("root").and_then(|v| v.as_str()).unwrap_or(".");
                    let norm_root = tine_proto::normalize_relative_path(root)?;
                    if writable {
                        vc_grant.authorize(
                            "submit",
                            &serde_json::json!({ "root": norm_root, "writable": true }),
                        )?;
                    } else if norm_root == "." {
                        vc_grant.authorize("status", &serde_json::json!({ "root": "." }))?;
                    } else {
                        vc_grant
                            .authorize("subdir", &serde_json::json!({ "path": norm_root }))?;
                    }
                }
            }
            other => {
                return Err(format!("unsupported spawn grant kind `{other}`"));
            }
        }
    }
    Ok(())
}

/// Serves Appendix A.4 protocol over process `stdin` / `stdout` using §2.2 framing.
pub fn serve_stdio(server: &mut HostServer) -> Result<(), FrameError> {
    let mut reader = std::io::BufReader::new(std::io::stdin());
    let mut writer = std::io::BufWriter::new(std::io::stdout());
    server.serve(&mut reader, &mut writer)
}

/// Serves Appendix A.4 protocol over Erlang/Elixir `--nouse-stdio` pipe file descriptors
/// (`fd 3` for reading requests, `fd 4` for writing responses).
pub fn serve_nouse_stdio(server: &mut HostServer) -> Result<(), FrameError> {
    #[cfg(unix)]
    {
        let in_file = std::fs::File::open("/dev/fd/3")?;
        let out_file = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/fd/4")?;
        let mut reader = std::io::BufReader::new(in_file);
        let mut writer = std::io::BufWriter::new(out_file);
        server.serve(&mut reader, &mut writer)
    }
    #[cfg(not(unix))]
    {
        let _ = server;
        Err(FrameError::Io(
            "nouse_stdio requires Unix file descriptors 3 and 4".into(),
        ))
    }
}

/// Serves Appendix A.4 protocol over `stdin` / `stdout` with default [`HostServerConfig`].
pub fn serve_stdio_default() -> Result<(), FrameError> {
    let mut server = HostServer::new(HostServerConfig::default());
    serve_stdio(&mut server)
}

enum GuestUnitResult {
    Ok,
    Err { kind: String, message: String },
}

fn decode_guest_unit_result(heap: &MeteredHeap, val: Value) -> Result<GuestUnitResult, String> {
    let Value::Heap(hid) = val else {
        return Err(format!(
            "expected Result<(), TineError> heap object, got {val:?}"
        ));
    };
    let obj = heap
        .get(hid)
        .map_err(|e| format!("heap error reading Result: {e}"))?;
    match obj {
        HeapObj::Result(Ok(Value::Unit)) => Ok(GuestUnitResult::Ok),
        HeapObj::Result(Ok(other)) => Err(format!(
            "expected Result<(), TineError>, got Ok({other:?})"
        )),
        HeapObj::Result(Err(Value::Heap(ehid))) => match heap.get(*ehid) {
            Ok(HeapObj::TineError { variant, message }) => {
                let msg = match heap.get(*message) {
                    Ok(HeapObj::String(s)) => s.clone(),
                    Ok(other) => {
                        return Err(format!(
                            "expected string message in TineError, got {other:?}"
                        ));
                    }
                    Err(e) => {
                        return Err(format!("heap error reading TineError message: {e}"));
                    }
                };
                Ok(GuestUnitResult::Err {
                    kind: variant.clone(),
                    message: truncate_utf8_bytes(&msg, MAX_ERROR_MESSAGE_BYTES),
                })
            }
            Ok(other) => Err(format!("expected TineError in Err(..), got {other:?}")),
            Err(e) => Err(format!("heap error reading TineError: {e}")),
        },
        HeapObj::Result(Err(other)) => {
            Err(format!("expected TineError in Err(..), got {other:?}"))
        }
        other => Err(format!(
            "expected Result<(), TineError> from run(), got {other:?}"
        )),
    }
}

/// Truncates `s` on a UTF-8 char boundary so total byte length is `<= max_bytes`,
/// appending `"..."` when truncated (when `max_bytes >= 3`).
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_string();
    }
    let mut end = max_bytes - 3;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&s[..end]);
    out.push_str("...");
    out
}

fn bound_header_message(header: &mut JsonValue) {
    if let Some(obj) = header.as_object_mut()
        && let Some(JsonValue::String(msg)) = obj.get("message")
        && msg.len() > MAX_ERROR_MESSAGE_BYTES
    {
        let bounded = truncate_utf8_bytes(msg, MAX_ERROR_MESSAGE_BYTES);
        obj.insert("message".to_string(), JsonValue::String(bounded));
    }
}

fn is_eof_or_broken_pipe(err: &FrameError) -> bool {
    match err {
        FrameError::UnexpectedEof => true,
        FrameError::Io(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("broken pipe") || lower.contains("brokenpipe")
        }
        _ => false,
    }
}

fn make_check_diagnostic(
    source_map: &tine_syntax::SourceMap,
    span: tine_syntax::Span,
    code: String,
    message: String,
    help: Option<String>,
) -> CheckDiagnostic {
    let (start_lc, end_lc) = source_map.span_lines(span);
    let snippet = line_or_span_snippet(source_map, span, start_lc.line);
    CheckDiagnostic {
        severity: "error".to_string(),
        code,
        message,
        span: Some(DiagnosticSpan {
            start: span.start as usize,
            end: span.end as usize,
            start_line: start_lc.line,
            start_col: start_lc.col,
            end_line: end_lc.line,
            end_col: end_lc.col,
        }),
        line: start_lc.line,
        col: start_lc.col,
        snippet,
        suggestion: help.clone(),
        help,
    }
}

fn convert_diagnostics(out: &tine_check::CheckOutput) -> Vec<CheckDiagnostic> {
    out.diagnostics
        .iter()
        .map(|d| {
            make_check_diagnostic(
                &out.source_map,
                d.span,
                d.code.clone(),
                d.message.clone(),
                d.help.clone(),
            )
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

fn pong_frame(codec: &FrameCodec, id: Option<JsonValue>) -> RawFrame {
    let mut header = serde_json::json!({
        "op": "pong",
        "vsn": codec.encoding.protocol_version(),
        "protocol": crate::frame::PROTOCOL_NAME,
        "encoding": codec.encoding.as_str(),
    });
    attach_optional_id(&mut header, id);
    RawFrame::json(header)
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

fn limit_frame(sid: &str, kind: &str, fuel_used: u64, peak_memory_bytes: u64) -> RawFrame {
    RawFrame::json(serde_json::json!({
        "op": "limit",
        "session_id": sid,
        "kind": kind,
        "recoverable": false,
        "fuel_used": fuel_used,
        "peak_memory_bytes": peak_memory_bytes,
    }))
}

fn recoverable_limit_frame(
    sid: &str,
    kind: &str,
    fuel_used: u64,
    peak_memory_bytes: u64,
) -> RawFrame {
    RawFrame::json(serde_json::json!({
        "op": "limit",
        "session_id": sid,
        "kind": kind,
        "recoverable": true,
        "fuel_used": fuel_used,
        "peak_memory_bytes": peak_memory_bytes,
    }))
}

fn error_frame(sid: Option<&str>, kind: &str, message: impl Into<String>) -> RawFrame {
    let raw_msg = message.into();
    let bounded = truncate_utf8_bytes(&raw_msg, MAX_ERROR_MESSAGE_BYTES);
    let mut header = serde_json::json!({
        "op": "error",
        "kind": kind,
        "message": bounded,
    });
    if let Some(s) = sid
        && let Some(obj) = header.as_object_mut()
    {
        obj.insert("session_id".to_string(), JsonValue::String(s.to_string()));
    }
    RawFrame::json(header)
}

fn error_frame_with_id(
    sid: Option<&str>,
    id: Option<JsonValue>,
    kind: &str,
    message: impl Into<String>,
) -> RawFrame {
    let mut frame = error_frame(sid, kind, message);
    attach_optional_id(&mut frame.header, id);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_bytes_respects_boundaries_and_cap() {
        let s = "abc🦀def";
        assert_eq!(truncate_utf8_bytes(s, 100), s);
        // "abc" (3) + "🦀" (4) = 7 + "def" (3) = 10.
        // max=8 -> target prefix = 5 -> falls inside 🦀 (bytes 3..7), backs up to 3 ("abc") + "..." = 6 <= 8.
        let t = truncate_utf8_bytes(s, 8);
        assert!(t.len() <= 8);
        assert_eq!(t, "abc...");
        assert_eq!(truncate_utf8_bytes("abcdef", 6), "abcdef");
        assert_eq!(truncate_utf8_bytes("abcdefg", 6), "abc...");
    }

    #[test]
    fn resume_session_once_rejects_bad_reply_before_recording_replay_log() {
        let srv = HostServer::new(HostServerConfig::default());
        let ctx = srv.ctx();
        let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _t = cx.clock.now().await?;
    let h = cx.agents.spawn(Task::new("work")).await?;
    cx.agents.send(&h, "hi".to_string()).await?;
    Ok(())
}
"#;
        let req = StartReq {
            session_id: "s-prelog".to_string(),
            source: Some(src.to_string()),
            bytecode_hash: None,
            bytecode_in_payload: false,
            grant: GrantConfig::default(),
            limits: HostLimits::default(),
            clock_seed: 100,
            rand_seed: 200,
            require_entrypoint: true,
            record_replay_log: Some(true),
        };
        let registry = ModuleRegistry::new();
        let mut sess = build_start_session(ctx, req, Vec::new(), &registry).unwrap();
        let (sess_opt, hc1) = drive_session_loop("s-prelog", sess, None, None);
        sess = sess_opt.expect("paused on agents.spawn");
        assert_eq!(hc1.as_ref().unwrap().header["method"], "spawn");
        assert_eq!(sess.local_caps.log().records.len(), 1);

        // Missing `value` on ok:true -> must fail BEFORE recording!
        let bad1 = serde_json::json!({ "ok": true });
        let err1 = resume_session_once(ctx, "s-prelog", &mut sess, &bad1, Vec::new(), None)
            .unwrap_err();
        assert_eq!(err1.op(), Some("error"));
        assert_eq!(err1.header["kind"], "bad_reply");
        assert_eq!(
            sess.local_caps.log().records.len(),
            1,
            "bad reply must NOT be recorded in replay_log"
        );

        // Valid spawn reply -> records spawn, advances to agents.send.
        let good1 = serde_json::json!({ "ok": true, "value": { "id": "a1" } });
        let out1 =
            resume_session_once(ctx, "s-prelog", &mut sess, &good1, Vec::new(), None).unwrap();
        let (sess_opt, hc2) = drive_session_loop("s-prelog", sess, Some(out1), None);
        sess = sess_opt.expect("paused on agents.send");
        assert_eq!(hc2.as_ref().unwrap().header["method"], "send");
        assert_eq!(sess.local_caps.log().records.len(), 2);

        // Sending `{"ok": true}` without `"value": null` on unit `agents.send` must fail BEFORE recording!
        let bad2 = serde_json::json!({ "ok": true });
        let err2 = resume_session_once(ctx, "s-prelog", &mut sess, &bad2, Vec::new(), None)
            .unwrap_err();
        assert_eq!(err2.op(), Some("error"));
        assert_eq!(err2.header["kind"], "bad_reply");
        assert!(
            err2.header["message"]
                .as_str()
                .unwrap()
                .contains("agents.send")
        );
        assert_eq!(
            sess.local_caps.log().records.len(),
            2,
            "bad agents.send reply must NOT poison replay_log"
        );
    }
}
