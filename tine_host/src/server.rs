//! Appendix A.4 `eh-tine` protocol multiplexer (`check`, `start`, `resume`, `snapshot`,
//! `restore`, `stop`, `module_get`/`module_reply`) over §2.2 framed streams.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    CapEntry, CapId, HeapObj, LimitKind, MeteredHeap, PendingHostCall, PendingHostCallKind, Value,
    Vm, VmError, VmLimits, VmOutcome,
};

use crate::frame::{FrameCodec, FrameError, FrameLimits, RawFrame};
use crate::local_caps::{LocalCaps, LocalCapsConfig, is_local_capability};
use crate::modules::{ModuleEntry, ModuleRegistry};
use crate::overlay::{
    CommitOptions, FsBlobStore, MemoryBlobStore, OverlayBlobStore, OverlayFs, OverlayRestoreError,
    commit_manifest_to_with_options, hydrate_vc_replay_log, validate_blake3_hash,
};

/// Default bounded LRU capacity for compiled [`BcModule`] entries.
pub const DEFAULT_BYTECODE_CACHE_CAPACITY: usize = 256;

/// Default maximum number of concurrent active sessions allowed by [`HostServer`].
pub const DEFAULT_MAX_SESSIONS: usize = 256;

/// Maximum UTF-8 byte length for error message fields emitted in `done.result.error` and `error` frames (`P12`).
pub const MAX_ERROR_MESSAGE_BYTES: usize = 64 * 1024;

fn default_bytecode_cache_capacity() -> usize {
    DEFAULT_BYTECODE_CACHE_CAPACITY
}

fn default_max_sessions() -> usize {
    DEFAULT_MAX_SESSIONS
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
    /// Maximum number of concurrent active sessions allowed by [`HostServer`].
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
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
            max_sessions: DEFAULT_MAX_SESSIONS,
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
    vm_instance_id: String,
    vm: Vm,
    local_caps: LocalCaps,
    grant: GrantConfig,
    profile: CapProfile,
    deadline: Option<Instant>,
    pending_brain_req: Option<tine_std::host::HostRequest>,
    next_call_seq: u64,
    active_call_id: Option<String>,
    limit_exhausted: Option<LimitKind>,
    replay_session: Option<tine_snap::ReplaySession>,
}

#[derive(Clone, Copy)]
struct ServerCtx<'a> {
    config: &'a HostServerConfig,
    modules: &'a ModuleRegistry,
    blob_store: &'a Arc<dyn OverlayBlobStore>,
    bytecode_cache: &'a Mutex<BytecodeCache>,
    next_vm_instance_id: &'a AtomicU64,
}

/// Stateful Appendix A.4 protocol multiplexer managing concurrent Tine sessions.
pub struct HostServer {
    codec: FrameCodec,
    config: HostServerConfig,
    modules: ModuleRegistry,
    blob_store: Arc<dyn OverlayBlobStore>,
    bytecode_cache: Arc<Mutex<BytecodeCache>>,
    next_vm_instance_id: Arc<AtomicU64>,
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
            next_vm_instance_id: Arc::new(AtomicU64::new(1)),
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
        let cache = self
            .bytecode_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (cache.hits, cache.misses)
    }

    /// Returns the number of [`BcModule`] entries currently held in the bytecode cache.
    pub fn cached_bytecode_count(&self) -> usize {
        self.bytecode_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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
            next_vm_instance_id: &self.next_vm_instance_id,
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
            next_vm_instance_id: &self.next_vm_instance_id,
        };

        enum SessionSlot {
            Idle(Box<SessionState>),
            Running {
                slot_id: u64,
                cancel: Arc<AtomicBool>,
            },
        }

        struct ActiveSessions {
            next_slot_id: u64,
            slots: HashMap<String, SessionSlot>,
            draining: HashSet<u64>,
        }

        impl ActiveSessions {
            fn allocate_slot_id(&mut self) -> u64 {
                let id = self.next_slot_id;
                self.next_slot_id = self.next_slot_id.wrapping_add(1);
                id
            }

            fn total_sessions(&self) -> usize {
                self.slots.len() + self.draining.len()
            }

            fn finish_running(
                &mut self,
                sid: &str,
                slot_id: u64,
                next_idle: Option<SessionState>,
            ) -> bool {
                self.draining.remove(&slot_id);
                if matches!(
                    self.slots.get(sid),
                    Some(SessionSlot::Running { slot_id: cur, .. }) if *cur == slot_id
                ) {
                    if let Some(s) = next_idle {
                        self.slots
                            .insert(sid.to_string(), SessionSlot::Idle(Box::new(s)));
                    } else {
                        self.slots.remove(sid);
                    }
                    true
                } else {
                    false
                }
            }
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
                slot_id: u64,
                id_hint: Option<JsonValue>,
                cancel: Arc<AtomicBool>,
            },
            Restore {
                req: RestoreReq,
                payload: Vec<u8>,
                slot_id: u64,
                id_hint: Option<JsonValue>,
                cancel: Arc<AtomicBool>,
            },
            Resume {
                sid: String,
                sess: Box<SessionState>,
                slot_id: u64,
                call_id: Option<String>,
                id_hint: Option<JsonValue>,
                raw_reply: JsonValue,
                payload: Vec<u8>,
                cancel: Arc<AtomicBool>,
            },
            Snapshot {
                sid: String,
                sess: Box<SessionState>,
                slot_id: u64,
                id_hint: Option<JsonValue>,
                cancel: Arc<AtomicBool>,
            },
        }

        struct WorkQueueState {
            jobs: VecDeque<WorkerJob>,
            closed: bool,
            aborted: bool,
        }

        type ModuleWaiterTx = mpsc::Sender<Result<Option<ModuleEntry>, String>>;
        struct ModuleWaiter {
            session_key: Option<(String, u64)>,
            tx: ModuleWaiterTx,
        }
        struct PendingModuleGets {
            closed: bool,
            waiters: HashMap<String, Vec<ModuleWaiter>>,
        }

        struct ScopedStreamModuleProvider<'a> {
            modules: &'a ModuleRegistry,
            pending: &'a Mutex<PendingModuleGets>,
            out_tx: &'a mpsc::Sender<RawFrame>,
            session_id: Option<&'a str>,
            slot_id: Option<u64>,
            cancel: Option<&'a AtomicBool>,
        }

        impl<'a> ModuleProvider for ScopedStreamModuleProvider<'a> {
            fn load_module(&self, name: &str) -> Result<Option<String>, String> {
                if self.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err("session stopped while waiting for module_reply".to_string());
                }
                if let Some(entry) = self.modules.get(name) {
                    return Ok(Some(entry.source));
                }

                let rx = {
                    let mut guard = self
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if self.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err("session stopped while waiting for module_reply".to_string());
                    }
                    if let Some(entry) = self.modules.get(name) {
                        return Ok(Some(entry.source));
                    }
                    if guard.closed {
                        return Err("stream closed while waiting for module_reply".to_string());
                    }
                    let (tx, rx) = mpsc::channel();
                    let session_key = self
                        .session_id
                        .and_then(|sid| self.slot_id.map(|id| (sid.to_string(), id)));
                    guard
                        .waiters
                        .entry(name.to_string())
                        .or_default()
                        .push(ModuleWaiter { session_key, tx });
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

                loop {
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(Ok(Some(entry))) => {
                            if !entry.verify_hash() {
                                return Err(format!(
                                    "module `{name}` failed blake3_hash verification"
                                ));
                            }
                            let src = entry.source.clone();
                            self.modules.register_entry(entry)?;
                            return Ok(Some(src));
                        }
                        Ok(Ok(None)) => return Ok(None),
                        Ok(Err(e)) => return Err(e),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if self.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                                return Err(
                                    "session stopped while waiting for module_reply".to_string(),
                                );
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err("stream closed while waiting for module_reply".to_string());
                        }
                    }
                }
            }
        }

        let initial_slots: HashMap<String, SessionSlot> = self
            .sessions
            .drain()
            .map(|(k, v)| (k, SessionSlot::Idle(Box::new(v))))
            .collect();
        let active = Mutex::new(ActiveSessions {
            next_slot_id: 1,
            slots: initial_slots,
            draining: HashSet::new(),
        });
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
                                    for slot in guard.slots.values() {
                                        if let SessionSlot::Running { cancel, .. } = slot {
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
                                {
                                    match guard.slots.get(sid_str) {
                                        Some(SessionSlot::Idle(_)) => {
                                            guard.slots.remove(sid_str);
                                        }
                                        Some(SessionSlot::Running { .. }) => {
                                            if let Some(SessionSlot::Running { slot_id, cancel }) =
                                                guard.slots.remove(sid_str)
                                            {
                                                cancel.store(true, Ordering::Release);
                                                guard.draining.insert(slot_id);
                                            }
                                        }
                                        None => {}
                                    }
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
                                            for slot in guard.slots.values() {
                                                if let SessionSlot::Running { cancel, .. } = slot {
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
                                                for slot in guard.slots.values() {
                                                    if let SessionSlot::Running { cancel, .. } =
                                                        slot
                                                    {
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
                            let mut q = q_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                                q = q_cvar.wait(q).unwrap_or_else(|e| e.into_inner());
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
                                    slot_id: None,
                                    cancel: None,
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
                                slot_id,
                                id_hint,
                                cancel,
                            } => {
                                let sid = req.session_id.clone();
                                if cancel.load(Ordering::Acquire) {
                                    active_ref
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .finish_running(&sid, slot_id, None);
                                    continue;
                                }
                                let provider = ScopedStreamModuleProvider {
                                    modules: ctx.modules,
                                    pending: pending_ref,
                                    out_tx: &worker_out,
                                    session_id: Some(&sid),
                                    slot_id: Some(slot_id),
                                    cancel: Some(&cancel),
                                };
                                match build_start_session(ctx, req, payload, &provider) {
                                    Err(mut err_frame) => {
                                        active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .finish_running(&sid, slot_id, None);
                                        if !cancel.load(Ordering::Acquire) {
                                            attach_optional_id(&mut err_frame.header, id_hint);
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
                                        let mut guard = active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if cancel.load(Ordering::Acquire) {
                                            guard.finish_running(&sid, slot_id, None);
                                        } else {
                                            let still_live =
                                                guard.finish_running(&sid, slot_id, sess_opt);
                                            drop(guard);
                                            if still_live && let Some(mut f) = frame_opt {
                                                attach_optional_id(&mut f.header, id_hint);
                                                let _ = worker_out.send(f);
                                            }
                                        }
                                    }
                                }
                            }
                            WorkerJob::Restore {
                                req,
                                payload,
                                slot_id,
                                id_hint,
                                cancel,
                            } => {
                                let sid = req.session_id.clone();
                                if cancel.load(Ordering::Acquire) {
                                    active_ref
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .finish_running(&sid, slot_id, None);
                                    continue;
                                }
                                let provider = ScopedStreamModuleProvider {
                                    modules: ctx.modules,
                                    pending: pending_ref,
                                    out_tx: &worker_out,
                                    session_id: Some(&sid),
                                    slot_id: Some(slot_id),
                                    cancel: Some(&cancel),
                                };
                                match build_restore_session(ctx, req, payload, &provider) {
                                    Err(mut err_frame) => {
                                        active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .finish_running(&sid, slot_id, None);
                                        if !cancel.load(Ordering::Acquire) {
                                            attach_optional_id(&mut err_frame.header, id_hint);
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
                                        let mut guard = active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if cancel.load(Ordering::Acquire) {
                                            guard.finish_running(&sid, slot_id, None);
                                        } else {
                                            let still_live =
                                                guard.finish_running(&sid, slot_id, sess_opt);
                                            drop(guard);
                                            if still_live && let Some(mut f) = frame_opt {
                                                attach_optional_id(&mut f.header, id_hint);
                                                let _ = worker_out.send(f);
                                            }
                                        }
                                    }
                                }
                            }
                            WorkerJob::Resume {
                                sid,
                                mut sess,
                                slot_id,
                                call_id,
                                id_hint,
                                raw_reply,
                                payload,
                                cancel,
                            } => {
                                if cancel.load(Ordering::Acquire) {
                                    active_ref
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .finish_running(&sid, slot_id, None);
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
                                        active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .finish_running(&sid, slot_id, None);
                                        if !cancel.load(Ordering::Acquire) {
                                            let _ = worker_out.send(err_frame);
                                        }
                                    }
                                    ResumeOutcome::KeepIdle(err_frame) => {
                                        let mut guard = active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if cancel.load(Ordering::Acquire) {
                                            guard.finish_running(&sid, slot_id, None);
                                        } else {
                                            let still_live =
                                                guard.finish_running(&sid, slot_id, Some(*sess));
                                            drop(guard);
                                            if still_live {
                                                let _ = worker_out.send(err_frame);
                                            }
                                        }
                                    }
                                    ResumeOutcome::Continue(initial_outcome) => {
                                        let (sess_opt, frame_opt) = drive_session_loop(
                                            &sid,
                                            *sess,
                                            Some(initial_outcome),
                                            Some(Arc::clone(&cancel)),
                                        );
                                        let mut guard = active_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if cancel.load(Ordering::Acquire) {
                                            guard.finish_running(&sid, slot_id, None);
                                        } else {
                                            let still_live =
                                                guard.finish_running(&sid, slot_id, sess_opt);
                                            drop(guard);
                                            if still_live && let Some(f) = frame_opt {
                                                let _ = worker_out.send(f);
                                            }
                                        }
                                    }
                                }
                            }
                            WorkerJob::Snapshot {
                                sid,
                                sess,
                                slot_id,
                                id_hint,
                                cancel,
                            } => {
                                if cancel.load(Ordering::Acquire) {
                                    active_ref
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .finish_running(&sid, slot_id, None);
                                    continue;
                                }
                                let snap_frame = build_snapshot_frame(&sid, &sess, id_hint);
                                let mut guard = active_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if cancel.load(Ordering::Acquire) {
                                    guard.finish_running(&sid, slot_id, None);
                                } else {
                                    let still_live =
                                        guard.finish_running(&sid, slot_id, Some(*sess));
                                    drop(guard);
                                    if still_live {
                                        let _ = worker_out.send(snap_frame);
                                    }
                                }
                            }
                        }
                    }
                });
            }

            // Reader loop on the `serve` caller thread.
            let enqueue = |job: WorkerJob| {
                let (q_lock, q_cvar) = &queue_pair;
                let mut q = q_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                            .unwrap_or_else(|e| e.into_inner());
                        p.closed = true;
                        for (_, waiters) in p.waiters.drain() {
                            for w in waiters {
                                let _ = w.tx.send(Err(
                                    "stream closed while waiting for module_reply".to_string(),
                                ));
                            }
                        }
                        drop(p);

                        let (q_lock, q_cvar) = &queue_pair;
                        let mut q = q_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                            for slot in guard.slots.values() {
                                if let SessionSlot::Running { cancel, .. } = slot {
                                    cancel.store(true, Ordering::Release);
                                }
                            }
                        }
                        if let Ok(mut p) = pending_module_gets.lock() {
                            p.closed = true;
                            for (_, waiters) in p.waiters.drain() {
                                for w in waiters {
                                    let _ = w.tx.send(Err(e.to_string()));
                                }
                            }
                        }
                        let (q_lock, q_cvar) = &queue_pair;
                        let mut q = q_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                                let Some(sid) = sid_hint.as_deref().filter(|s| !s.is_empty()) else {
                                    let _ = out_tx.send(error_frame_with_id(
                                        sid_hint.as_deref(),
                                        id_hint,
                                        "invalid_request",
                                        "invalid stop request: missing non-empty string `session_id`",
                                    ));
                                    continue;
                                };
                                let stopped_running = {
                                    let mut guard = active
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    match guard.slots.remove(sid) {
                                        Some(SessionSlot::Idle(_)) | None => None,
                                        Some(SessionSlot::Running { slot_id, cancel }) => {
                                            cancel.store(true, Ordering::Release);
                                            guard.draining.insert(slot_id);
                                            Some(slot_id)
                                        }
                                    }
                                };
                                if let Some(slot_id) = stopped_running {
                                    let mut p = pending_module_gets
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    for waiters in p.waiters.values_mut() {
                                        let mut idx = 0;
                                        while idx < waiters.len() {
                                            if waiters[idx]
                                                .session_key
                                                .as_ref()
                                                .is_some_and(|(s, id)| s == sid && *id == slot_id)
                                            {
                                                let w = waiters.swap_remove(idx);
                                                let _ = w.tx.send(Err(
                                                    "session stopped while waiting for module_reply"
                                                        .to_string(),
                                                ));
                                            } else {
                                                idx += 1;
                                            }
                                        }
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
                                        .unwrap_or_else(|e| e.into_inner());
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
                                for w in waiters {
                                    let _ = w.tx.send(resolved.clone());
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
                                let slot_id = {
                                    let mut guard = active
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if guard.slots.contains_key(&req.session_id) {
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
                                    if guard.total_sessions() >= ctx.config.max_sessions {
                                        let sid = req.session_id;
                                        drop(guard);
                                        let _ = out_tx.send(error_frame_with_id(
                                            Some(&sid),
                                            id_hint,
                                            "too_many_sessions",
                                            format!(
                                                "maximum concurrent sessions ({}) reached",
                                                ctx.config.max_sessions
                                            ),
                                        ));
                                        continue;
                                    }
                                    let slot_id = guard.allocate_slot_id();
                                    guard.slots.insert(
                                        req.session_id.clone(),
                                        SessionSlot::Running {
                                            slot_id,
                                            cancel: Arc::clone(&cancel),
                                        },
                                    );
                                    slot_id
                                };
                                enqueue(WorkerJob::Start {
                                    req,
                                    payload: frame.payload,
                                    slot_id,
                                    id_hint,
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
                                let slot_id = {
                                    let mut guard = active
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if guard.slots.contains_key(&req.session_id) {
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
                                    if guard.total_sessions() >= ctx.config.max_sessions {
                                        let sid = req.session_id;
                                        drop(guard);
                                        let _ = out_tx.send(error_frame_with_id(
                                            Some(&sid),
                                            id_hint,
                                            "too_many_sessions",
                                            format!(
                                                "maximum concurrent sessions ({}) reached",
                                                ctx.config.max_sessions
                                            ),
                                        ));
                                        continue;
                                    }
                                    let slot_id = guard.allocate_slot_id();
                                    guard.slots.insert(
                                        req.session_id.clone(),
                                        SessionSlot::Running {
                                            slot_id,
                                            cancel: Arc::clone(&cancel),
                                        },
                                    );
                                    slot_id
                                };
                                enqueue(WorkerJob::Restore {
                                    req,
                                    payload: frame.payload,
                                    slot_id,
                                    id_hint,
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
                                let (taken_sess, slot_id) = {
                                    let mut guard = active
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    match guard.slots.get(&sid) {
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
                                            let slot_id = guard.allocate_slot_id();
                                            let Some(SessionSlot::Idle(s)) = guard.slots.insert(
                                                sid.clone(),
                                                SessionSlot::Running {
                                                    slot_id,
                                                    cancel: Arc::clone(&cancel),
                                                },
                                            ) else {
                                                unreachable!();
                                            };
                                            (s, slot_id)
                                        }
                                    }
                                };
                                enqueue(WorkerJob::Resume {
                                    sid,
                                    sess: taken_sess,
                                    slot_id,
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
                                let (taken_sess, slot_id) = {
                                    let mut guard = active
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    match guard.slots.get(&sid) {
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
                                            let slot_id = guard.allocate_slot_id();
                                            let Some(SessionSlot::Idle(s)) = guard.slots.insert(
                                                sid.clone(),
                                                SessionSlot::Running {
                                                    slot_id,
                                                    cancel: Arc::clone(&cancel),
                                                },
                                            ) else {
                                                unreachable!();
                                            };
                                            (s, slot_id)
                                        }
                                    }
                                };
                                enqueue(WorkerJob::Snapshot {
                                    sid,
                                    sess: taken_sess,
                                    slot_id,
                                    id_hint,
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
            for (k, slot) in guard.slots.drain() {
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
        let id_hint = frame.header.get("id").cloned();
        let Some(op) = frame.op() else {
            return vec![error_frame_with_id(
                None,
                id_hint,
                "invalid_request",
                "missing string `op` field in frame header",
            )];
        };

        match op {
            "ping" => vec![pong_frame(&self.codec, id_hint)],
            "check" => vec![op_check_with_ctx(self.ctx(), frame, provider)],
            "start" | "start_session" => vec![self.op_start(frame, provider)],
            "resume" => vec![self.op_resume(frame)],
            "snapshot" => vec![self.op_snapshot(frame)],
            "restore" => vec![self.op_restore(frame, provider)],
            "stop" | "stop_session" => {
                let sid_val = frame.header.get("session_id").and_then(|v| v.as_str());
                let Some(sid) = sid_val.filter(|s| !s.is_empty()) else {
                    return vec![error_frame_with_id(
                        sid_val,
                        id_hint,
                        "invalid_request",
                        "invalid stop request: missing non-empty string `session_id`",
                    )];
                };
                self.sessions.remove(sid);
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
                            return vec![error_frame_with_id(None, id_hint, "invalid_request", e)];
                        }
                    }
                    Vec::new()
                }
                Err(e) => vec![error_frame_with_id(
                    None,
                    id_hint,
                    "invalid_request",
                    format!("invalid module_reply: {e}"),
                )],
            },
            other => {
                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                vec![error_frame_with_id(
                    sid,
                    id_hint,
                    "invalid_request",
                    format!("unknown op `{other}`"),
                )]
            }
        }
    }

    fn op_start(&mut self, frame: RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let id_hint = frame.header.get("id").cloned();
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: StartReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame_with_id(
                    sid_hint.as_deref(),
                    id_hint,
                    "invalid_request",
                    format!("invalid start request: {e}"),
                );
            }
        };
        let sid = req.session_id.clone();

        if self.sessions.contains_key(&sid) {
            return error_frame_with_id(
                Some(&sid),
                id_hint,
                "session_exists",
                format!("session `{sid}` is already active"),
            );
        }
        if self.sessions.len() >= self.config.max_sessions {
            return error_frame_with_id(
                Some(&sid),
                id_hint,
                "too_many_sessions",
                format!(
                    "maximum concurrent sessions ({}) reached",
                    self.config.max_sessions
                ),
            );
        }

        let ctx = self.ctx();
        let sess = match build_start_session(ctx, req, frame.payload, provider) {
            Ok(s) => s,
            Err(mut err_frame) => {
                attach_optional_id(&mut err_frame.header, id_hint);
                return err_frame;
            }
        };
        let (sess_opt, resp_opt) = drive_session_loop(&sid, sess, None, None);
        match resp_opt {
            Some(mut resp) => {
                if let Some(s) = sess_opt {
                    self.sessions.insert(sid, s);
                }
                attach_optional_id(&mut resp.header, id_hint);
                resp
            }
            None => error_frame_with_id(Some(&sid), id_hint, "cancelled", "session cancelled"),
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
        let id_hint = frame.header.get("id").cloned();
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: SessionIdReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame_with_id(
                    sid_hint.as_deref(),
                    id_hint,
                    "invalid_request",
                    format!("invalid snapshot request: {e}"),
                );
            }
        };
        let sid = &req.session_id;
        let Some(sess) = self.sessions.get(sid) else {
            return error_frame_with_id(
                Some(sid),
                id_hint,
                "session_not_found",
                format!("session `{sid}` not found or already terminated"),
            );
        };
        build_snapshot_frame(sid, sess, id_hint)
    }

    fn op_restore(&mut self, frame: RawFrame, provider: &dyn ModuleProvider) -> RawFrame {
        let id_hint = frame.header.get("id").cloned();
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: RestoreReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame_with_id(
                    sid_hint.as_deref(),
                    id_hint,
                    "invalid_request",
                    format!("invalid restore request: {e}"),
                );
            }
        };
        let sid = req.session_id.clone();

        if self.sessions.contains_key(&sid) {
            return error_frame_with_id(
                Some(&sid),
                id_hint,
                "session_exists",
                format!("session `{sid}` is already active"),
            );
        }
        if self.sessions.len() >= self.config.max_sessions {
            return error_frame_with_id(
                Some(&sid),
                id_hint,
                "too_many_sessions",
                format!(
                    "maximum concurrent sessions ({}) reached",
                    self.config.max_sessions
                ),
            );
        }

        let ctx = self.ctx();
        let sess = match build_restore_session(ctx, req, frame.payload, provider) {
            Ok(s) => s,
            Err(mut err_frame) => {
                attach_optional_id(&mut err_frame.header, id_hint);
                return err_frame;
            }
        };
        let (sess_opt, resp_opt) = drive_session_loop(&sid, sess, None, None);
        match resp_opt {
            Some(mut resp) => {
                if let Some(s) = sess_opt {
                    self.sessions.insert(sid, s);
                }
                attach_optional_id(&mut resp.header, id_hint);
                resp
            }
            None => error_frame_with_id(Some(&sid), id_hint, "cancelled", "session cancelled"),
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
        .unwrap_or_else(|e| e.into_inner())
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
                .unwrap_or_else(|e| e.into_inner())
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
    let id_hint = frame.header.get("id").cloned();
    let req: OverlayCommitReq = match serde_json::from_value(frame.header) {
        Ok(r) => r,
        Err(e) => {
            return error_frame_with_id(
                None,
                id_hint,
                "invalid_request",
                format!("invalid overlay_commit request: {e}"),
            );
        }
    };
    match commit_manifest_to_with_options(
        ctx.blob_store.as_ref(),
        &req.manifest,
        &req.target_dir,
        CommitOptions {
            allow_vcs_metadata: req.allow_vcs_metadata,
        },
    ) {
        Ok(stats) => {
            let mut header = serde_json::json!({
                "op": "overlay_committed",
                "files_written": stats.files_written,
                "dirs_created": stats.dirs_created,
                "files_removed": stats.files_removed,
            });
            attach_optional_id(&mut header, id_hint);
            RawFrame::json(header)
        }
        Err(e) => error_frame_with_id(None, id_hint, "overlay_commit_error", e.to_string()),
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
            .unwrap_or_else(|e| e.into_inner())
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
                .unwrap_or_else(|e| e.into_inner())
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
            .unwrap_or_else(|e| e.into_inner())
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
            .unwrap_or_else(|e| e.into_inner())
            .insert(Some(post_key), hash.clone(), Arc::new(bc));
        return Ok((hash, bc_arc));
    }

    Err(error_frame(
        Some(sid),
        "invalid_request",
        "request requires `source`, `bytecode_hash`, or bytecode payload",
    ))
}

fn compute_deadline(sid: &str, max_time_ms: Option<u64>) -> Result<Option<Instant>, RawFrame> {
    match max_time_ms {
        None => Ok(None),
        Some(ms) => {
            if ms > i64::MAX as u64 {
                return Err(error_frame(
                    Some(sid),
                    "invalid_request",
                    format!("max_time_ms `{ms}` overflows maximum timeout"),
                ));
            }
            Instant::now()
                .checked_add(Duration::from_millis(ms))
                .map(Some)
                .ok_or_else(|| {
                    error_frame(
                        Some(sid),
                        "invalid_request",
                        format!("max_time_ms `{ms}` overflows host clock Instant"),
                    )
                })
        }
    }
}

fn attenuate_restored_vm_caps(vm: &mut Vm, profile: CapProfile, grant: &mut GrantConfig) {
    let eff_allow_exec = vm.allow_exec && grant.allow_exec && profile.has(CapProfile::EXEC);
    vm.allow_exec = eff_allow_exec;
    grant.allow_exec = eff_allow_exec;

    for entry in &mut vm.caps.entries {
        match entry {
            CapEntry::Cx {
                repo,
                work,
                agents,
                judge,
                exec,
                transcript,
                clock,
                rand,
                vc,
            } => {
                if !profile.has(CapProfile::REPO) {
                    *repo = CapId::DISABLED;
                }
                if !profile.has(CapProfile::WORK) {
                    *work = CapId::DISABLED;
                }
                if !profile.has(CapProfile::AGENTS) || !grant.allow_agents {
                    *agents = CapId::DISABLED;
                }
                if !profile.has(CapProfile::JUDGE) || !grant.allow_judge {
                    *judge = CapId::DISABLED;
                }
                if !profile.has(CapProfile::EXEC) {
                    *exec = CapId::DISABLED;
                }
                if !profile.has(CapProfile::TRANSCRIPT) || !grant.allow_transcript {
                    *transcript = CapId::DISABLED;
                }
                if !profile.has(CapProfile::CLOCK) || !grant.allow_clock {
                    *clock = CapId::DISABLED;
                }
                if !profile.has(CapProfile::RAND) || !grant.allow_rand {
                    *rand = CapId::DISABLED;
                }
                if !profile.has(CapProfile::VC) || !grant.allow_vc {
                    *vc = CapId::DISABLED;
                }
            }
            CapEntry::Exec { allowed, .. } => {
                *allowed = *allowed && eff_allow_exec;
            }
            CapEntry::VcRepo { writable, .. } | CapEntry::VcTree { writable, .. } => {
                *writable = *writable && profile.allows_vc_write() && grant.allow_vc;
            }
            _ => {}
        }
    }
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
            .unwrap_or_else(|e| e.into_inner())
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

    let replay_session = parse_start_replay_log(ctx, &sid, &bytecode_hash, req.replay_log)?;

    let record_replay_log = req
        .record_replay_log
        .unwrap_or(ctx.config.default_record_replay_log || ctx.config.vc_replay_by_object_id);

    let repo_root = profile
        .has(CapProfile::REPO)
        .then(|| req.grant.repo_dir.clone())
        .flatten();
    let work_root = profile
        .has(CapProfile::WORK)
        .then(|| req.grant.work_dir.clone())
        .flatten();
    let allow_clock = req.grant.allow_clock && profile.has(CapProfile::CLOCK);
    let allow_rand = req.grant.allow_rand && profile.has(CapProfile::RAND);

    let mut local_caps = LocalCaps::new(LocalCapsConfig {
        repo_root,
        work_root,
        clock_seed: req.clock_seed,
        rand_seed: req.rand_seed,
        allow_clock,
        allow_rand,
        record_replay_log,
    })
    .and_then(|caps| caps.with_fs_grant(req.grant.fs.clone()))
    .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?;

    if profile.has(CapProfile::WORK)
        && let Some(ref ov_cfg) = req.grant.work_overlay
    {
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
        .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?
        .with_allow_vcs_metadata(ov_cfg.allow_vcs_metadata);
        local_caps = local_caps.with_work_overlay(overlay);
    }

    let vm_limits = host_limits_to_vm_limits(&req.limits);

    let vm = Vm::new_with_profile(
        Arc::clone(&bc_module),
        profile,
        req.grant.allow_exec,
        vm_limits,
    )
    .map_err(|e| error_frame(Some(&sid), "vm_error", e.to_string()))?;

    let deadline = compute_deadline(&sid, req.limits.max_time_ms)?;

    let _ = bytecode_hash;
    Ok(SessionState {
        vm_instance_id: alloc_vm_instance_id(ctx.next_vm_instance_id),
        vm,
        local_caps,
        grant: req.grant,
        profile,
        deadline,
        pending_brain_req: None,
        next_call_seq: 0,
        active_call_id: None,
        limit_exhausted: None,
        replay_session,
    })
}

fn parse_start_replay_log(
    ctx: ServerCtx<'_>,
    sid: &str,
    bytecode_hash: &str,
    raw: Option<JsonValue>,
) -> Result<Option<tine_snap::ReplaySession>, RawFrame> {
    let Some(val) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let log = match val {
        JsonValue::String(jsonl) => {
            let (hdr_opt, log) = tine_snap::read_replay_jsonl_with_header(&jsonl).map_err(|e| {
                error_frame(
                    Some(sid),
                    "invalid_request",
                    format!("invalid replay_log JSONL in start: {e}"),
                )
            })?;
            if let Some(hdr) = hdr_opt
                && hdr.bytecode_hash != bytecode_hash
            {
                return Err(error_frame(
                    Some(sid),
                    "replay_error",
                    format!(
                        "replay bytecode hash `{bytecode_hash}` differs from recorded header `{}`",
                        hdr.bytecode_hash
                    ),
                ));
            }
            log
        }
        other => serde_json::from_value::<HostCallLog>(other).map_err(|e| {
            error_frame(
                Some(sid),
                "invalid_request",
                format!("invalid replay_log in start: {e}"),
            )
        })?,
    };
    let hydrated = hydrate_vc_replay_log(&log, ctx.blob_store.as_ref()).map_err(|e| {
        error_frame(
            Some(sid),
            "replay_error",
            format!("failed to hydrate vc replay log: {e}"),
        )
    })?;
    Ok(Some(tine_snap::ReplaySession::new(hydrated)))
}

fn build_restore_session(
    ctx: ServerCtx<'_>,
    mut req: RestoreReq,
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
                .unwrap_or_else(|e| e.into_inner())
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
    let restored_vm_limits = host_limits_to_vm_limits(&req.limits);
    let limit_res = if vm.finished {
        if vm.frames.is_empty() {
            return Err(error_frame(
                Some(&sid),
                "snapshot_mismatch",
                "snapshot restore rejected: VM already finished",
            ));
        }
        if restored_vm_limits.max_fuel <= vm.limits.max_fuel
            && restored_vm_limits.max_memory_bytes <= vm.limits.max_memory_bytes
        {
            return Err(error_frame(
                Some(&sid),
                "snapshot_mismatch",
                "snapshot restore rejected: finished snapshot requires raised fuel or memory limits",
            ));
        }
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

    attenuate_restored_vm_caps(&mut vm, profile, &mut req.grant);

    let clock_ms = req.clock_ms.unwrap_or(req.clock_seed);
    let rng_state = match req.rng_state.as_ref() {
        None | Some(JsonValue::Null) => req.rand_seed,
        Some(val) => val
            .as_u64()
            .or_else(|| {
                val.as_str().and_then(|s| {
                    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                        s.parse::<u64>().ok()
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| {
                error_frame(
                    Some(&sid),
                    "invalid_request",
                    "invalid `rng_state` in restore: expected u64 or decimal u64 string",
                )
            })?,
    };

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

    let repo_root = profile
        .has(CapProfile::REPO)
        .then(|| req.grant.repo_dir.clone())
        .flatten();
    let work_root = profile
        .has(CapProfile::WORK)
        .then(|| req.grant.work_dir.clone())
        .flatten();
    let allow_clock = req.grant.allow_clock && profile.has(CapProfile::CLOCK);
    let allow_rand = req.grant.allow_rand && profile.has(CapProfile::RAND);

    let mut local_caps = LocalCaps::from_restored_with_recording(
        repo_root,
        work_root,
        clock_ms,
        rng_state,
        allow_clock,
        allow_rand,
        restored_log,
        record_replay_log,
    )
    .and_then(|caps| caps.with_fs_grant(req.grant.fs.clone()))
    .map_err(|e| error_frame(Some(&sid), "grant_error", e.to_string()))?;

    if req.work_overlay.is_some()
        || (profile.has(CapProfile::WORK) && req.grant.work_overlay.is_some())
    {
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
            OverlayFs::from_manifest_with_vcs_policy(
                &base_dir,
                ctx.blob_store.clone(),
                manifest,
                ov_cfg.max_bytes,
                ov_cfg.max_entries,
                ov_cfg.verify_base_hash,
                ov_cfg.allow_vcs_metadata,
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
            .with_allow_vcs_metadata(ov_cfg.allow_vcs_metadata)
        };
        local_caps = local_caps.with_work_overlay(overlay);
    }

    let deadline = compute_deadline(&sid, req.limits.max_time_ms)?;
    let pending_brain_req = if record_replay_log {
        vm.pending_host_call
            .as_ref()
            .map(|p| p.request.to_host_request())
    } else {
        None
    };

    Ok(SessionState {
        vm_instance_id: alloc_vm_instance_id(ctx.next_vm_instance_id),
        vm,
        local_caps,
        grant: req.grant,
        profile,
        deadline,
        pending_brain_req,
        next_call_seq: 0,
        active_call_id: None,
        limit_exhausted: None,
        replay_session: None,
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
            let mut out = serde_json::Map::new();
            out.insert("ok".to_string(), JsonValue::Bool(true));
            if let Some(val) = obj.get("result").or_else(|| obj.get("value")) {
                out.insert("value".to_string(), val.clone());
            }
            if let Some(bip) = obj.get("bytes_in_payload") {
                out.insert("bytes_in_payload".to_string(), bip.clone());
            }
            if let Some(oid) = obj.get("object_id") {
                out.insert("object_id".to_string(), oid.clone());
            }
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
    let vm_instance_id = sess.vm_instance_id.clone();
    if let Some(limit_kind) = sess.limit_exhausted {
        let mut err = error_frame_with_id(
            Some(sid),
            id_hint,
            "limit_exhausted",
            format!(
                "session `{sid}` stopped at recoverable `{}` limit; snapshot and restore with raised limits to continue",
                limit_kind_str(limit_kind)
            ),
        );
        attach_session_meta(&mut err.header, &vm_instance_id, false);
        return ResumeOutcome::KeepIdle(err);
    }
    if let Some(req_call_id) = call_id
        && sess.pending_vm_call().is_some()
        && sess.active_call_id.as_deref() != Some(req_call_id)
    {
        let expected = sess.active_call_id.as_deref().unwrap_or("<none>");
        let mut err = error_frame_with_id(
            Some(sid),
            id_hint,
            "call_id_mismatch",
            format!(
                "resume call_id mismatch for session `{sid}`: expected `{expected}`, got `{req_call_id}`"
            ),
        );
        attach_session_meta(&mut err.header, &vm_instance_id, false);
        return ResumeOutcome::KeepIdle(err);
    }
    match resume_session_once(ctx, sid, sess, raw_reply, payload, cancel) {
        Ok(outcome) => {
            sess.active_call_id = None;
            ResumeOutcome::Continue(outcome)
        }
        Err(mut err) => {
            attach_optional_id(&mut err.header, id_hint);
            attach_session_meta(&mut err.header, &vm_instance_id, true);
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

    // Convert to `TineJsonValue` and validate BOTH envelope and inner method schema
    // BEFORE touching `record_external` or VM state so non-representable `u64 > i64::MAX`
    // fails closed cleanly as `bad_reply`.
    let tine_raw = TineJsonValue::from_serde_json(raw_reply.clone());
    let parsed = match validate_host_reply(&cap, &method, &tine_raw, has_raw_payload, opts) {
        Ok(p) => p,
        Err(ReplyDecodeError::BadReply(msg)) => {
            return Err(error_frame(Some(sid), "bad_reply", msg));
        }
        Err(e @ ReplyDecodeError::GuestError { .. }) => {
            let guest_err: Result<TineJsonValue, TineError> = Err(e.into_tine_error());
            return commit_vm_reply_and_record(
                ctx,
                sid,
                sess,
                guest_err.clone(),
                None,
                guest_err,
                is_recording,
                cancel,
            );
        }
    };

    match parsed {
        ParsedHostReply::VcReadRawPayload { object_id } => {
            let log_reply_val = if ctx.config.vc_replay_by_object_id {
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
                if is_recording {
                    let mut compact = BTreeMap::new();
                    compact.insert(
                        "object_id".to_string(),
                        TineJsonValue::String(actual_hash),
                    );
                    TineJsonValue::Object(compact)
                } else {
                    TineJsonValue::Null
                }
            } else if is_recording {
                let mut m = BTreeMap::new();
                if let Some(oid) = object_id {
                    m.insert("object_id".to_string(), TineJsonValue::String(oid));
                }
                m.insert(
                    "bytes_b64".to_string(),
                    TineJsonValue::String(tine_std::reply_schema::encode_base64(&payload)),
                );
                TineJsonValue::Object(m)
            } else {
                TineJsonValue::Null
            };

            commit_vm_reply_and_record(
                ctx,
                sid,
                sess,
                Ok(TineJsonValue::Null),
                Some(payload),
                Ok(log_reply_val),
                is_recording,
                cancel,
            )
        }
        ParsedHostReply::Value(val) => {
            let tine_val = val.clone();
            let mut recorded_override: Option<Result<TineJsonValue, TineError>> = None;
            if ctx.config.vc_replay_by_object_id
                && cap == "vc"
                && method == "read"
                && let TineJsonValue::Object(ref map) = tine_val
                && let Some(TineJsonValue::String(oid)) = map.get("object_id")
                && let Some(raw_bytes) = (match (map.get("bytes"), map.get("bytes_b64")) {
                    (Some(TineJsonValue::Array(arr)), None) => {
                        let mut buf = Vec::with_capacity(arr.len());
                        for item in arr {
                            let Some(b) = item.as_u64().and_then(|u| u8::try_from(u).ok()) else {
                                return Err(error_frame(
                                    Some(sid),
                                    "bad_reply",
                                    "vc.read: expected u8 byte array, got invalid byte",
                                ));
                            };
                            buf.push(b);
                        }
                        Some(buf)
                    }
                    (None, Some(TineJsonValue::String(b64))) => {
                        let buf = tine_std::reply_schema::decode_base64(b64).map_err(|e| {
                            error_frame(
                                Some(sid),
                                "bad_reply",
                                format!("vc.read: invalid base64 in `bytes_b64`: {e}"),
                            )
                        })?;
                        Some(buf)
                    }
                    _ => None,
                })
            {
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
            let log_reply = recorded_override.unwrap_or_else(|| reply.clone());
            commit_vm_reply_and_record(
                ctx,
                sid,
                sess,
                reply,
                None,
                log_reply,
                is_recording,
                cancel,
            )
        }
    }
}

fn compact_vc_commit_args_for_replay(
    args: &mut TineJsonValue,
    store: &dyn OverlayBlobStore,
) -> Result<(), String> {
    let Some(edits) = args
        .as_object_mut()
        .and_then(|m| m.get_mut("edits"))
        .and_then(|v| v.as_array_mut())
    else {
        return Ok(());
    };
    for edit in edits {
        let Some(edit_map) = edit.as_object_mut() else {
            continue;
        };
        if matches!(edit_map.get("content"), Some(TineJsonValue::Array(_))) {
            let Some(TineJsonValue::Array(arr)) = edit_map.remove("content") else {
                unreachable!();
            };
            let mut raw = Vec::with_capacity(arr.len());
            for v in arr {
                let Some(b) = v.as_u64().and_then(|u| u8::try_from(u).ok()) else {
                    return Err("vc.commit replay edit byte out of range".to_string());
                };
                raw.push(b);
            }
            let oid = store.put(&raw).map_err(|e| e.to_string())?;
            edit_map.insert(
                "content_object_id".to_string(),
                TineJsonValue::String(oid),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn commit_vm_reply_and_record(
    ctx: ServerCtx<'_>,
    sid: &str,
    sess: &mut SessionState,
    reply: Result<TineJsonValue, TineError>,
    payload: Option<Vec<u8>>,
    log_result: Result<TineJsonValue, TineError>,
    is_recording: bool,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<VmOutcome, RawFrame> {
    match sess.apply_reply_step(reply, payload, cancel.clone()) {
        Ok(chained_opt) => {
            if is_recording && let Some(mut pending_req) = sess.take_pending_host_request() {
                if ctx.config.vc_replay_by_object_id
                    && pending_req.capability == "vc"
                    && pending_req.method == "commit"
                    && let Err(e) =
                        compact_vc_commit_args_for_replay(&mut pending_req.args, ctx.blob_store.as_ref())
                {
                    return Err(error_frame(Some(sid), "blob_store_error", e));
                }
                sess.local_caps.record_external(pending_req, log_result);
            } else {
                sess.pending_brain_req = None;
            }
            match chained_opt {
                Some(outcome) => Ok(outcome),
                None => Ok(sess.run_vm(cancel)),
            }
        }
        Err(VmOutcome::Error(VmError::BadReply(msg))) => {
            Err(error_frame(Some(sid), "bad_reply", msg))
        }
        Err(VmOutcome::Error(e)) => Err(error_frame(Some(sid), "vm_error", e.to_string())),
        Err(outcome) => Ok(outcome),
    }
}

fn build_snapshot_frame(sid: &str, sess: &SessionState, id_hint: Option<JsonValue>) -> RawFrame {
    let bytes = match tine_snap::snapshot_vm(&sess.vm) {
        Ok(b) => b,
        Err(e) => return error_frame_with_id(Some(sid), id_hint, "snapshot_error", e.to_string()),
    };

    let meta = match tine_snap::inspect(&bytes) {
        Ok(m) => m,
        Err(e) => return error_frame_with_id(Some(sid), id_hint, "snapshot_error", e.to_string()),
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
    attach_optional_id(&mut header, id_hint);
    RawFrame::new(header, bytes)
}

fn split_vc_commit_wire_payload(args: &mut JsonValue) -> Result<Vec<u8>, String> {
    let Some(edits) = args.get_mut("edits").and_then(|v| v.as_array_mut()) else {
        return Err("vc.commit missing `edits` array".to_string());
    };
    let mut payload = Vec::new();
    for (i, edit) in edits.iter_mut().enumerate() {
        let Some(obj) = edit.as_object_mut() else {
            return Err(format!("vc.commit edit[{i}] is not an object"));
        };
        match obj.get("content") {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Array(_)) => {
                let Some(JsonValue::Array(arr)) = obj.remove("content") else {
                    unreachable!();
                };
                let offset = payload.len();
                let len = arr.len();
                payload.reserve(len);
                for (j, v) in arr.into_iter().enumerate() {
                    let b = v
                        .as_u64()
                        .and_then(|u| u8::try_from(u).ok())
                        .ok_or_else(|| {
                            format!("vc.commit edit[{i}].content[{j}] is not a valid u8")
                        })?;
                    payload.push(b);
                }
                obj.insert("content_offset".to_string(), JsonValue::from(offset as u64));
                obj.insert("content_len".to_string(), JsonValue::from(len as u64));
            }
            Some(other) => {
                return Err(format!(
                    "vc.commit edit[{i}].content expected byte array or null, got {other}"
                ));
            }
        }
    }
    Ok(payload)
}

fn authorize_host_call(sess: &SessionState, req: &tine_vm::HostCallRequest) -> Option<String> {
    match req.capability.as_str() {
        "repo" => {
            if !sess.profile.has(CapProfile::REPO) {
                Some("cx.repo is not granted for this session".to_string())
            } else {
                None
            }
        }
        "work" => {
            if !sess.profile.has(CapProfile::WORK) {
                Some("cx.work is not granted for this session".to_string())
            } else {
                None
            }
        }
        "clock" => {
            if !sess.grant.allow_clock || !sess.profile.has(CapProfile::CLOCK) {
                Some("cx.clock is not granted for this session".to_string())
            } else {
                None
            }
        }
        "rand" => {
            if !sess.grant.allow_rand || !sess.profile.has(CapProfile::RAND) {
                Some("cx.rand is not granted for this session".to_string())
            } else {
                None
            }
        }
        "exec" => {
            if !sess.grant.allow_exec || !sess.profile.has(CapProfile::EXEC) {
                Some("cx.exec is not granted at Tier 0".to_string())
            } else {
                None
            }
        }
        "judge" => {
            if !sess.grant.allow_judge || !sess.profile.has(CapProfile::JUDGE) {
                Some("cx.judge is not granted for this session".to_string())
            } else {
                None
            }
        }
        "transcript" => {
            if !sess.grant.allow_transcript || !sess.profile.has(CapProfile::TRANSCRIPT) {
                Some("cx.transcript is not granted for this session".to_string())
            } else {
                None
            }
        }
        "agents" => {
            if !sess.grant.allow_agents || !sess.profile.has(CapProfile::AGENTS) {
                Some("cx.agents is not granted for this session".to_string())
            } else if req.method == "spawn" {
                let args_json = req.args.to_serde_json();
                authorize_spawn_grants(sess, &args_json).err()
            } else {
                None
            }
        }
        "vc" => {
            if !sess.grant.allow_vc || !sess.profile.has(CapProfile::VC) {
                Some("cx.vc is not granted for this session".to_string())
            } else {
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
                    Some(format!("cannot {} using a read-only vc handle", req.method))
                } else if let Some(ref vc_grant) = sess.grant.vc {
                    vc_grant.authorize(&req.method, &args_json).err()
                } else {
                    None
                }
            }
        }
        other => Some(format!("unknown capability `{other}`")),
    }
}

fn alloc_vm_instance_id(counter: &AtomicU64) -> String {
    let id = counter.fetch_add(1, Ordering::Relaxed);
    format!("vm-{id}")
}

fn attach_session_meta(header: &mut JsonValue, vm_instance_id: &str, slot_evicted: bool) {
    if let Some(obj) = header.as_object_mut() {
        obj.insert(
            "vm_instance_id".to_string(),
            JsonValue::String(vm_instance_id.to_string()),
        );
        obj.insert("slot_evicted".to_string(), JsonValue::Bool(slot_evicted));
    }
}

fn drive_session_loop(
    sid: &str,
    sess: SessionState,
    next_outcome: Option<VmOutcome>,
    cancel: Option<Arc<AtomicBool>>,
) -> (Option<SessionState>, Option<RawFrame>) {
    let vm_instance_id = sess.vm_instance_id.clone();
    let (next_sess, mut frame_opt) = drive_session_loop_inner(sid, sess, next_outcome, cancel);
    if let Some(ref mut frame) = frame_opt
        && matches!(frame.op(), Some("done" | "limit" | "error"))
    {
        attach_session_meta(&mut frame.header, &vm_instance_id, next_sess.is_none());
    }
    (next_sess, frame_opt)
}

fn drive_session_loop_inner(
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
            sess.run_vm(cancel.clone())
        };

        match outcome {
            VmOutcome::HostCall(req) => {
                if let Some(ref replay) = sess.replay_session {
                    match replay.next_reply(&req) {
                        Ok(reply) => {
                            if sess.local_caps.is_recording() {
                                sess.local_caps
                                    .record_external(req.to_host_request(), reply.clone());
                            }
                            next_outcome = Some(sess.resume_vm_with_payload(
                                reply,
                                None,
                                cancel.clone(),
                            ));
                            continue;
                        }
                        Err(e) => {
                            return (
                                None,
                                Some(error_frame(Some(sid), "replay_error", e.to_string())),
                            );
                        }
                    }
                }

                if let Some(reason) = authorize_host_call(&sess, &req) {
                    let err = Err(TineError::PermissionDenied(reason));
                    match sess.apply_reply_step(err.clone(), None, cancel.clone()) {
                        Ok(Some(chained)) => {
                            if sess.local_caps.is_recording() {
                                sess.local_caps.record_external(req.to_host_request(), err);
                            }
                            next_outcome = Some(chained);
                        }
                        Ok(None) => {
                            if sess.local_caps.is_recording() {
                                sess.local_caps.record_external(req.to_host_request(), err);
                            }
                        }
                        Err(err_outcome) => {
                            next_outcome = Some(err_outcome);
                        }
                    }
                    continue;
                }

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

                sess.next_call_seq += 1;
                let call_id = format!("call-{}", sess.next_call_seq);
                sess.active_call_id = Some(call_id.clone());
                sess.limit_exhausted = None;

                let mut args_json = req.args.to_serde_json();
                let cap = req.capability.clone();
                let method = req.method.clone();
                let mut payload = req.payload;
                sess.pending_brain_req = if sess.local_caps.is_recording() {
                    Some(tine_std::host::HostRequest {
                        capability: cap.clone(),
                        method: method.clone(),
                        args: req.args,
                    })
                } else {
                    None
                };
                if cap == "vc" && method == "commit" {
                    match split_vc_commit_wire_payload(&mut args_json) {
                        Ok(split_payload) => payload = split_payload,
                        Err(msg) => {
                            return (None, Some(error_frame(Some(sid), "vm_error", msg)));
                        }
                    }
                }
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
                if let Some(ref replay) = sess.replay_session
                    && !replay.is_exhausted()
                {
                    return (
                        None,
                        Some(error_frame(
                            Some(sid),
                            "replay_error",
                            format!(
                                "replay log not exhausted: {} of {} record(s) remaining",
                                replay.remaining(),
                                replay.len()
                            ),
                        )),
                    );
                }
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

    fn apply_reply_step(
        &mut self,
        reply: Result<TineJsonValue, TineError>,
        payload: Option<Vec<u8>>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Option<VmOutcome>, VmOutcome> {
        self.vm.set_cancel_flag(cancel);
        self.vm.set_deadline(self.deadline);
        let res = self.vm.resume_reply_step(reply, payload);
        self.vm.set_cancel_flag(None);
        res
    }

    fn run_vm(&mut self, cancel: Option<Arc<AtomicBool>>) -> VmOutcome {
        self.vm.set_cancel_flag(cancel);
        self.vm.set_deadline(self.deadline);
        let out = self.vm.run();
        self.vm.set_cancel_flag(None);
        out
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
    if let Some(profile_val) = args.get("profile")
        && !profile_val.is_null()
    {
        let profile_str = profile_val
            .as_str()
            .ok_or_else(|| "invalid `profile` in agents.spawn: expected string".to_string())?;
        let child_profile = CapProfile::from_name(profile_str)
            .map_err(|e| format!("invalid `profile` in agents.spawn: {e}"))?;
        if (child_profile.bits() & !sess.profile.bits()) != 0 {
            return Err(format!(
                "cannot widen child capability profile `{child_profile}` beyond parent `{}`",
                sess.profile
            ));
        }
        if child_profile.has(CapProfile::VC_WRITE) && !sess.profile.allows_vc_write() {
            return Err(format!(
                "cannot grant vc-write in child profile `{child_profile}` under parent `{}`",
                sess.profile
            ));
        }
    }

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
                    let repo_opt = match item.get("repo") {
                        None | Some(JsonValue::Null) => None,
                        Some(JsonValue::String(s)) if !s.is_empty() => Some(s.as_str()),
                        Some(JsonValue::String(_)) => {
                            return Err("empty `repo` in vc spawn grant".to_string());
                        }
                        Some(_) => {
                            return Err("non-string `repo` in vc spawn grant".to_string());
                        }
                    };
                    if !vc_grant.repos.is_empty() && repo_opt.is_none() {
                        return Err("missing non-empty `repo` in vc spawn grant".to_string());
                    }
                    let root = item.get("root").and_then(|v| v.as_str()).unwrap_or(".");
                    let norm_root = tine_proto::normalize_relative_path(root)?;
                    let mut auth_args = serde_json::Map::new();
                    if let Some(repo) = repo_opt {
                        auth_args.insert("repo".to_string(), JsonValue::String(repo.to_string()));
                    }
                    if writable {
                        auth_args.insert("root".to_string(), JsonValue::String(norm_root));
                        auth_args.insert("writable".to_string(), JsonValue::Bool(true));
                        vc_grant.authorize("submit", &JsonValue::Object(auth_args))?;
                    } else if norm_root == "." {
                        auth_args.insert("root".to_string(), JsonValue::String(".".to_string()));
                        vc_grant.authorize("status", &JsonValue::Object(auth_args))?;
                    } else {
                        auth_args.insert("path".to_string(), JsonValue::String(norm_root));
                        vc_grant.authorize("subdir", &JsonValue::Object(auth_args))?;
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
            replay_log: None,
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
