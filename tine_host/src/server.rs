//! Appendix A.4 `eh-tine` protocol multiplexer (`check`, `start`, `resume`, `snapshot`,
//! `restore`, `stop`, `module_get`/`module_reply`) over §2.2 framed streams.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tine_bc::BcModule;
use tine_check::{CheckOptions, ModuleProvider, check_source_with_provider};
pub use tine_proto::{CapProfile, CheckDiagnostic, GrantConfig, HostLimits, VcGrantConfig};
use tine_proto::{
    CheckReq, ModuleReplyMsg, OverlayCommitReq, RestoreReq, ResumeReplyMsg, ResumeReq,
    SessionIdReq, StartReq,
};
use tine_std::error::TineError;
use tine_std::host::HostCallLog;
use tine_std::json::Value as TineJsonValue;
use tine_vm::{
    CapTable, FnExecMode, LimitKind, MeteredHeap, PathTable, Vm, VmLimits, VmOutcome,
    VmSnapshotData, value::CapId,
};

use crate::fastpath::{FastPathConfig, FastPathManager, SourceBundle};
use crate::frame::{FrameCodec, FrameError, FrameLimits, RawFrame};
use crate::local_caps::{LocalCaps, LocalCapsConfig, is_local_capability};
use crate::modules::{ModuleEntry, ModuleRegistry};
use crate::overlay::{
    FsBlobStore, MemoryBlobStore, OverlayBlobStore, OverlayFs, OverlayRestoreError,
    commit_manifest_to, validate_blake3_hash,
};

/// Default bounded LRU capacity for compiled [`BcModule`] entries.
pub const DEFAULT_BYTECODE_CACHE_CAPACITY: usize = 256;

fn default_bytecode_cache_capacity() -> usize {
    DEFAULT_BYTECODE_CACHE_CAPACITY
}

/// Configuration for [`HostServer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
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
            fastpath: FastPathConfig::default(),
            blob_store_dir: None,
            auto_promote_fastpath: false,
            wait_fastpath_on_done: false,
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

enum SessionVm {
    /// Standard VM execution when no functions in `PathTable` use `FnExecMode::Compiled`.
    Direct(Vm<'static>),
    /// Fast-path-enabled VM stored as detached `VmSnapshotData` between suspensions so a
    /// scoped [`crate::fastpath::HostFastPathHandler`] can be attached during each run slice.
    WithFastPath {
        module: Arc<BcModule>,
        data: VmSnapshotData,
        fn_keys: HashMap<u32, String>,
    },
}

struct SessionState {
    vm: SessionVm,
    local_caps: LocalCaps,
    grant: GrantConfig,
    profile: CapProfile,
    bundle: Option<SourceBundle>,
    bytecode_hash: String,
    deadline: Option<Instant>,
    pending_brain_req: Option<tine_std::host::HostRequest>,
}

#[derive(Clone, Copy)]
struct ServerCtx<'a> {
    config: &'a HostServerConfig,
    modules: &'a ModuleRegistry,
    fastpath: &'a FastPathManager,
    blob_store: &'a Arc<dyn OverlayBlobStore>,
    bytecode_cache: &'a Mutex<BytecodeCache>,
}

/// Stateful Appendix A.4 protocol multiplexer managing concurrent Tine sessions.
pub struct HostServer {
    codec: FrameCodec,
    config: HostServerConfig,
    modules: ModuleRegistry,
    fastpath: FastPathManager,
    blob_store: Arc<dyn OverlayBlobStore>,
    bytecode_cache: Arc<Mutex<BytecodeCache>>,
    sessions: HashMap<String, SessionState>,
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
        let cache_cap = config.bytecode_cache_capacity;
        Self {
            codec,
            config,
            modules,
            fastpath,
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
            .map(|sess| Arc::strong_count(sess.vm.module_arc()))
    }

    /// Returns `Some(true)` if an idle session holds a retained `SourceBundle`.
    pub fn session_has_source_bundle(&self, session_id: &str) -> Option<bool> {
        self.sessions
            .get(session_id)
            .map(|sess| sess.bundle.is_some())
    }

    fn ctx(&self) -> ServerCtx<'_> {
        ServerCtx {
            config: &self.config,
            modules: &self.modules,
            fastpath: &self.fastpath,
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
            fastpath: &self.fastpath,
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
                req: ResumeReq,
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
                    if let Err(_err) = codec.write_frame(writer, &resp.header, &resp.payload) {
                        // On abrupt pipe disconnect (e.g., BrokenPipe), preempt active VMs so
                        // workers don't spin without a consumer, then drain remaining queued frames.
                        if let Ok(guard) = active_for_writer.lock() {
                            for slot in guard.values() {
                                if let SessionSlot::Running { cancel } = slot {
                                    cancel.store(true, Ordering::Release);
                                }
                            }
                        }
                        break;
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
                                            ctx,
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
                                            ctx,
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
                                req,
                                payload,
                                cancel,
                            } => {
                                if cancel.load(Ordering::Acquire) {
                                    active_ref.lock().expect("active lock").remove(&sid);
                                    continue;
                                }
                                match resume_session_once(
                                    ctx,
                                    &sid,
                                    &mut sess,
                                    req.reply,
                                    payload,
                                    Some(Arc::clone(&cancel)),
                                ) {
                                    Err(err_frame) => {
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
                                    Ok(initial_outcome) => {
                                        let (sess_opt, frame_opt) = drive_session_loop(
                                            ctx,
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
                match codec.read_frame_opt(reader) {
                    Ok(None) => {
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
                    Err(e) => {
                        // Framing/IO error: cancel all running sessions, abort queue, wake waiters.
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
                        break Err(e);
                    }
                    Ok(Some(frame)) => {
                        let Some(op) = frame.op() else {
                            let _ = out_tx.send(error_frame(
                                None,
                                "invalid_request",
                                "missing string `op` field in frame header",
                            ));
                            continue;
                        };
                        match op {
                            "stop" => {
                                if let Some(sid) =
                                    frame.header.get("session_id").and_then(|v| v.as_str())
                                {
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
                                            let _ = out_tx.send(error_frame(
                                                None,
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
                                    let _ = out_tx.send(error_frame(
                                        None,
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
                            "start" => {
                                let sid_hint = frame
                                    .header
                                    .get("session_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                let req: StartReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame(
                                            sid_hint.as_deref(),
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
                                        let _ = out_tx.send(error_frame(
                                            Some(&sid),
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
                                let sid_hint = frame
                                    .header
                                    .get("session_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                let req: RestoreReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame(
                                            sid_hint.as_deref(),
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
                                        let _ = out_tx.send(error_frame(
                                            Some(&sid),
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
                                let sid_hint = frame
                                    .header
                                    .get("session_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                let req: ResumeReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame(
                                            sid_hint.as_deref(),
                                            "invalid_request",
                                            format!("invalid resume request: {e}"),
                                        ));
                                        continue;
                                    }
                                };
                                let sid = req.session_id.clone();
                                let cancel = Arc::new(AtomicBool::new(false));
                                let taken_sess = {
                                    let mut guard = active.lock().expect("active lock");
                                    match guard.get(&sid) {
                                        None => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame(
                                                Some(&sid),
                                                "session_not_found",
                                                format!(
                                                    "session `{sid}` not found or already terminated"
                                                ),
                                            ));
                                            continue;
                                        }
                                        Some(SessionSlot::Running { .. }) => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame(
                                                Some(&sid),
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
                                    req,
                                    payload: frame.payload,
                                    cancel,
                                });
                            }
                            "snapshot" => {
                                let sid_hint = frame
                                    .header
                                    .get("session_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                let req: SessionIdReq = match serde_json::from_value(frame.header) {
                                    Ok(r) => r,
                                    Err(e) => {
                                        let _ = out_tx.send(error_frame(
                                            sid_hint.as_deref(),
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
                                            let _ = out_tx.send(error_frame(
                                                Some(&sid),
                                                "session_not_found",
                                                format!(
                                                    "session `{sid}` not found or already terminated"
                                                ),
                                            ));
                                            continue;
                                        }
                                        Some(SessionSlot::Running { .. }) => {
                                            drop(guard);
                                            let _ = out_tx.send(error_frame(
                                                Some(&sid),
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
                                let sid = frame.header.get("session_id").and_then(|v| v.as_str());
                                let _ = out_tx.send(error_frame(
                                    sid,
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
            "check" => vec![op_check_with_ctx(self.ctx(), frame, provider)],
            "start" => vec![self.op_start(frame, provider)],
            "resume" => vec![self.op_resume(frame)],
            "snapshot" => vec![self.op_snapshot(frame)],
            "restore" => vec![self.op_restore(frame, provider)],
            "stop" => {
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
        let (sess_opt, resp_opt) = drive_session_loop(ctx, &sid, sess, None, None);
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
        let sid_hint = frame
            .header
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let req: ResumeReq = match serde_json::from_value(frame.header) {
            Ok(r) => r,
            Err(e) => {
                return error_frame(
                    sid_hint.as_deref(),
                    "invalid_request",
                    format!("invalid resume request: {e}"),
                );
            }
        };
        let sid = req.session_id;

        let Some(mut sess) = self.sessions.remove(&sid) else {
            return error_frame(
                Some(&sid),
                "session_not_found",
                format!("session `{sid}` not found or already terminated"),
            );
        };

        let ctx = self.ctx();
        match resume_session_once(ctx, &sid, &mut sess, req.reply, frame.payload, None) {
            Err(err_frame) => {
                self.sessions.insert(sid, sess);
                err_frame
            }
            Ok(initial_outcome) => {
                let (sess_opt, resp_opt) =
                    drive_session_loop(ctx, &sid, sess, Some(initial_outcome), None);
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
        let (sess_opt, resp_opt) = drive_session_loop(ctx, &sid, sess, None, None);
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
    let req: CheckReq = match serde_json::from_value(frame.header) {
        Ok(r) => r,
        Err(e) => {
            return error_frame(
                None,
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
        "message": msg,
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
    let bundle = if ctx.fastpath.config().enabled {
        req.source.map(|main_source| SourceBundle {
            main_source,
            lib_sources: ctx.modules.source_map(),
        })
    } else {
        None
    };

    let mut vm = Vm::new_with_profile(
        Arc::clone(&bc_module),
        profile,
        req.grant.allow_exec,
        vm_limits,
    )
    .map_err(|e| error_frame(Some(&sid), "vm_error", e.to_string()))?;
    vm.set_binary_vc_payload(true);

    let (has_compiled, fn_keys) = if let Some(ref b) = bundle {
        let (path_table, keys) = ctx.fastpath.build_path_table(&bc_module, b);
        let compiled = path_table.modes.contains(&FnExecMode::Compiled);
        vm.set_path_table(path_table);
        (compiled, keys)
    } else {
        (false, HashMap::new())
    };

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

    let deadline = req
        .limits
        .max_time_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    Ok(SessionState {
        vm: session_vm,
        local_caps,
        grant: req.grant,
        profile,
        bundle,
        bytecode_hash,
        deadline,
        pending_brain_req: None,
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

    let mut vm: Vm<'static> =
        tine_snap::restore_vm(snap_bytes, Arc::clone(&bc_module)).map_err(|e| {
            error_frame(
                Some(&sid),
                "snapshot_mismatch",
                format!("snapshot restore rejected: {e}"),
            )
        })?;
    vm.set_binary_vc_payload(true);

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

    let bundle = if ctx.fastpath.config().enabled {
        req.source.map(|main_source| SourceBundle {
            main_source,
            lib_sources: ctx.modules.source_map(),
        })
    } else {
        None
    };

    let has_compiled = vm.path_table.modes.contains(&FnExecMode::Compiled);
    let session_vm = if has_compiled {
        let Some(ref b) = bundle else {
            return Err(error_frame(
                Some(&sid),
                "snapshot_mismatch",
                "restored fast-path snapshot requires source when fastpath is enabled",
            ));
        };
        let fn_keys = ctx
            .fastpath
            .ensure_restored_path_table(&vm.path_table, &vm.module, b)
            .map_err(|e| {
                error_frame(
                    Some(&sid),
                    "snapshot_mismatch",
                    format!("restored fast-path dependency unavailable: {e:?}"),
                )
            })?;
        let (module, data) = detach_vm_to_snapshot_data(vm, actual_hash.clone());
        SessionVm::WithFastPath {
            module,
            data,
            fn_keys,
        }
    } else {
        SessionVm::Direct(vm)
    };

    let deadline = req
        .limits
        .max_time_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    Ok(SessionState {
        vm: session_vm,
        local_caps,
        grant: req.grant,
        profile,
        bundle,
        bytecode_hash: actual_hash,
        deadline,
        pending_brain_req: None,
    })
}

fn resume_session_once(
    ctx: ServerCtx<'_>,
    sid: &str,
    sess: &mut SessionState,
    reply_msg: ResumeReplyMsg,
    payload: Vec<u8>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<VmOutcome, RawFrame> {
    let is_recording = sess.local_caps.is_recording();
    let pending_cap_method = sess
        .pending_brain_req
        .as_ref()
        .map(|r| (r.capability.as_str(), r.method.as_str()))
        .or_else(|| {
            sess.pending_vm_request()
                .map(|r| (r.capability.as_str(), r.method.as_str()))
        });
    let is_vc_read = matches!(pending_cap_method, Some(("vc", "read")));
    let bytes_in_payload = reply_msg
        .value
        .as_ref()
        .and_then(|v| v.get("bytes_in_payload"))
        .and_then(|b| b.as_bool())
        == Some(true);
    let use_binary_vc_read = is_vc_read && reply_msg.ok && (!payload.is_empty() || bytes_in_payload);

    if use_binary_vc_read {
        let header_oid = reply_msg
            .value
            .as_ref()
            .and_then(|v| v.get("object_id"))
            .and_then(|s| s.as_str())
            .map(str::to_owned);

        if ctx.config.vc_replay_by_object_id {
            if let Some(ref oid) = header_oid {
                validate_blake3_hash(oid)
                    .map_err(|e| error_frame(Some(sid), "invalid_request", e.to_string()))?;
            }
            let actual_hash = ctx
                .blob_store
                .put(&payload)
                .map_err(|e| error_frame(Some(sid), "blob_store_error", e.to_string()))?;
            if let Some(ref oid) = header_oid
                && actual_hash != *oid
            {
                return Err(error_frame(
                    Some(sid),
                    "invalid_request",
                    format!("vc.read object_id mismatch: header `{oid}`, actual `{actual_hash}`"),
                ));
            }
            if is_recording
                && let Some(pending_req) = sess.take_pending_host_request()
            {
                let mut compact = BTreeMap::new();
                compact.insert(
                    "object_id".to_string(),
                    TineJsonValue::String(actual_hash),
                );
                sess.local_caps
                    .record_external(pending_req, Ok(TineJsonValue::Object(compact)));
            }
        } else if is_recording
            && let Some(pending_req) = sess.take_pending_host_request()
        {
            let arr: Vec<TineJsonValue> = payload
                .iter()
                .map(|&b| TineJsonValue::Int(i64::from(b)))
                .collect();
            let logged_val = if let Some(oid) = header_oid {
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
        return Ok(sess.resume_vm_with_payload(
            Ok(TineJsonValue::Null),
            Some(payload),
            ctx.fastpath,
            cancel,
        ));
    }

    let reply = parse_host_reply(reply_msg)
        .map_err(|msg| error_frame(Some(sid), "invalid_request", msg))?;

    let mut recorded_override: Option<Result<TineJsonValue, TineError>> = None;
    if ctx.config.vc_replay_by_object_id
        && is_vc_read
        && let Ok(TineJsonValue::Object(ref map)) = reply
        && let (Some(TineJsonValue::String(oid)), Some(TineJsonValue::Array(arr))) =
            (map.get("object_id"), map.get("bytes"))
    {
        let mut raw_bytes = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(b) = item.as_u64().and_then(|u| u8::try_from(u).ok()) else {
                return Err(error_frame(
                    Some(sid),
                    "invalid_request",
                    "invalid byte array in vc.read reply",
                ));
            };
            raw_bytes.push(b);
        }
        validate_blake3_hash(oid)
            .map_err(|e| error_frame(Some(sid), "invalid_request", e.to_string()))?;
        let actual_hash = ctx
            .blob_store
            .put(&raw_bytes)
            .map_err(|e| error_frame(Some(sid), "blob_store_error", e.to_string()))?;
        if actual_hash != *oid {
            return Err(error_frame(
                Some(sid),
                "invalid_request",
                format!("vc.read object_id mismatch: header `{oid}`, actual `{actual_hash}`"),
            ));
        }
        if is_recording {
            let mut compact = BTreeMap::new();
            compact.insert("object_id".to_string(), TineJsonValue::String(oid.clone()));
            recorded_override = Some(Ok(TineJsonValue::Object(compact)));
        }
    }

    if is_recording && let Some(pending_req) = sess.take_pending_host_request() {
        let log_reply = recorded_override.unwrap_or_else(|| reply.clone());
        sess.local_caps.record_external(pending_req, log_reply);
    }
    sess.pending_brain_req = None;

    Ok(sess.resume_vm_with_payload(reply, None, ctx.fastpath, cancel))
}

fn build_snapshot_frame(sid: &str, sess: &SessionState) -> RawFrame {
    let snap_bytes = match &sess.vm {
        SessionVm::Direct(vm) => tine_snap::snapshot_vm(vm),
        SessionVm::WithFastPath { module, data, .. } => {
            match data.clone().into_vm(Arc::clone(module)) {
                Ok(vm) => tine_snap::snapshot_vm(&vm),
                Err(e) => return error_frame(Some(sid), "vm_error", e.to_string()),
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

fn drive_session_loop(
    ctx: ServerCtx<'_>,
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
            return (None, Some(limit_frame(sid, "time", fuel_used, peak_mem)));
        }

        let outcome = if let Some(out) = next_outcome.take() {
            out
        } else {
            match &mut sess.vm {
                SessionVm::Direct(vm) => {
                    vm.set_cancel_flag(cancel.clone());
                    vm.set_deadline(sess.deadline);
                    let out = vm.run();
                    vm.set_cancel_flag(None);
                    out
                }
                SessionVm::WithFastPath {
                    module,
                    data,
                    fn_keys,
                } => {
                    let taken = std::mem::replace(data, dummy_snapshot_data());
                    let mut vm = match taken.into_vm(Arc::clone(module)) {
                        Ok(v) => v,
                        Err(e) => {
                            return (
                                None,
                                Some(error_frame(Some(sid), "vm_error", e.to_string())),
                            );
                        }
                    };
                    vm.set_binary_vc_payload(true);
                    vm.set_cancel_flag(cancel.clone());
                    vm.set_deadline(sess.deadline);
                    let mut handler = ctx.fastpath.handler_for_session(
                        Arc::clone(module),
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
                    next_outcome = Some(sess.resume_vm_with_payload(
                        reply,
                        None,
                        ctx.fastpath,
                        cancel.clone(),
                    ));
                    continue;
                }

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
                        ctx.fastpath,
                        cancel.clone(),
                    ));
                    continue;
                }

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
                        "capability": cap,
                        "method": method,
                        "args": args_json,
                    }),
                    payload,
                );
                return (Some(sess), Some(frame));
            }
            VmOutcome::Finished(_) => {
                let replay_log = sess.local_caps.log().clone();
                let overlay_manifest = sess.local_caps.overlay_manifest();
                let overlay_diff = sess.local_caps.overlay_diff().ok().flatten();
                let bundle = sess.bundle.clone();
                let (module, stdout, stderr, fuel_used, peak_mem, fn_fuel_stats) =
                    sess.finish_stats();
                if ctx.config.auto_promote_fastpath
                    && ctx.fastpath.config().enabled
                    && let Some(ref b) = bundle
                {
                    if ctx.config.wait_fastpath_on_done {
                        let _ = ctx.fastpath.promote_candidates_blocking(
                            &module,
                            b,
                            &fn_fuel_stats,
                            fuel_used,
                        );
                    } else {
                        ctx.fastpath.schedule_candidates_background(
                            &module,
                            b,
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
                return (None, Some(RawFrame::json(header)));
            }
            VmOutcome::LimitExceeded(kind) => {
                let (fuel_used, peak_mem) = sess.fuel_and_peak_mem();
                return (
                    None,
                    Some(limit_frame(sid, limit_kind_str(kind), fuel_used, peak_mem)),
                );
            }
            VmOutcome::Panic(p) => {
                let (_, stdout, stderr, fuel_used, _, _) = sess.finish_stats();
                return (
                    None,
                    Some(RawFrame::json(serde_json::json!({
                        "op": "error",
                        "session_id": sid,
                        "kind": "panic",
                        "message": p.message,
                        "fn_idx": p.fn_idx,
                        "pc": p.pc,
                        "stdout": stdout,
                        "stderr": stderr,
                        "fuel_used": fuel_used,
                    }))),
                );
            }
            VmOutcome::Cancelled => {
                return (None, None);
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

impl SessionVm {
    fn module_arc(&self) -> &Arc<BcModule> {
        match self {
            SessionVm::Direct(vm) => &vm.module,
            SessionVm::WithFastPath { module, .. } => module,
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

    fn take_pending_host_request(&mut self) -> Option<tine_std::host::HostRequest> {
        self.pending_brain_req
            .take()
            .or_else(|| self.pending_vm_request().map(|vm_req| vm_req.to_host_request()))
    }

    fn resume_vm_with_payload(
        &mut self,
        reply: Result<TineJsonValue, TineError>,
        payload: Option<Vec<u8>>,
        fastpath: &FastPathManager,
        cancel: Option<Arc<AtomicBool>>,
    ) -> VmOutcome {
        match &mut self.vm {
            SessionVm::Direct(vm) => {
                vm.set_cancel_flag(cancel);
                vm.set_deadline(self.deadline);
                let out = vm.resume_with_payload(reply, payload);
                vm.set_cancel_flag(None);
                out
            }
            SessionVm::WithFastPath {
                module,
                data,
                fn_keys,
            } => {
                let taken = std::mem::replace(data, dummy_snapshot_data());
                let mut vm = match taken.into_vm(Arc::clone(module)) {
                    Ok(v) => v,
                    Err(e) => return VmOutcome::Error(e),
                };
                vm.set_binary_vc_payload(true);
                vm.set_cancel_flag(cancel);
                vm.set_deadline(self.deadline);
                let mut handler = fastpath.handler_for_session(
                    Arc::clone(module),
                    fn_keys.clone(),
                    vm.limits.clone(),
                );
                vm.set_fastpath_handler(&mut handler);
                let out = vm.resume_with_payload(reply, payload);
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
        Arc<BcModule>,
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

fn empty_bc_module_arc() -> Arc<BcModule> {
    static EMPTY: OnceLock<Arc<BcModule>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| {
        Arc::new(BcModule {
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
        })
    }))
}

fn detach_vm_to_snapshot_data(
    mut vm: Vm<'_>,
    bytecode_hash: String,
) -> (Arc<BcModule>, VmSnapshotData) {
    let module = std::mem::replace(&mut vm.module, empty_bc_module_arc());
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
                    TineError::from_wot_code(code, msg)
                } else if let Ok(te) =
                    serde_json::from_value::<TineError>(JsonValue::Object(map.clone()))
                {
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
        LimitKind::Time => "time",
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
