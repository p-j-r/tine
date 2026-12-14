use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tine_bc::{BcModule, CapStructKind, FnIdx, Op, Reg, ScalarTy, UnsizeRefKind};
use tine_check::hir::{
    BuiltinVariantKind, CapTyKind, CaptureMode, CheckedLit, CheckedTy, FormatMode, FormatSegment,
    FormatSpec, IndexKind, MethodReceiverKind, PanicKind,
};
use tine_std::TineError;
use tine_std::host::HostBackend;
use tine_std::json::Value as JsonValue;
use tine_std::reply_schema::{self, DecodedVcRead, ReplyDecodeError};
use tine_syntax::ast::{BinOp, UnaryOp};

use crate::builtins::{
    MethodAction, alloc_report_value_gc, estimate_builtin_fuel, estimate_method_fuel,
    eval_builtin_gc, eval_method_gc, lookup_value_to_key, make_adapt_iter_gc, make_source_iter_gc,
    value_to_grant,
};
use crate::caps::{CapEntry, CapTable, PendingHostCall, PendingHostCallKind};
use crate::error::{
    FnFuelStats, HostCallReply, HostCallRequest, LimitKind, VmError, VmLimits, VmOutcome, VmPanic,
};
use crate::snapshot::PathTable;
use crate::format_and_traits::{
    FmtContainerKind, FmtFrame, FmtValuePhase, FormatEvalState, FormatFinishTarget, LocalReader,
    LocalWriter, MutSliceTarget, ResolvedSlice, alloc_result_err_gc, alloc_result_ok_gc,
    append_place_proj, apply_spec_alignment_if_needed, borrow_resolved_str,
    clear_place_value_moved, fmt_state_from_spec, format_debug, format_template,
    format_value_with_spec, peel_for_cmp, read_place_value, read_slice_elem_at, read_slice_elems,
    read_str, render_debug_builder, resolve_mut_slice, resolve_slice, resolve_str, val_eq,
    val_partial_cmp, value_needs_vm_format, write_place_value,
};
use crate::heap::{
    BASE_OBJ_BYTES, ClosureCapture, DebugBuilderKind, FutureState, GcHeapMut, GrantVal,
    HeapGcState, HeapObj, JsonRepr, MAP_ENTRY_BYTES, MeteredHeap, SLOT_BYTES,
    compute_next_gc_bytes,
};
use crate::iter::{
    IterEvalState, IterFinishTarget, IterFrame, IterFramePhase, IterNode, StrPat, StrSliceRef,
    int_value_for_scalar, step_lines_back, step_lines_front,
};
use crate::value::{CapId, DiffTagVal, HeapId, OrderingVal, Place, PlaceRoot, Projection, Value, ValueKey};

/// Continuation specifying how a caller frame consumes the return value of a callee frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ReturnTarget {
    TopLevel,
    WriteReg { dst: Reg },
    WriteConst { const_idx: u32, dst: Reg },
    IterAdvance { iter_id: HeapId },
    SortByCmp,
    SortByKeyEval,
    MapEntryAndModify { dst: Reg, self_val: Value },
    MapEntryOrInsert {
        dst: Reg,
        map_hid: HeapId,
        key_val: Value,
        key: ValueKey,
        is_btree: bool,
    },
    FmtAdvance,
    JoinSlot {
        join_frame_idx: usize,
        slot_idx: usize,
    },
}

/// Phase of non-recursive bottom-up iterative merge sort for `Slice::sort_by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortByPhase {
    InitRun,
    WaitCmp,
}

/// Explicit state machine for `Slice::sort_by` driven via guest comparator frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SortByState {
    pub dst: Reg,
    pub target: MutSliceTarget,
    pub closure: Value,
    pub items_hid: HeapId,
    pub len: usize,
    pub indices: Vec<usize>,
    pub scratch: Vec<usize>,
    pub width: usize,
    pub start: usize,
    pub mid: usize,
    pub end: usize,
    pub i: usize,
    pub j: usize,
    pub k: usize,
    pub phase: SortByPhase,
    pub last_cmp: Option<OrderingVal>,
}

/// Explicit state machine for `Slice::sort_by_key` driven via guest key-extraction frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SortKeyState {
    pub dst: Reg,
    pub target: MutSliceTarget,
    pub closure: Value,
    pub items_hid: HeapId,
    pub len: usize,
    pub next_idx: usize,
    pub keys: Vec<Value>,
}

/// Explicit state machine for deterministic `0..n` polling in `join_all` / `join_any` over futures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JoinEvalState {
    pub dst: Reg,
    pub is_any: bool,
    pub slots: Vec<HeapId>,
    pub results: Vec<Option<Value>>,
    pub cursor: usize,
}

/// Heap-allocated VM activation record (zero Rust call-stack recursion).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallFrame {
    pub fn_idx: FnIdx,
    pub pc: usize,
    pub regs: Vec<Value>,
    pub capture_aliases: Vec<Option<Place>>,
    pub return_target: ReturnTarget,
    pub fn_fuel: u64,
    pub active_iter: Option<IterEvalState>,
    pub active_fmt: Option<FormatEvalState>,
    pub active_sort_by: Option<SortByState>,
    pub active_sort_key: Option<SortKeyState>,
    pub active_join: Option<JoinEvalState>,
}

struct ReadonlyLocals<'a> {
    frames: &'a [CallFrame],
}

fn get_local_from_frames(frames: &[CallFrame], frame_idx: usize, reg: Reg) -> Result<&Value, VmError> {
    let mut cur_frame = frame_idx;
    let mut cur_reg = reg;
    for _ in 0..32 {
        let f = frames.get(cur_frame).ok_or_else(|| {
            VmError::InvalidBytecode(format!("invalid frame_idx {cur_frame}"))
        })?;
        if let Some(Some(alias)) = f.capture_aliases.get(cur_reg as usize) {
            if alias.proj.is_empty()
                && let PlaceRoot::Local {
                    frame_idx: nf,
                    reg: nr,
                } = alias.root
            {
                cur_frame = nf;
                cur_reg = nr;
                continue;
            }
            return Err(VmError::InvalidBytecode(
                "unexpected LocalReader access on projected capture alias".into(),
            ));
        }
        return f.regs.get(cur_reg as usize).ok_or_else(|| {
            VmError::InvalidBytecode(format!("register r{cur_reg} out of bounds"))
        });
    }
    Err(VmError::Limit(LimitKind::RecursionDepth))
}

impl<'a> LocalReader for ReadonlyLocals<'a> {
    fn get_local(&self, frame_idx: usize, reg: Reg) -> Result<&Value, VmError> {
        get_local_from_frames(self.frames, frame_idx, reg)
    }
}

struct MutLocals<'a> {
    frames: &'a mut [CallFrame],
}

impl<'a> LocalReader for MutLocals<'a> {
    fn get_local(&self, frame_idx: usize, reg: Reg) -> Result<&Value, VmError> {
        get_local_from_frames(self.frames, frame_idx, reg)
    }
}

impl<'a> LocalWriter for MutLocals<'a> {
    fn set_local(&mut self, frame_idx: usize, reg: Reg, val: Value) -> Result<(), VmError> {
        let mut cur_frame = frame_idx;
        let mut cur_reg = reg;
        for _ in 0..32 {
            let alias = self
                .frames
                .get(cur_frame)
                .ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid frame_idx {cur_frame}"))
                })?
                .capture_aliases
                .get(cur_reg as usize)
                .cloned()
                .flatten();
            if let Some(al) = alias {
                if al.proj.is_empty()
                    && let PlaceRoot::Local {
                        frame_idx: nf,
                        reg: nr,
                    } = al.root
                {
                    cur_frame = nf;
                    cur_reg = nr;
                    continue;
                }
                return Err(VmError::InvalidBytecode(
                    "unexpected LocalWriter access on projected capture alias".into(),
                ));
            }
            let f = self.frames.get_mut(cur_frame).ok_or_else(|| {
                VmError::InvalidBytecode(format!("invalid frame_idx {cur_frame}"))
            })?;
            let slot = f.regs.get_mut(cur_reg as usize).ok_or_else(|| {
                VmError::InvalidBytecode(format!("register r{cur_reg} out of bounds"))
            })?;
            *slot = val;
            return Ok(());
        }
        Err(VmError::Limit(LimitKind::RecursionDepth))
    }
}

fn resolve_reg_raw(frames: &[CallFrame], frame_idx: usize, reg: Reg) -> Result<Value, VmError> {
    let mut cur_frame = frame_idx;
    let mut cur_reg = reg;
    for _ in 0..32 {
        let f = frames.get(cur_frame).ok_or_else(|| {
            VmError::InvalidBytecode(format!("invalid frame_idx {cur_frame}"))
        })?;
        if let Some(Some(alias)) = f.capture_aliases.get(cur_reg as usize) {
            if alias.proj.is_empty()
                && let PlaceRoot::Local {
                    frame_idx: nf,
                    reg: nr,
                } = alias.root
            {
                cur_frame = nf;
                cur_reg = nr;
                continue;
            }
            break;
        }
        return f.regs.get(cur_reg as usize).cloned().ok_or_else(|| {
            VmError::InvalidBytecode(format!(
                "register r{cur_reg} out of bounds in frame {cur_frame}"
            ))
        });
    }
    Err(VmError::Limit(LimitKind::RecursionDepth))
}

fn vm_panic(msg: impl Into<String>) -> VmError {
    VmError::Panic(VmPanic {
        message: msg.into(),
        fn_idx: None,
        pc: None,
    })
}

pub(crate) const PREEMPT_CHECK_INTERVAL: u32 = 1024;

/// Deterministic, non-recursive Tine bytecode VM with metered heap, capabilities, fuel profiling, and opaque capabilities.
pub struct Vm {
    pub module: Arc<BcModule>,
    pub path_table: PathTable,
    pub limits: VmLimits,
    pub allow_exec: bool,
    pub fuel_used: u64,
    pub host_calls_used: u64,
    pub output_bytes_used: usize,
    pub caps: CapTable,
    pub heap: MeteredHeap,
    pub(crate) gc: HeapGcState,
    pub frames: Vec<CallFrame>,
    pub const_vals: Vec<Option<Value>>,
    pub pending_host_call: Option<PendingHostCall>,
    pub stdout: String,
    pub stderr: String,
    pub fn_fuel_stats: Vec<FnFuelStats>,
    pub finished: bool,
    pub binary_vc_payload: bool,
    pub(crate) cancel_flag: Option<Arc<AtomicBool>>,
    pub(crate) deadline: Option<Instant>,
    pub(crate) wall_time_limit_ms: Option<u64>,
    pub(crate) last_limit_cap: Option<String>,
    pub(crate) preempt_check_countdown: u32,
}

impl Vm {
    /// Creates a VM initialized at `module.entry_fn`.
    pub fn new(
        module: impl Into<Arc<BcModule>>,
        allow_exec: bool,
        limits: VmLimits,
    ) -> Result<Self, VmError> {
        Self::new_with_profile(module, tine_proto::CapProfile::ALL, allow_exec, limits)
    }

    /// Creates a VM initialized at `module.entry_fn` under an explicit [`tine_proto::CapProfile`].
    pub fn new_with_profile(
        module: impl Into<Arc<BcModule>>,
        profile: tine_proto::CapProfile,
        allow_exec: bool,
        limits: VmLimits,
    ) -> Result<Self, VmError> {
        let module = module.into();
        let entry = module
            .entry_fn
            .ok_or_else(|| VmError::InvalidBytecode("module has no entry_fn".into()))?;
        Self::new_at_fn_with_profile(module, profile, entry, Vec::new(), allow_exec, limits, true)
    }

    /// Creates a VM initialized at an explicit function index and argument list.
    pub fn new_at_fn(
        module: impl Into<Arc<BcModule>>,
        fn_idx: FnIdx,
        args: Vec<Value>,
        allow_exec: bool,
        limits: VmLimits,
        pass_cx_if_needed: bool,
    ) -> Result<Self, VmError> {
        Self::new_at_fn_with_profile(
            module,
            tine_proto::CapProfile::ALL,
            fn_idx,
            args,
            allow_exec,
            limits,
            pass_cx_if_needed,
        )
    }

    /// Creates a VM initialized at an explicit function index and argument list under `profile`.
    pub fn new_at_fn_with_profile(
        module: impl Into<Arc<BcModule>>,
        profile: tine_proto::CapProfile,
        fn_idx: FnIdx,
        mut args: Vec<Value>,
        allow_exec: bool,
        limits: VmLimits,
        pass_cx_if_needed: bool,
    ) -> Result<Self, VmError> {
        let module = module.into();
        let fn_count = module.functions.len();
        let path_table = PathTable::all_vm(fn_count);
        let caps = CapTable::new_with_profile(profile, allow_exec, &limits);
        let heap = MeteredHeap::new(limits.max_memory_bytes);
        let gc = HeapGcState::with_initial_limit(limits.max_memory_bytes);
        let mut fn_fuel_stats: Vec<FnFuelStats> = module
            .functions
            .iter()
            .map(|f| FnFuelStats {
                fn_idx: f.id,
                name: f.name.clone(),
                calls: 0,
                total_fuel: 0,
                max_single_call_fuel: 0,
            })
            .collect();
        let const_vals = vec![None; module.consts.len()];

        let fdesc = module.functions.get(fn_idx as usize).ok_or_else(|| {
            VmError::InvalidBytecode(format!("invalid entry fn_idx {fn_idx}"))
        })?;
        if pass_cx_if_needed && args.is_empty() && fdesc.param_count == 1 {
            args.push(Value::Cap(caps.root_cx));
        }

        let mut regs = vec![Value::Unit; fdesc.reg_count as usize];
        for (i, a) in args.into_iter().enumerate() {
            if let Some(slot) = regs.get_mut(i) {
                *slot = a;
            }
        }
        if let Some(s) = fn_fuel_stats.get_mut(fn_idx as usize) {
            s.calls = 1;
        }
        let entry_frame = CallFrame {
            fn_idx,
            pc: 0,
            regs,
            capture_aliases: vec![None; fdesc.reg_count as usize],
            return_target: ReturnTarget::TopLevel,
            fn_fuel: 0,
            active_iter: None,
            active_fmt: None,
            active_sort_by: None,
            active_sort_key: None,
            active_join: None,
        };

        Ok(Self {
            module,
            path_table,
            limits,
            allow_exec,
            fuel_used: 0,
            host_calls_used: 0,
            output_bytes_used: 0,
            caps,
            heap,
            gc,
            frames: vec![entry_frame],
            const_vals,
            pending_host_call: None,
            stdout: String::new(),
            stderr: String::new(),
            fn_fuel_stats,
            finished: false,
            binary_vc_payload: false,
            cancel_flag: None,
            deadline: None,
            wall_time_limit_ms: None,
            last_limit_cap: None,
            preempt_check_countdown: PREEMPT_CHECK_INTERVAL,
        })
    }

    pub fn set_binary_vc_payload(&mut self, enabled: bool) {
        self.binary_vc_payload = enabled;
    }

    pub fn set_cancel_flag(&mut self, flag: Option<Arc<AtomicBool>>) {
        self.cancel_flag = flag;
    }

    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub fn set_wall_time_limit_ms(&mut self, wall_time_ms: Option<u64>) {
        self.wall_time_limit_ms = wall_time_ms;
    }

    /// Formats a [`LimitKind`] failure message including exact configured thresholds on this VM.
    pub fn format_limit_error(&self, kind: LimitKind) -> String {
        kind.format_with_details(
            &self.limits,
            self.last_limit_cap.as_deref(),
            self.wall_time_limit_ms,
        )
    }

    /// Returns `(gc_cycles_completed, current_free_list_len)`.
    pub fn gc_stats(&self) -> (u64, usize) {
        (self.gc.gc_cycles, self.gc.free_list.len())
    }

    #[inline]
    fn copy_val_if_copy_agg(&mut self, val: &Value) -> Result<Value, VmError> {
        self.heap
            .copy_if_copy_aggregate_gc(&self.module, val, Some(&mut self.gc))
    }

    #[inline]
    fn clone_val_deep(&mut self, val: &Value) -> Result<Value, VmError> {
        self.heap.deep_clone_value_gc(val, Some(&mut self.gc))
    }

    #[inline]
    fn alloc_obj(&mut self, obj: HeapObj) -> Result<HeapId, VmError> {
        self.heap.alloc_with_gc(obj, Some(&mut self.gc))
    }

    #[inline]
    fn alloc_str(&mut self, s: String) -> Result<HeapId, VmError> {
        self.heap.alloc_string_gc(s, Some(&mut self.gc))
    }

    #[inline]
    fn alloc_ok(&mut self, val: Value) -> Result<Value, VmError> {
        alloc_result_ok_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), val)
    }

    #[inline]
    fn alloc_err(&mut self, err: &TineError) -> Result<Value, VmError> {
        alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), err)
    }

    fn collect_garbage_now_with(
        &mut self,
        extra: crate::gc::GcExtraRoots<'_>,
    ) -> Result<(), VmError> {
        let stats = crate::gc::mark_and_sweep_with(
            &mut self.heap,
            &mut self.gc,
            &self.frames,
            &self.const_vals,
            self.pending_host_call.as_ref(),
            &self.limits,
            extra,
        );
        self.charge_fuel(stats.fuel_cost)
    }

    #[inline]
    fn maybe_gc(&mut self) -> Result<(), VmError> {
        self.maybe_gc_with(crate::gc::GcExtraRoots::None)
    }

    #[inline]
    fn maybe_gc_with(&mut self, extra: crate::gc::GcExtraRoots<'_>) -> Result<(), VmError> {
        if self.heap.used_bytes >= self.gc.next_gc_bytes && self.heap.used_bytes > 0 {
            self.collect_garbage_now_with(extra)?;
        }
        Ok(())
    }

    fn ensure_memory_for(&mut self, extra_bytes: u64) -> Result<(), VmError> {
        self.ensure_memory_for_with(extra_bytes, crate::gc::GcExtraRoots::None)
    }

    fn ensure_memory_for_with(
        &mut self,
        extra_bytes: u64,
        extra: crate::gc::GcExtraRoots<'_>,
    ) -> Result<(), VmError> {
        if extra_bytes > self.limits.max_memory_bytes {
            return Err(VmError::Limit(LimitKind::Memory));
        }
        if self
            .heap
            .used_bytes
            .checked_add(extra_bytes)
            .is_none_or(|t| t > self.limits.max_memory_bytes)
            && self.heap.used_bytes > 0
        {
            self.collect_garbage_now_with(extra)?;
            if self
                .heap
                .used_bytes
                .checked_add(extra_bytes)
                .is_none_or(|t| t > self.limits.max_memory_bytes)
            {
                return Err(VmError::Limit(LimitKind::Memory));
            }
        }
        Ok(())
    }

    fn check_preemption(&self) -> Result<(), VmError> {
        if self
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(AtomicOrdering::Relaxed))
        {
            return Err(VmError::Cancelled);
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(VmError::Limit(LimitKind::Time));
        }
        Ok(())
    }

    fn finish_with_error(&mut self, err: VmError) -> VmOutcome {
        self.finished = true;
        match err {
            VmError::Panic(p) => VmOutcome::Panic(p),
            VmError::Limit(k) => VmOutcome::LimitExceeded(k),
            VmError::Cancelled => VmOutcome::Cancelled,
            other => VmOutcome::Error(other),
        }
    }

    /// Updates limits on a restored VM without clearing `finished`.
    pub fn apply_restored_limits(&mut self, new_limits: VmLimits) -> Result<(), VmError> {
        if self.heap.used_bytes > new_limits.max_memory_bytes {
            return Err(VmError::SnapshotMismatch(format!(
                "snapshot heap used_bytes {} exceeds restored limit {}",
                self.heap.used_bytes, new_limits.max_memory_bytes
            )));
        }
        if self.frames.len() > new_limits.max_recursion_depth {
            return Err(VmError::SnapshotMismatch(format!(
                "snapshot frame depth {} exceeds restored limit {}",
                self.frames.len(), new_limits.max_recursion_depth
            )));
        }
        self.limits = new_limits.clone();
        self.heap.max_memory_bytes = new_limits.max_memory_bytes;
        self.gc.next_gc_bytes =
            compute_next_gc_bytes(self.heap.used_bytes, new_limits.max_memory_bytes);
        Ok(())
    }

    /// Raises resource limits on a VM that stopped due to a recoverable
    /// `LimitKind::Fuel` or `LimitKind::Memory` limit, clearing `finished` so execution resumes.
    pub fn resume_after_limit(&mut self, new_limits: VmLimits) -> Result<(), VmError> {
        if self.frames.is_empty() {
            return Err(VmError::AlreadyFinished);
        }
        self.apply_restored_limits(new_limits)?;
        self.finished = false;
        Ok(())
    }

    /// Runs the VM until completion, panic, resource limit, or next host call suspension.
    pub fn run(&mut self) -> VmOutcome {
        match self.run_inner() {
            Ok(outcome) => outcome,
            Err(err) => self.finish_with_error(err),
        }
    }

    /// Runs to completion using a synchronous [`HostBackend`], driving any suspended host calls.
    pub fn run_with_backend(&mut self, backend: &dyn HostBackend) -> VmOutcome {
        loop {
            match self.run() {
                VmOutcome::HostCall(req) => {
                    let reply = backend.call(req.to_host_request());
                    if let Err(err) = self.resume_inner(reply, None) {
                        return self.finish_with_error(err);
                    }
                }
                other => return other,
            }
        }
    }

    /// Supplies the host's reply for a suspended `HostCall`, then continues execution.
    pub fn resume(&mut self, reply: HostCallReply) -> VmOutcome {
        self.resume_with_payload(reply, None)
    }

    /// Supplies the host's reply and optional raw binary payload for a suspended `HostCall`,
    /// then continues execution.
    pub fn resume_with_payload(
        &mut self,
        reply: HostCallReply,
        payload: Option<Vec<u8>>,
    ) -> VmOutcome {
        if let Err(err) = self.resume_inner(reply, payload) {
            return self.finish_with_error(err);
        }
        if let Some(req) = self.pending_host_call.as_ref().map(|p| p.request.clone()) {
            return VmOutcome::HostCall(req);
        }
        self.run()
    }

    /// Applies a single host reply without immediately continuing VM bytecode execution,
    /// allowing callers (e.g. `HostServer`) to record the consumed reply before `run()`.
    ///
    /// Returns `Ok(Some(VmOutcome::HostCall(req)))` if the pending call immediately chained
    /// into another host call (such as multi-step `rand.shuffle`), `Ok(None)` when the reply
    /// was delivered and the caller should call `run()`, or `Err(outcome)` if reply decoding failed.
    pub fn resume_reply_step(
        &mut self,
        reply: HostCallReply,
        payload: Option<Vec<u8>>,
    ) -> Result<Option<VmOutcome>, VmOutcome> {
        if let Err(err) = self.resume_inner(reply, payload) {
            return Err(self.finish_with_error(err));
        }
        if let Some(req) = self.pending_host_call.as_ref().map(|p| p.request.clone()) {
            return Ok(Some(VmOutcome::HostCall(req)));
        }
        Ok(None)
    }

    fn resume_inner(
        &mut self,
        reply: HostCallReply,
        payload: Option<Vec<u8>>,
    ) -> Result<(), VmError> {
        let Some(pending_ref) = self.pending_host_call.as_ref() else {
            return Err(VmError::NotSuspended);
        };
        if self.finished {
            return Err(VmError::AlreadyFinished);
        }
        let pending_dst = pending_ref.dst;
        let pending_kind = pending_ref.kind.clone();
        let pending_request = pending_ref.request.clone();

        if let PendingHostCallKind::JoinCapReply {
            future_id,
            join_frame_idx,
            inner,
        } = pending_kind
        {
            let val = match self.decode_pending_reply(&inner, &pending_request, reply, payload) {
                Ok(v) => v,
                Err(err) => {
                    if !matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                        self.pending_host_call = None;
                    }
                    return Err(err);
                }
            };
            self.pending_host_call = None;
            if let HeapObj::Future(st) = self.heap.get_mut(future_id)? {
                *st = FutureState::Ready(val);
            }
            if let Some(frame) = self.frames.get_mut(join_frame_idx)
                && let Some(ref mut j) = frame.active_join
            {
                j.cursor += 1;
            }
            return Ok(());
        }

        if let PendingHostCallKind::RandShuffle {
            rand_cap_id,
            slice_place,
            i,
            len,
        } = pending_kind
        {
            match reply {
                Err(e) => {
                    if let Err(err) = self.ensure_memory_for(BASE_OBJ_BYTES * 2 + SLOT_BYTES * 2) {
                        if !matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                            self.pending_host_call = None;
                        }
                        return Err(err);
                    }
                    let res = match self.alloc_err(&e) {
                        Ok(r) => r,
                        Err(err) => {
                            if !matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                                self.pending_host_call = None;
                            }
                            return Err(err);
                        }
                    };
                    self.pending_host_call = None;
                    self.write_current_reg(pending_dst, res)?;
                    self.yield_join_slot_after_host_call()?;
                    return Ok(());
                }
                Ok(val) => {
                    if payload.as_ref().is_some_and(|p| !p.is_empty()) {
                        self.pending_host_call = None;
                        return Err(VmError::BadReply(
                            "rand.range: unexpected non-empty raw payload".into(),
                        ));
                    }
                    let j = match reply_schema::decode_rand_range(&val, Some((0, (i + 1) as u64)))
                    {
                        Ok(u) => u as usize,
                        Err(ReplyDecodeError::BadReply(msg)) => {
                            self.pending_host_call = None;
                            return Err(VmError::BadReply(msg));
                        }
                        Err(e @ ReplyDecodeError::GuestError { .. }) => {
                            if let Err(err) =
                                self.ensure_memory_for(BASE_OBJ_BYTES * 2 + SLOT_BYTES * 2)
                            {
                                if !matches!(
                                    err,
                                    VmError::Limit(LimitKind::Fuel | LimitKind::Memory)
                                ) {
                                    self.pending_host_call = None;
                                }
                                return Err(err);
                            }
                            let res = self.alloc_err(&e.into_tine_error())?;
                            self.pending_host_call = None;
                            self.write_current_reg(pending_dst, res)?;
                            self.yield_join_slot_after_host_call()?;
                            return Ok(());
                        }
                    };
                    let slice_val = Value::Ref(slice_place.clone());
                    let target = {
                        let locals = ReadonlyLocals {
                            frames: &self.frames,
                        };
                        match resolve_mut_slice(&self.module, &self.heap, &locals, &slice_val) {
                            Ok(t) => t,
                            Err(err) => {
                                self.pending_host_call = None;
                                return Err(err);
                            }
                        }
                    };
                    if i >= len || j >= len {
                        self.pending_host_call = None;
                        return Err(VmError::InvalidBytecode(
                            "RandShuffle index out of bounds".into(),
                        ));
                    }
                    let mut finished_ok_val = None;
                    if i > 1 {
                        self.charge_global_host_call(Some(rand_cap_id), "rand")?;
                    } else {
                        self.ensure_memory_for(64)?;
                        finished_ok_val = Some(self.alloc_ok(Value::Unit)?);
                    }
                    match self.heap.get_mut(target.hid)? {
                        HeapObj::Vec(v) | HeapObj::Array(v) => {
                            v.swap(target.start + i, target.start + j);
                        }
                        _ => {
                            self.pending_host_call = None;
                            return Err(VmError::InvalidBytecode(
                                "RandShuffle target not slice".into(),
                            ));
                        }
                    }
                    if i > 1 {
                        let next_i = i - 1;
                        let mut args = BTreeMap::new();
                        args.insert("low".to_string(), JsonValue::String("0".to_string()));
                        args.insert(
                            "high".to_string(),
                            JsonValue::String((next_i + 1).to_string()),
                        );
                        self.pending_host_call = Some(PendingHostCall {
                            dst: pending_dst,
                            request: HostCallRequest {
                                capability: "rand".to_string(),
                                method: "range".to_string(),
                                args: JsonValue::Object(args),
                                payload: Vec::new(),
                            },
                            cap_id: Some(rand_cap_id),
                            kind: PendingHostCallKind::RandShuffle {
                                rand_cap_id,
                                slice_place,
                                i: next_i,
                                len,
                            },
                        });
                        return Ok(());
                    }
                    self.pending_host_call = None;
                    self.write_current_reg(pending_dst, finished_ok_val.unwrap())?;
                    self.yield_join_slot_after_host_call()?;
                    return Ok(());
                }
            }
        }

        let result_val =
            match self.decode_pending_reply(&pending_kind, &pending_request, reply, payload) {
                Ok(v) => v,
                Err(err) => {
                    if !matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                        self.pending_host_call = None;
                    }
                    return Err(err);
                }
            };
        self.pending_host_call = None;
        self.write_current_reg(pending_dst, result_val)?;
        self.yield_join_slot_after_host_call()?;
        Ok(())
    }

    fn decode_pending_reply(
        &mut self,
        kind: &PendingHostCallKind,
        request: &HostCallRequest,
        reply: HostCallReply,
        payload: Option<Vec<u8>>,
    ) -> Result<Value, VmError> {
        let jval = match reply {
            Ok(v) => v,
            Err(e) => {
                if let PendingHostCallKind::AgentsJoinAll { count } = kind {
                    let needed = (*count as u64).saturating_mul(SLOT_BYTES).saturating_add(24);
                    self.ensure_memory_for(needed)?;
                    let _ = self.heap.precheck_array_bytes(*count, SLOT_BYTES)?;
                    let mut out = Vec::with_capacity(*count);
                    for _ in 0..*count {
                        out.push(self.alloc_err(&e)?);
                    }
                    let vhid = self.alloc_obj(HeapObj::Vec(out))?;
                    return Ok(Value::Heap(vhid));
                }
                return self.alloc_err(&e);
            }
        };

        if !matches!(kind, PendingHostCallKind::VcRead)
            && payload.as_ref().is_some_and(|p| !p.is_empty())
        {
            return Err(VmError::BadReply(format!(
                "{}.{}: unexpected non-empty raw payload",
                request.capability, request.method
            )));
        }

        if let PendingHostCallKind::AgentsJoinAll { count } = kind {
            let results = map_schema_decode(reply_schema::decode_agents_join_all(
                &jval,
                Some(*count),
            ))?;
            let items = match results {
                Ok(reps) => {
                    let needed = (reps.len() as u64)
                        .saturating_mul(SLOT_BYTES)
                        .saturating_add(24);
                    self.ensure_memory_for(needed)?;
                    let _ = self.heap.precheck_array_bytes(reps.len(), SLOT_BYTES)?;
                    let mut out = Vec::with_capacity(reps.len());
                    for entry in reps {
                        let r = match entry {
                            Ok(rep) => {
                                let rv = alloc_report_value_gc(
                                    &mut GcHeapMut::new(&mut self.heap, &mut self.gc),
                                    &rep,
                                )?;
                                self.alloc_ok(rv)?
                            }
                            Err(e) => self.alloc_err(&e)?,
                        };
                        out.push(r);
                    }
                    out
                }
                Err(e) => vec![self.alloc_err(&e)?],
            };
            let vhid = self.alloc_obj(HeapObj::Vec(items))?;
            return Ok(Value::Heap(vhid));
        }

        let req_cap = request.capability.as_str();
        let req_method = request.method.as_str();
        let ok_res: Result<Value, TineError> = match kind {
            PendingHostCallKind::DirGlob => {
                match map_schema_decode(reply_schema::decode_dir_glob(req_cap, &jval))? {
                    Ok(entries) => {
                        let needed = (entries.len() as u64)
                            .saturating_mul(SLOT_BYTES)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(entries.len(), SLOT_BYTES)?;
                        let mut items = Vec::with_capacity(entries.len());
                        for s in entries {
                            items.push(Value::Heap(self.alloc_str(s)?));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(items))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::DirReadToString | PendingHostCallKind::FileReadToString => {
                match map_schema_decode(reply_schema::decode_dir_read_to_string(req_cap, &jval))? {
                    Ok(s) => {
                        self.ensure_memory_for(24u64.saturating_add(s.len() as u64))?;
                        Ok(Value::Heap(self.alloc_str(s)?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::TranscriptRead => {
                match map_schema_decode(reply_schema::decode_transcript_read(&jval))? {
                    Ok(turns) => {
                        let mut needed = BASE_OBJ_BYTES
                            .saturating_add((turns.len() as u64).saturating_mul(SLOT_BYTES))
                            .saturating_add(BASE_OBJ_BYTES + SLOT_BYTES);
                        for t in &turns {
                            needed = needed
                                .saturating_add(BASE_OBJ_BYTES.saturating_add(t.id.len() as u64))
                                .saturating_add(BASE_OBJ_BYTES.saturating_add(t.role.len() as u64))
                                .saturating_add(
                                    BASE_OBJ_BYTES.saturating_add(
                                        (t.parts.len() as u64).saturating_mul(SLOT_BYTES),
                                    ),
                                )
                                .saturating_add(
                                    BASE_OBJ_BYTES.saturating_add(3 * MAP_ENTRY_BYTES),
                                );
                            for p in &t.parts {
                                needed = needed
                                    .saturating_add(crate::json_conv::estimate_std_json_bytes(p, 0)?);
                            }
                        }
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(turns.len(), SLOT_BYTES)?;
                        let mut turn_vals = Vec::with_capacity(turns.len());
                        for t in turns {
                            let id_hid = self.alloc_str(t.id)?;
                            let role_hid = self.alloc_str(t.role)?;
                            let mut part_vals = Vec::with_capacity(t.parts.len());
                            for p in &t.parts {
                                part_vals.push(self.alloc_std_json(p)?);
                            }
                            let parts_hid = self.alloc_obj(HeapObj::Vec(part_vals))?;
                            let mut fields = BTreeMap::new();
                            fields.insert("id".to_string(), Value::Heap(id_hid));
                            fields.insert("role".to_string(), Value::Heap(role_hid));
                            fields.insert("parts".to_string(), Value::Heap(parts_hid));
                            turn_vals.push(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::TranscriptTurn,
                                fields,
                            })?));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(turn_vals))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::DirRead | PendingHostCallKind::FileRead => {
                match map_schema_decode(reply_schema::decode_dir_read(req_cap, &jval))? {
                    Ok(bytes) => {
                        let needed = (bytes.len() as u64)
                            .saturating_mul(SLOT_BYTES)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(bytes.len(), SLOT_BYTES)?;
                        let vals: Vec<Value> = bytes.into_iter().map(Value::U8).collect();
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(vals))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::DirMetadata => {
                match map_schema_decode(reply_schema::decode_dir_metadata(req_cap, &jval))? {
                    Ok(meta) => {
                        let mut fields = BTreeMap::new();
                        fields.insert("is_file".to_string(), Value::Bool(meta.is_file));
                        fields.insert("is_dir".to_string(), Value::Bool(meta.is_dir));
                        fields.insert("len".to_string(), Value::U64(meta.len));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::Metadata,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::DirExists => {
                map_schema_decode(reply_schema::decode_dir_exists(req_cap, &jval))?
                    .map(Value::Bool)
            }
            PendingHostCallKind::TranscriptPropose => {
                match map_schema_decode(reply_schema::decode_transcript_propose_edits(&jval))? {
                    Ok(res) => {
                        let st_hid = self.alloc_str(res.status)?;
                        let sha_hid = self.alloc_str(res.sha256)?;
                        let mut fields = BTreeMap::new();
                        fields.insert("status".to_string(), Value::Heap(st_hid));
                        fields.insert("sha256".to_string(), Value::Heap(sha_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::TranscriptProposeResult,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::TranscriptStats => {
                match map_schema_decode(reply_schema::decode_transcript_stats(&jval))? {
                    Ok(st) => {
                        let needed = crate::json_conv::estimate_std_json_map_bytes(&st.stats)?
                            .saturating_add(BASE_OBJ_BYTES.saturating_add(st.formatted.len() as u64))
                            .saturating_add(BASE_OBJ_BYTES.saturating_add(5 * MAP_ENTRY_BYTES))
                            .saturating_add(BASE_OBJ_BYTES + SLOT_BYTES);
                        self.ensure_memory_for(needed)?;
                        let stats_hid = self.alloc_std_json_map(&st.stats)?;
                        let fmt_hid = self.alloc_str(st.formatted)?;
                        let mut fields = BTreeMap::new();
                        fields.insert(
                            "invalidated_tokens".to_string(),
                            Value::U64(st.invalidated_tokens),
                        );
                        fields.insert(
                            "preserved_prefix_tokens".to_string(),
                            Value::U64(st.preserved_prefix_tokens),
                        );
                        fields.insert(
                            "estimated_recache_microusd".to_string(),
                            Value::U64(st.estimated_recache_microusd),
                        );
                        fields.insert("stats".to_string(), Value::Heap(stats_hid));
                        fields.insert("formatted".to_string(), Value::Heap(fmt_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::TranscriptStats,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::DirReadDir => {
                match map_schema_decode(reply_schema::decode_dir_read_dir(req_cap, &jval))? {
                    Ok(entries) => {
                        let needed = (entries.len() as u64)
                            .saturating_mul(64)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(entries.len(), 64)?;
                        let mut out = Vec::with_capacity(entries.len());
                        for item in entries {
                            let name_hid = self.alloc_str(item.name)?;
                            let path_hid = self.alloc_str(item.path)?;
                            let mut fields = BTreeMap::new();
                            fields.insert("name".to_string(), Value::Heap(name_hid));
                            fields.insert("path".to_string(), Value::Heap(path_hid));
                            fields.insert("is_file".to_string(), Value::Bool(item.is_file));
                            fields.insert("is_dir".to_string(), Value::Bool(item.is_dir));
                            let ehid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::DirEntry,
                                fields,
                            })?;
                            out.push(Value::Heap(ehid));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(out))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::DirFile {
                capability,
                root,
                path,
                writable,
                max_host_calls,
            } => match map_schema_decode(reply_schema::decode_dir_file(req_cap, &jval))? {
                Ok(decoded) => {
                    let cid = self.caps.alloc(CapEntry::FileCap {
                        capability: capability.clone(),
                        root: root.clone(),
                        path: path.clone(),
                        writable: *writable && decoded.writable,
                        max_host_calls: *max_host_calls,
                        host_calls_used: 0,
                    });
                    Ok(Value::Cap(cid))
                }
                Err(e) => Err(e),
            },
            PendingHostCallKind::DirSubdir {
                capability,
                root,
                writable,
                max_host_calls,
            } => match map_schema_decode(reply_schema::decode_dir_subdir(req_cap, &jval))? {
                Ok(decoded) => {
                    let cid = self.caps.alloc(CapEntry::Dir {
                        capability: capability.clone(),
                        root: root.clone(),
                        writable: *writable && decoded.writable,
                        max_host_calls: *max_host_calls,
                        host_calls_used: 0,
                    });
                    Ok(Value::Cap(cid))
                }
                Err(e) => Err(e),
            },
            PendingHostCallKind::Unit => {
                match map_schema_decode(reply_schema::decode_unit(req_cap, req_method, &jval))? {
                    Ok(()) => Ok(Value::Unit),
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::AgentsSpawn => {
                match map_schema_decode(reply_schema::decode_agents_spawn(&jval))? {
                    Ok(decoded) => {
                        let cid = self.caps.alloc(CapEntry::AgentHandle { id: decoded.id });
                        Ok(Value::Cap(cid))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::AgentsWait => {
                match map_schema_decode(reply_schema::decode_agents_wait(&jval))? {
                    Ok(rep) => Ok(alloc_report_value_gc(
                        &mut GcHeapMut::new(&mut self.heap, &mut self.gc),
                        &rep,
                    )?),
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::AgentsJoinAny { remaining_handles } => {
                match map_schema_decode(reply_schema::decode_agents_join_any(
                    &jval,
                    Some(remaining_handles.len()),
                ))? {
                    Ok(decoded) => {
                        let rep_val = alloc_report_value_gc(
                            &mut GcHeapMut::new(&mut self.heap, &mut self.gc),
                            &decoded.report,
                        )?;
                        let mut rem = remaining_handles.clone();
                        rem.remove(decoded.index);
                        let rem_vals: Vec<Value> = rem.into_iter().map(Value::Cap).collect();
                        let rvhid = self.alloc_obj(HeapObj::Vec(rem_vals))?;
                        let thid = self.alloc_obj(HeapObj::Tuple(vec![
                            Value::Usize(decoded.index as u64),
                            rep_val,
                            Value::Heap(rvhid),
                        ]))?;
                        Ok(Value::Heap(thid))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::JudgeAsk => {
                match map_schema_decode(reply_schema::decode_judge_reply(req_method, &jval))? {
                    Ok(resp) => {
                        let mut needed = BASE_OBJ_BYTES
                            .saturating_mul(3)
                            .saturating_add(32)
                            .saturating_add(
                                (resp.answers.len() as u64).saturating_mul(MAP_ENTRY_BYTES),
                            )
                            .saturating_add(
                                BASE_OBJ_BYTES.saturating_add(resp.backend.len() as u64),
                            )
                            .saturating_add(6 * MAP_ENTRY_BYTES)
                            .saturating_add(BASE_OBJ_BYTES + SLOT_BYTES);
                        for (key, ans) in &resp.answers {
                            needed = needed
                                .saturating_add(BASE_OBJ_BYTES.saturating_add(key.len() as u64))
                                .saturating_add(BASE_OBJ_BYTES.saturating_add(ans.id.len() as u64))
                                .saturating_add(
                                    BASE_OBJ_BYTES.saturating_add(ans.kind.len() as u64),
                                )
                                .saturating_add(32u64.saturating_add(5 * MAP_ENTRY_BYTES))
                                .saturating_add(crate::json_conv::estimate_std_json_bytes(
                                    &ans.answer,
                                    0,
                                )?);
                        }
                        if let Some(meta) = &resp.metadata {
                            needed = needed
                                .saturating_add(crate::json_conv::estimate_std_json_map_bytes(meta)?);
                        }
                        self.ensure_memory_for(needed)?;
                        let mut answers_map = BTreeMap::new();
                        for (key, ans) in resp.answers {
                            let key_hid = self.alloc_str(key.clone())?;
                            let id_hid = self.alloc_str(ans.id)?;
                            let kind_hid = self.alloc_str(ans.kind)?;
                            let ans_val = self.alloc_std_json(&ans.answer)?;
                            let mut afields = BTreeMap::new();
                            afields.insert("id".to_string(), Value::Heap(id_hid));
                            afields.insert("kind".to_string(), Value::Heap(kind_hid));
                            afields.insert("answer".to_string(), ans_val);
                            afields.insert("prob".to_string(), Value::F64(ans.prob));
                            afields.insert("calibrated".to_string(), Value::Bool(ans.calibrated));
                            let ahid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::JudgeAnswer,
                                fields: afields,
                            })?;
                            answers_map.insert(
                                ValueKey::String(key),
                                (Value::Heap(key_hid), Value::Heap(ahid)),
                            );
                        }
                        let answers_hid = self.alloc_obj(HeapObj::BTreeMap(answers_map))?;
                        let backend_hid = self.alloc_str(resp.backend)?;
                        let meta_opt = match resp.metadata {
                            Some(m) => Some(Value::Heap(self.alloc_std_json_map(&m)?)),
                            None => None,
                        };
                        let meta_hid = self.alloc_obj(HeapObj::Option(meta_opt))?;
                        let mut fields = BTreeMap::new();
                        fields.insert("answers".to_string(), Value::Heap(answers_hid));
                        fields.insert("calibrated".to_string(), Value::Bool(resp.calibrated));
                        fields.insert("backend".to_string(), Value::Heap(backend_hid));
                        fields.insert("cached".to_string(), Value::Bool(resp.cached));
                        fields.insert("latency_ms".to_string(), Value::U64(resp.latency_ms));
                        fields.insert("metadata".to_string(), Value::Heap(meta_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::JudgeResponse,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::JudgeCheckCommand => {
                match map_schema_decode(reply_schema::decode_judge_check_command(&jval))? {
                    Ok(cc) => {
                        let mut needed = BASE_OBJ_BYTES
                            .saturating_mul(5)
                            .saturating_add(32)
                            .saturating_add(
                                BASE_OBJ_BYTES.saturating_add(cc.decision.len() as u64),
                            )
                            .saturating_add(8 * MAP_ENTRY_BYTES)
                            .saturating_add(BASE_OBJ_BYTES + SLOT_BYTES);
                        if let Some(r) = &cc.reason {
                            needed = needed
                                .saturating_add(crate::json_conv::estimate_std_json_bytes(r, 0)?);
                        }
                        if cc.metadata.is_some() {
                            needed = needed.saturating_add(
                                BASE_OBJ_BYTES.saturating_mul(3)
                                    .saturating_add(32)
                                    .saturating_add(2 * MAP_ENTRY_BYTES),
                            );
                        }
                        self.ensure_memory_for(needed)?;
                        let decision_hid = self.alloc_str(cc.decision)?;
                        let fc_hid =
                            self.alloc_obj(HeapObj::Option(cc.fail_closed.map(Value::Bool)))?;
                        let reason_opt = match &cc.reason {
                            Some(r) => Some(self.alloc_std_json(r)?),
                            None => None,
                        };
                        let reason_hid = self.alloc_obj(HeapObj::Option(reason_opt))?;
                        let meta_opt = match cc.metadata {
                            Some(md) => {
                                let pi_hid = self.alloc_obj(HeapObj::Option(
                                    md.prompt_injection.map(Value::Bool),
                                ))?;
                                let pe_hid = self.alloc_obj(HeapObj::Option(
                                    md.parse_error.map(Value::Bool),
                                ))?;
                                let mut mfields = BTreeMap::new();
                                mfields.insert("prompt_injection".to_string(), Value::Heap(pi_hid));
                                mfields.insert("parse_error".to_string(), Value::Heap(pe_hid));
                                Some(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                                    kind: CapTyKind::CommandCheckMetadata,
                                    fields: mfields,
                                })?))
                            }
                            None => None,
                        };
                        let meta_hid = self.alloc_obj(HeapObj::Option(meta_opt))?;
                        let mut fields = BTreeMap::new();
                        fields.insert("decision".to_string(), Value::Heap(decision_hid));
                        fields.insert("allowed".to_string(), Value::Bool(cc.allowed));
                        fields.insert("fast_path".to_string(), Value::Bool(cc.fast_path));
                        fields.insert("cached".to_string(), Value::Bool(cc.cached));
                        fields.insert("fail_closed".to_string(), Value::Heap(fc_hid));
                        fields.insert("latency_us".to_string(), Value::U64(cc.latency_us));
                        fields.insert("reason".to_string(), Value::Heap(reason_hid));
                        fields.insert("metadata".to_string(), Value::Heap(meta_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::CommandCheckResult,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::ExecRun => {
                match map_schema_decode(reply_schema::decode_exec_reply(req_method, &jval))? {
                    Ok(res) => {
                        let needed = (res.output.len() as u64)
                            .saturating_add((res.files_changed.len() as u64).saturating_mul(48))
                            .saturating_add(96);
                        self.ensure_memory_for(needed)?;
                        let job_hid = self.alloc_str(res.job_id)?;
                        let out_hid = self.alloc_str(res.output)?;
                        let out_file_opt = match res.out_file {
                            Some(s) => Some(Value::Heap(self.alloc_str(s)?)),
                            None => None,
                        };
                        let out_file_hid = self.alloc_obj(HeapObj::Option(out_file_opt))?;
                        let mut fc_vals = Vec::with_capacity(res.files_changed.len());
                        for p in res.files_changed {
                            fc_vals.push(Value::Heap(self.alloc_str(p)?));
                        }
                        let fc_hid = self.alloc_obj(HeapObj::Vec(fc_vals))?;
                        let mut fields = BTreeMap::new();
                        fields.insert("job_id".to_string(), Value::Heap(job_hid));
                        fields.insert("status".to_string(), Value::I32(res.status));
                        fields.insert("duration_ms".to_string(), Value::U64(res.duration_ms));
                        fields.insert("output".to_string(), Value::Heap(out_hid));
                        fields.insert("lines".to_string(), Value::U64(res.lines));
                        fields.insert("truncated".to_string(), Value::Bool(res.truncated));
                        fields.insert("out_file".to_string(), Value::Heap(out_file_hid));
                        fields.insert("files_changed".to_string(), Value::Heap(fc_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::ExecResult,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::ClockNow => {
                map_schema_decode(reply_schema::decode_clock_now(&jval))?.map(Value::U64)
            }
            PendingHostCallKind::RandU64 => {
                map_schema_decode(reply_schema::decode_rand_u64(&jval))?.map(Value::U64)
            }
            PendingHostCallKind::RandRange => {
                let bounds = extract_rand_range_bounds(&request.args);
                map_schema_decode(reply_schema::decode_rand_range(&jval, bounds))?.map(Value::U64)
            }
            PendingHostCallKind::AgentsJoinAll { .. }
            | PendingHostCallKind::RandShuffle { .. }
            | PendingHostCallKind::JoinCapReply { .. } => unreachable!(),
            PendingHostCallKind::VcRepo {
                repo,
                max_host_calls,
            } => match map_schema_decode(reply_schema::decode_vc_repo(&jval))? {
                Ok(decoded) => {
                    let cid = self.caps.alloc(CapEntry::VcRepo {
                        repo: decoded.repo.unwrap_or_else(|| repo.clone()),
                        writable: decoded.writable,
                        max_host_calls: *max_host_calls,
                        host_calls_used: 0,
                    });
                    Ok(Value::Cap(cid))
                }
                Err(e) => Err(e),
            },
            PendingHostCallKind::VcAt {
                repo,
                rev,
                writable,
                max_host_calls,
            } => match map_schema_decode(reply_schema::decode_vc_at(&jval))? {
                Ok(decoded) => {
                    let resolved_rev = decoded.rev.unwrap_or_else(|| rev.clone());
                    let eff_writable = *writable && decoded.writable;
                    let cid = self.caps.alloc(CapEntry::VcTree {
                        repo: repo.clone(),
                        rev: resolved_rev,
                        root: ".".to_string(),
                        writable: eff_writable,
                        max_host_calls: *max_host_calls,
                        host_calls_used: 0,
                    });
                    Ok(Value::Cap(cid))
                }
                Err(e) => Err(e),
            },
            PendingHostCallKind::VcSubdir {
                repo,
                rev,
                root,
                writable,
                max_host_calls,
            } => match map_schema_decode(reply_schema::decode_vc_subdir(&jval))? {
                Ok(decoded) => {
                    let resolved_root = decoded.root.unwrap_or_else(|| root.clone());
                    let eff_writable = *writable && decoded.writable;
                    let cid = self.caps.alloc(CapEntry::VcTree {
                        repo: repo.clone(),
                        rev: rev.clone(),
                        root: resolved_root,
                        writable: eff_writable,
                        max_host_calls: *max_host_calls,
                        host_calls_used: 0,
                    });
                    Ok(Value::Cap(cid))
                }
                Err(e) => Err(e),
            },
            PendingHostCallKind::VcRead => {
                if let Some(bytes) = payload {
                    let valid_envelope = jval.is_null()
                        || matches!(
                            reply_schema::decode_vc_read(&jval),
                            Ok(DecodedVcRead::PayloadRef { .. })
                        );
                    if !valid_envelope {
                        return Err(VmError::BadReply(
                            "vc.read: expected null or `bytes_in_payload: true` when raw payload is supplied".into(),
                        ));
                    }
                    let needed = (bytes.len() as u64)
                        .saturating_mul(SLOT_BYTES)
                        .saturating_add(24);
                    self.ensure_memory_for(needed)?;
                    let _ = self.heap.precheck_array_bytes(bytes.len(), SLOT_BYTES)?;
                    let vals: Vec<Value> = bytes.into_iter().map(Value::U8).collect();
                    Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(vals))?))
                } else {
                    match map_schema_decode(reply_schema::decode_vc_read_bytes(&jval))? {
                        Ok(bytes) => {
                            let needed = (bytes.len() as u64)
                                .saturating_mul(SLOT_BYTES)
                                .saturating_add(24);
                            self.ensure_memory_for(needed)?;
                            let _ = self.heap.precheck_array_bytes(bytes.len(), SLOT_BYTES)?;
                            let vals: Vec<Value> = bytes.into_iter().map(Value::U8).collect();
                            Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(vals))?))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            PendingHostCallKind::VcList => {
                match map_schema_decode(reply_schema::decode_vc_list(&jval))? {
                    Ok(entries) => {
                        let needed = (entries.len() as u64)
                            .saturating_mul(64)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(entries.len(), 64)?;
                        let mut out = Vec::with_capacity(entries.len());
                        for item in entries {
                            let name_hid = self.alloc_str(item.name)?;
                            let kind_hid = self.alloc_str(item.kind)?;
                            let mut fields = BTreeMap::new();
                            fields.insert("name".to_string(), Value::Heap(name_hid));
                            fields.insert("kind".to_string(), Value::Heap(kind_hid));
                            fields.insert("size".to_string(), Value::U64(item.size));
                            let ehid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::VcDirEntry,
                                fields,
                            })?;
                            out.push(Value::Heap(ehid));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(out))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcStat => {
                match map_schema_decode(reply_schema::decode_vc_stat(&jval))? {
                    Ok(meta) => {
                        let kind_hid = self.alloc_str(meta.kind)?;
                        let mut fields = BTreeMap::new();
                        fields.insert("kind".to_string(), Value::Heap(kind_hid));
                        fields.insert("size".to_string(), Value::U64(meta.size));
                        fields.insert("executable".to_string(), Value::Bool(meta.executable));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::VcMetadata,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcDiff => {
                match map_schema_decode(reply_schema::decode_vc_diff(&jval))? {
                    Ok(s) => {
                        self.ensure_memory_for(24u64.saturating_add(s.len() as u64))?;
                        Ok(Value::Heap(self.alloc_str(s)?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcSearch => {
                match map_schema_decode(reply_schema::decode_vc_search(&jval))? {
                    Ok(hits) => {
                        let needed = (hits.len() as u64).saturating_mul(64).saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(hits.len(), 64)?;
                        let mut out = Vec::with_capacity(hits.len());
                        for item in hits {
                            let path_hid = self.alloc_str(item.path)?;
                            let text_hid = self.alloc_str(item.text)?;
                            let mut fields = BTreeMap::new();
                            fields.insert("path".to_string(), Value::Heap(path_hid));
                            fields.insert("line_no".to_string(), Value::U32(item.line_no));
                            fields.insert("text".to_string(), Value::Heap(text_hid));
                            let hhid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::SearchHit,
                                fields,
                            })?;
                            out.push(Value::Heap(hhid));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(out))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcLog => {
                match map_schema_decode(reply_schema::decode_vc_log(&jval))? {
                    Ok(entries) => {
                        let needed = (entries.len() as u64)
                            .saturating_mul(64)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(entries.len(), 64)?;
                        let mut out = Vec::with_capacity(entries.len());
                        for item in entries {
                            let rev_hid = self.alloc_str(item.rev)?;
                            let by_hid = self.alloc_str(item.by)?;
                            let desc_hid = self.alloc_str(item.desc)?;
                            let mut fields = BTreeMap::new();
                            fields.insert("seq".to_string(), Value::U64(item.seq));
                            fields.insert("rev".to_string(), Value::Heap(rev_hid));
                            fields.insert("by".to_string(), Value::Heap(by_hid));
                            fields.insert("desc".to_string(), Value::Heap(desc_hid));
                            fields.insert("ts".to_string(), Value::U64(item.ts));
                            let lhid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::LogEntry,
                                fields,
                            })?;
                            out.push(Value::Heap(lhid));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(out))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcBlame => {
                match map_schema_decode(reply_schema::decode_vc_blame(&jval))? {
                    Ok(lines) => {
                        let needed = (lines.len() as u64)
                            .saturating_mul(64)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(lines.len(), 64)?;
                        let mut out = Vec::with_capacity(lines.len());
                        for item in lines {
                            let rev_hid = self.alloc_str(item.rev)?;
                            let by_hid = self.alloc_str(item.by)?;
                            let mut fields = BTreeMap::new();
                            fields.insert("line_no".to_string(), Value::U32(item.line_no));
                            fields.insert("main_seq".to_string(), Value::U64(item.main_seq));
                            fields.insert("rev".to_string(), Value::Heap(rev_hid));
                            fields.insert("by".to_string(), Value::Heap(by_hid));
                            let bhid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::BlameLine,
                                fields,
                            })?;
                            out.push(Value::Heap(bhid));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(out))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcFindings => {
                match map_schema_decode(reply_schema::decode_vc_findings(&jval))? {
                    Ok(diags) => {
                        let needed = (diags.len() as u64)
                            .saturating_mul(64)
                            .saturating_add(24);
                        self.ensure_memory_for(needed)?;
                        let _ = self.heap.precheck_array_bytes(diags.len(), 64)?;
                        let mut out = Vec::with_capacity(diags.len());
                        for item in diags {
                            let path_hid = self.alloc_str(item.path)?;
                            let sev_hid = self.alloc_str(item.severity)?;
                            let rule_hid = self.alloc_str(item.rule_id)?;
                            let msg_hid = self.alloc_str(item.message)?;
                            let mut fields = BTreeMap::new();
                            fields.insert("path".to_string(), Value::Heap(path_hid));
                            fields.insert("start_line".to_string(), Value::U32(item.start_line));
                            fields.insert("end_line".to_string(), Value::U32(item.end_line));
                            fields.insert("severity".to_string(), Value::Heap(sev_hid));
                            fields.insert("rule_id".to_string(), Value::Heap(rule_hid));
                            fields.insert("message".to_string(), Value::Heap(msg_hid));
                            let dhid = self.alloc_obj(HeapObj::CapStruct {
                                kind: CapTyKind::Diagnostic,
                                fields,
                            })?;
                            out.push(Value::Heap(dhid));
                        }
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Vec(out))?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcStatus => {
                match map_schema_decode(reply_schema::decode_vc_status(&jval))? {
                    Ok(st) => {
                        let needed = (st.conflicts.len() as u64)
                            .saturating_mul(SLOT_BYTES)
                            .saturating_add(64);
                        self.ensure_memory_for(needed)?;
                        let _ = self
                            .heap
                            .precheck_array_bytes(st.conflicts.len(), SLOT_BYTES)?;
                        let status_hid = self.alloc_str(st.status)?;
                        let rev_hid = self.alloc_str(st.rev_id)?;
                        let mut conflicts_vals = Vec::with_capacity(st.conflicts.len());
                        for c in st.conflicts {
                            conflicts_vals.push(Value::Heap(self.alloc_str(c)?));
                        }
                        let conflicts_hid = self.alloc_obj(HeapObj::Vec(conflicts_vals))?;
                        let mut fields = BTreeMap::new();
                        fields.insert("status".to_string(), Value::Heap(status_hid));
                        fields.insert("rev_id".to_string(), Value::Heap(rev_hid));
                        fields.insert("conflicts".to_string(), Value::Heap(conflicts_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::ChangeStatus,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcCommit => {
                match map_schema_decode(reply_schema::decode_vc_commit(&jval))? {
                    Ok(rev_ref) => {
                        let cid_hid = self.alloc_str(rev_ref.change_id)?;
                        let rev_hid = self.alloc_str(rev_ref.rev_id)?;
                        let mut fields = BTreeMap::new();
                        fields.insert("change_id".to_string(), Value::Heap(cid_hid));
                        fields.insert("rev_id".to_string(), Value::Heap(rev_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::RevisionRef,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcCheck => {
                match map_schema_decode(reply_schema::decode_vc_check(&jval))? {
                    Ok(cr) => {
                        let needed = (cr.action_result_ids.len() as u64)
                            .saturating_mul(SLOT_BYTES)
                            .saturating_add(64);
                        self.ensure_memory_for(needed)?;
                        let _ = self
                            .heap
                            .precheck_array_bytes(cr.action_result_ids.len(), SLOT_BYTES)?;
                        let mut ids_vals = Vec::with_capacity(cr.action_result_ids.len());
                        for id in cr.action_result_ids {
                            ids_vals.push(Value::Heap(self.alloc_str(id)?));
                        }
                        let ids_hid = self.alloc_obj(HeapObj::Vec(ids_vals))?;
                        let mut fields = BTreeMap::new();
                        fields.insert("passed".to_string(), Value::Bool(cr.passed));
                        fields.insert("action_result_ids".to_string(), Value::Heap(ids_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::CheckRun,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
            PendingHostCallKind::VcSubmit => {
                match map_schema_decode(reply_schema::decode_vc_submit(&jval))? {
                    Ok(sub) => {
                        let state_hid = self.alloc_str(sub.state)?;
                        let seq_opt = sub.main_seq.map(Value::U64);
                        let seq_hid = self.alloc_obj(HeapObj::Option(seq_opt))?;
                        let mut fields = BTreeMap::new();
                        fields.insert("state".to_string(), Value::Heap(state_hid));
                        fields.insert("main_seq".to_string(), Value::Heap(seq_hid));
                        Ok(Value::Heap(self.alloc_obj(HeapObj::CapStruct {
                            kind: CapTyKind::SubmitStatus,
                            fields,
                        })?))
                    }
                    Err(e) => Err(e),
                }
            }
        };

        match ok_res {
            Ok(v) => self.alloc_ok(v),
            Err(e) => self.alloc_err(&e),
        }
    }

    fn run_inner(&mut self) -> Result<VmOutcome, VmError> {
        if self.finished {
            return Err(VmError::AlreadyFinished);
        }
        self.check_preemption()?;
        if let Some(ref p) = self.pending_host_call {
            return Ok(VmOutcome::HostCall(p.request.clone()));
        }

        loop {
            if let Some(ref p) = self.pending_host_call {
                return Ok(VmOutcome::HostCall(p.request.clone()));
            }
            if self.frames.is_empty() {
                self.finished = true;
                return Ok(VmOutcome::Finished(Value::Unit));
            }
            self.maybe_gc()?;

            let top_idx = self.frames.len() - 1;
            if self.frames[top_idx].active_iter.is_some() {
                self.drive_active_iter()?;
                continue;
            }
            if self.frames[top_idx].active_fmt.is_some() {
                self.drive_active_fmt()?;
                continue;
            }
            if self.frames[top_idx].active_sort_by.is_some() {
                self.drive_active_sort_by()?;
                continue;
            }
            if self.frames[top_idx].active_sort_key.is_some() {
                self.drive_active_sort_key()?;
                continue;
            }
            if self.frames[top_idx].active_join.is_some() {
                self.drive_active_join()?;
                continue;
            }

            let fn_idx = self.frames[top_idx].fn_idx;
            let pc = self.frames[top_idx].pc;
            let op = self
                .module
                .functions
                .get(fn_idx as usize)
                .and_then(|f| f.code.get(pc))
                .cloned()
                .ok_or_else(|| {
                    VmError::InvalidBytecode(format!("pc {pc} out of bounds in function {fn_idx}"))
                })?;

            let saved_pc = pc;
            let fuel_cp = self.checkpoint_fuel(top_idx, fn_idx);
            let saved_gc_cycles = self.gc.gc_cycles;
            self.frames[top_idx].pc += 1;
            if let Err(err) = self.charge_fuel(1) {
                if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                    self.frames[top_idx].pc = saved_pc;
                    if self.gc.gc_cycles == saved_gc_cycles {
                        self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                    }
                }
                return Err(err);
            }

            let mut post_commit = false;
            match self.exec_op(fn_idx, pc as u32, op, &mut post_commit) {
                Ok(Some(ret_val)) => {
                    self.finished = true;
                    return Ok(VmOutcome::Finished(ret_val));
                }
                Ok(None) => {}
                Err(VmError::Panic(mut p)) => {
                    if p.fn_idx.is_none() {
                        p.fn_idx = Some(fn_idx);
                    }
                    if p.pc.is_none() {
                        p.pc = Some(pc as u32);
                    }
                    return Err(VmError::Panic(p));
                }
                Err(e) => {
                    if !post_commit
                        && matches!(e, VmError::Limit(LimitKind::Fuel | LimitKind::Memory))
                        && self.frames.len().saturating_sub(1) == top_idx
                    {
                        self.frames[top_idx].pc = saved_pc;
                        if self.gc.gc_cycles == saved_gc_cycles {
                            self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                        }
                    }
                    if let VmError::InvalidBytecode(msg) = e {
                        let func = &self.module.functions[fn_idx as usize];
                        let op_ref = &func.code[pc];
                        return Err(VmError::InvalidBytecode(format!(
                            "{msg} [in {}@{pc}: {op_ref:?}]",
                            func.name
                        )));
                    }
                    return Err(e);
                }
            }
        }
    }

    fn checkpoint_fuel(&self, top_idx: usize, fn_idx: FnIdx) -> (u64, u64, u64, u64) {
        let frame_fuel = self.frames.get(top_idx).map_or(0, |f| f.fn_fuel);
        let (stats_total, stats_max) = self
            .fn_fuel_stats
            .get(fn_idx as usize)
            .map_or((0, 0), |s| (s.total_fuel, s.max_single_call_fuel));
        (self.fuel_used, frame_fuel, stats_total, stats_max)
    }

    fn rollback_fuel(
        &mut self,
        top_idx: usize,
        fn_idx: FnIdx,
        (fuel_used, frame_fuel, stats_total, stats_max): (u64, u64, u64, u64),
    ) {
        self.fuel_used = fuel_used;
        if let Some(frame) = self.frames.get_mut(top_idx) {
            frame.fn_fuel = frame_fuel;
        }
        if let Some(stats) = self.fn_fuel_stats.get_mut(fn_idx as usize) {
            stats.total_fuel = stats_total;
            stats.max_single_call_fuel = stats_max;
        }
    }

    fn charge_fuel(&mut self, amount: u64) -> Result<(), VmError> {
        let next = self
            .fuel_used
            .checked_add(amount)
            .ok_or(VmError::Limit(LimitKind::Fuel))?;
        if next > self.limits.max_fuel {
            return Err(VmError::Limit(LimitKind::Fuel));
        }
        self.fuel_used = next;
        if let Some(frame) = self.frames.last_mut() {
            frame.fn_fuel = frame.fn_fuel.saturating_add(amount);
            if let Some(stats) = self.fn_fuel_stats.get_mut(frame.fn_idx as usize) {
                stats.total_fuel = stats.total_fuel.saturating_add(amount);
                if frame.fn_fuel > stats.max_single_call_fuel {
                    stats.max_single_call_fuel = frame.fn_fuel;
                }
            }
        }
        if self.preempt_check_countdown == 0 {
            self.preempt_check_countdown = PREEMPT_CHECK_INTERVAL;
            self.check_preemption()?;
        } else {
            self.preempt_check_countdown -= 1;
        }
        Ok(())
    }

    fn charge_global_host_call(
        &mut self,
        cap_id: Option<CapId>,
        cap_name: &str,
    ) -> Result<(), VmError> {
        if self.host_calls_used >= self.limits.default_max_host_calls {
            self.last_limit_cap = None;
            return Err(VmError::Limit(LimitKind::HostCalls));
        }
        if let Err(err) = self.caps.charge_host_call(cap_id, cap_name, &self.limits) {
            if matches!(err, VmError::Limit(LimitKind::HostCalls)) {
                self.last_limit_cap = Some(cap_name.to_owned());
            }
            return Err(err);
        }
        self.host_calls_used += 1;
        Ok(())
    }

    fn read_current_reg(&self, reg: Reg) -> Result<Value, VmError> {
        let top_idx = self.frames.len() - 1;
        let alias = self.frames[top_idx]
            .capture_aliases
            .get(reg as usize)
            .cloned()
            .flatten();
        if let Some(al) = alias {
            let locals = ReadonlyLocals {
                frames: &self.frames,
            };
            return read_place_value(&self.module, &self.heap, &locals, &al);
        }
        resolve_reg_raw(&self.frames, top_idx, reg)
    }

    fn write_current_reg(&mut self, reg: Reg, val: Value) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        let alias = self.frames[top_idx]
            .capture_aliases
            .get(reg as usize)
            .cloned()
            .flatten();
        if let Some(al) = alias {
            let mut locals = MutLocals {
                frames: &mut self.frames,
            };
            return write_place_value(&self.module, &mut self.heap, &mut locals, &al, val);
        }
        let slot = self.frames[top_idx]
            .regs
            .get_mut(reg as usize)
            .ok_or_else(|| VmError::InvalidBytecode(format!("register r{reg} out of bounds")))?;
        *slot = val;
        Ok(())
    }

    fn clear_moved_reg(&mut self, reg: Reg) -> Result<(), VmError> {
        let mut cur_frame = self.frames.len() - 1;
        let mut cur_reg = reg;
        for _ in 0..32 {
            let alias = self.frames[cur_frame]
                .capture_aliases
                .get(cur_reg as usize)
                .cloned()
                .flatten();
            if let Some(al) = alias {
                if al.proj.is_empty()
                    && let PlaceRoot::Local {
                        frame_idx: nf,
                        reg: nr,
                    } = al.root
                {
                    cur_frame = nf;
                    cur_reg = nr;
                    continue;
                }
                let mut locals = MutLocals {
                    frames: &mut self.frames,
                };
                return clear_place_value_moved(&self.module, &mut self.heap, &mut locals, &al);
            }
            let slot = self.frames[cur_frame]
                .regs
                .get_mut(cur_reg as usize)
                .ok_or_else(|| {
                    VmError::InvalidBytecode(format!("register r{cur_reg} out of bounds"))
                })?;
            *slot = Value::Unit;
            return Ok(());
        }
        Err(VmError::Limit(LimitKind::RecursionDepth))
    }

    fn make_reg_place(&self, frame_idx: usize, reg: Reg, is_mut: bool) -> Place {
        if let Some(Some(al)) = self.frames[frame_idx].capture_aliases.get(reg as usize) {
            let mut p = al.clone();
            p.is_mut = is_mut;
            return p;
        }
        Place::local(frame_idx, reg, is_mut)
    }

    fn push_call_frame(
        &mut self,
        fn_idx: FnIdx,
        args: Vec<Value>,
        capture_aliases: Vec<Option<Place>>,
        return_target: ReturnTarget,
    ) -> Result<(), VmError> {
        if self.frames.len() >= self.limits.max_recursion_depth {
            return Err(VmError::Limit(LimitKind::RecursionDepth));
        }
        let fdesc = self.module.functions.get(fn_idx as usize).ok_or_else(|| {
            VmError::InvalidBytecode(format!("invalid fn_idx {fn_idx}"))
        })?;
        let mut regs = vec![Value::Unit; fdesc.reg_count as usize];
        let mut aliases = vec![None; fdesc.reg_count as usize];
        let cap_cnt = fdesc.capture_count as usize;
        for (i, al) in capture_aliases.into_iter().enumerate() {
            if i < cap_cnt && i < aliases.len() {
                aliases[i] = al;
            }
        }
        for (i, arg) in args.into_iter().enumerate() {
            let reg_idx = if fdesc.is_closure { cap_cnt + i } else { i };
            if let Some(slot) = regs.get_mut(reg_idx) {
                *slot = arg;
            }
        }
        if let Some(stats) = self.fn_fuel_stats.get_mut(fn_idx as usize) {
            stats.calls += 1;
        }
        self.frames.push(CallFrame {
            fn_idx,
            pc: 0,
            regs,
            capture_aliases: aliases,
            return_target,
            fn_fuel: 0,
            active_iter: None,
            active_fmt: None,
            active_sort_by: None,
            active_sort_key: None,
            active_join: None,
        });
        Ok(())
    }

    fn invoke_fn(
        &mut self,
        _dst: Reg,
        fn_idx: FnIdx,
        args: Vec<Value>,
        return_target: ReturnTarget,
    ) -> Result<(), VmError> {
        self.push_call_frame(fn_idx, args, Vec::new(), return_target)
    }

    fn invoke_closure_val(
        &mut self,
        closure_val: Value,
        args: Vec<Value>,
        return_target: ReturnTarget,
    ) -> Result<(), VmError> {
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &closure_val)?;
        let Value::Heap(chid) = peeled else {
            return Err(VmError::InvalidBytecode(format!(
                "CallClosure on non-closure {peeled:?}"
            )));
        };
        let (fn_idx, captures) = match self.heap.get(chid)? {
            HeapObj::Closure { fn_idx, captures } => (*fn_idx, captures.clone()),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "CallClosure on {other:?}"
                )));
            }
        };
        let mut aliases = Vec::with_capacity(captures.len());
        for (i, cap) in captures.iter().enumerate() {
            match cap {
                ClosureCapture::Owned(_) => aliases.push(Some(Place {
                    root: PlaceRoot::Heap(chid),
                    proj: vec![Projection::ClosureCapture(i)],
                    is_mut: true,
                })),
                ClosureCapture::Ref(p) => aliases.push(Some(p.clone())),
            }
        }
        self.push_call_frame(fn_idx, args, aliases, return_target)
    }

    fn deliver_inline_return(
        &mut self,
        _dst: Reg,
        target: ReturnTarget,
        ret_val: Value,
    ) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        match target {
            ReturnTarget::WriteReg { dst } => self.write_current_reg(dst, ret_val),
            ReturnTarget::WriteConst { const_idx, dst } => {
                if let Some(slot) = self.const_vals.get_mut(const_idx as usize) {
                    *slot = Some(ret_val.clone());
                }
                self.write_current_reg(dst, ret_val)
            }
            ReturnTarget::IterAdvance { .. } => {
                if let Some(ref mut iter_state) = self.frames[top_idx].active_iter {
                    iter_state.pending_value = Some(Some(ret_val));
                }
                Ok(())
            }
            ReturnTarget::SortByCmp => {
                let ord = match ret_val {
                    Value::Ordering(o) => o,
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "sort_by comparator returned {other:?}"
                        )));
                    }
                };
                if let Some(ref mut sb) = self.frames[top_idx].active_sort_by {
                    sb.last_cmp = Some(ord);
                }
                Ok(())
            }
            ReturnTarget::SortByKeyEval => {
                if let Some(ref mut sk) = self.frames[top_idx].active_sort_key {
                    sk.keys.push(ret_val);
                }
                Ok(())
            }
            ReturnTarget::MapEntryAndModify { dst, self_val } => self.write_current_reg(dst, self_val),
            ReturnTarget::MapEntryOrInsert {
                dst,
                map_hid,
                key_val,
                key,
                ..
            } => {
                self.heap.ensure_growth(map_hid, MAP_ENTRY_BYTES)?;
                match self.heap.get_mut(map_hid)? {
                    HeapObj::BTreeMap(m) => {
                        m.insert(key.clone(), (key_val, ret_val));
                    }
                    HeapObj::HashMap(m) => {
                        m.insert(key.clone(), (key_val, ret_val));
                    }
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "MapEntryOrInsert on non-map".into(),
                        ));
                    }
                }
                self.heap.sync_slot_cost(map_hid)?;
                self.write_current_reg(
                    dst,
                    Value::Ref(Place {
                        root: PlaceRoot::Heap(map_hid),
                        proj: vec![Projection::MapKey(key)],
                        is_mut: true,
                    }),
                )
            }
            ReturnTarget::FmtAdvance => {
                if let Some(fmt_state) = self.frames[top_idx].active_fmt.as_mut() {
                    fmt_state.pending_user_ret = Some(ret_val);
                    Ok(())
                } else {
                    Err(VmError::InvalidBytecode(
                        "ReturnTarget::FmtAdvance without active_fmt".into(),
                    ))
                }
            }
            ReturnTarget::JoinSlot {
                join_frame_idx,
                slot_idx,
            } => {
                if join_frame_idx != top_idx {
                    return Err(VmError::InvalidBytecode(
                        "JoinSlot frame mismatch on return".into(),
                    ));
                }
                let Some(mut join) = self.frames[top_idx].active_join.take() else {
                    return Err(VmError::InvalidBytecode(
                        "ReturnTarget::JoinSlot without active_join".into(),
                    ));
                };
                let fid = *join.slots.get(slot_idx).ok_or_else(|| {
                    VmError::InvalidBytecode("JoinSlot index out of bounds".into())
                })?;
                if join.is_any {
                    self.finish_join_any_from_slot(join, slot_idx, ret_val)
                } else {
                    if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                        *st = FutureState::Completed;
                    }
                    join.results[slot_idx] = Some(ret_val);
                    join.cursor += 1;
                    self.frames[top_idx].active_join = Some(join);
                    Ok(())
                }
            }
            ReturnTarget::TopLevel => Err(VmError::InvalidBytecode(
                "unexpected inline TopLevel return".into(),
            )),
        }
    }

    fn exec_op(
        &mut self,
        _fn_idx: FnIdx,
        _pc: u32,
        op: Op,
        post_commit: &mut bool,
    ) -> Result<Option<Value>, VmError> {
        let top_idx = self.frames.len() - 1;
        match op {
            Op::LoadUnit { dst } => self.write_current_reg(dst, Value::Unit)?,
            Op::LoadBool { dst, val } => self.write_current_reg(dst, Value::Bool(val))?,
            Op::LoadChar { dst, val } => self.write_current_reg(dst, Value::Char(val))?,
            Op::LoadInt { dst, val, ty } => {
                let v = match ty {
                    ScalarTy::I8 => Value::I8(val as i8),
                    ScalarTy::I16 => Value::I16(val as i16),
                    ScalarTy::I32 => Value::I32(val as i32),
                    ScalarTy::I64 => Value::I64(val as i64),
                    ScalarTy::I128 => Value::I128(val),
                    ScalarTy::Isize => Value::Isize(val as i64),
                    ScalarTy::U8 => Value::U8(val as u8),
                    ScalarTy::U16 => Value::U16(val as u16),
                    ScalarTy::U32 => Value::U32(val as u32),
                    ScalarTy::U64 => Value::U64(val as u64),
                    ScalarTy::U128 => Value::U128(val as u128),
                    ScalarTy::Usize => Value::Usize(val as u64),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "LoadInt non-int type {other:?}"
                        )));
                    }
                };
                self.write_current_reg(dst, v)?;
            }
            Op::LoadU128 { dst, val } => {
                self.write_current_reg(dst, Value::U128(val))?;
            }
            Op::LoadFloat { dst, bits } => {
                self.write_current_reg(dst, Value::F64(f64::from_bits(bits)))?;
            }
            Op::LoadF32 { dst, bits } => {
                self.write_current_reg(dst, Value::F32(f32::from_bits(bits)))?;
            }
            Op::LoadStr { dst, pool_idx } => {
                self.write_current_reg(dst, Value::Ref(Place::static_str(pool_idx)))?;
            }
            Op::LoadBytes { dst, pool_idx } => {
                self.write_current_reg(dst, Value::Ref(Place::static_bytes(pool_idx)))?;
            }
            Op::LoadFn { dst, fn_idx } => {
                let hid = self.alloc_obj(HeapObj::Closure {
                    fn_idx,
                    captures: Vec::new(),
                })?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::LoadConst { dst, const_idx } => {
                if let Some(Some(cached)) = self.const_vals.get(const_idx as usize).cloned() {
                    let v = self.copy_val_if_copy_agg(&cached)?;
                    self.write_current_reg(dst, v)?;
                } else {
                    let init_fn = self
                        .module
                        .consts
                        .get(const_idx as usize)
                        .ok_or_else(|| {
                            VmError::InvalidBytecode(format!("invalid const_idx {const_idx}"))
                        })?
                        .init_fn;
                    self.push_call_frame(
                        init_fn,
                        Vec::new(),
                        Vec::new(),
                        ReturnTarget::WriteConst { const_idx, dst },
                    )?;
                }
            }
            Op::Move { dst, src } => {
                let v = self.read_current_reg(src)?;
                if dst != src {
                    self.clear_moved_reg(src)?;
                }
                self.write_current_reg(dst, v)?;
            }
            Op::Copy { dst, src } => {
                let v = self.read_current_reg(src)?;
                let copied = self.copy_val_if_copy_agg(&v)?;
                self.write_current_reg(dst, copied)?;
            }
            Op::CloneVal { dst, src } => {
                self.ensure_memory_for(BASE_OBJ_BYTES)?;
                self.charge_fuel(3)?;
                let v = self.read_current_reg(src)?;
                let cloned = self.clone_val_deep(&v)?;
                self.write_current_reg(dst, cloned)?;
            }
            Op::MakeTuple { dst, elems } => {
                let mut vs = Vec::with_capacity(elems.len());
                for r in elems {
                    vs.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Tuple(vs))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeArray { dst, elems } => {
                let mut vs = Vec::with_capacity(elems.len());
                for r in elems {
                    vs.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Array(vs))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeArrayRepeat { dst, val, count } => {
                let needed = (count as u64)
                    .saturating_mul(SLOT_BYTES)
                    .saturating_add(BASE_OBJ_BYTES);
                self.ensure_memory_for(needed)?;
                let _ = self.heap.precheck_array_bytes(count, SLOT_BYTES)?;
                self.charge_fuel((count as u64) / 4)?;
                let elem = self.read_current_reg(val)?;
                let mut vs = Vec::with_capacity(count);
                for _ in 0..count {
                    match self.clone_val_deep(&elem) {
                        Ok(v) => vs.push(v),
                        Err(e) => {
                            for item in vs {
                                let _ = self.heap.drop_value(item);
                            }
                            return Err(e);
                        }
                    }
                }
                let hid = self.alloc_obj(HeapObj::Array(vs))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeVec { dst, elems } => {
                let mut vs = Vec::with_capacity(elems.len());
                for r in elems {
                    vs.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Vec(vs))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeVecRepeat { dst, val, count } => {
                let cval = self.read_current_reg(count)?;
                let cnt = as_usize_vm(&cval, "vec![x; n]")?;
                let needed = (cnt as u64)
                    .saturating_mul(SLOT_BYTES)
                    .saturating_add(BASE_OBJ_BYTES);
                self.ensure_memory_for(needed)?;
                let _ = self.heap.precheck_array_bytes(cnt, SLOT_BYTES)?;
                self.charge_fuel((cnt as u64) / 4)?;
                let elem = self.read_current_reg(val)?;
                let mut vs = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    match self.clone_val_deep(&elem) {
                        Ok(v) => vs.push(v),
                        Err(e) => {
                            for item in vs {
                                let _ = self.heap.drop_value(item);
                            }
                            return Err(e);
                        }
                    }
                }
                let hid = self.alloc_obj(HeapObj::Vec(vs))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeStruct {
                dst,
                struct_id,
                fields,
            } => {
                let mut fs = Vec::with_capacity(fields.len());
                for r in fields {
                    fs.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Struct {
                    struct_id,
                    fields: fs,
                })?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeCapStruct { dst, kind, fields } => {
                self.exec_make_cap_struct(dst, kind, &fields)?;
            }
            Op::MakeEnum {
                dst,
                enum_id,
                variant_idx,
                fields,
            } => {
                let mut fs = Vec::with_capacity(fields.len());
                for r in fields {
                    fs.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Enum {
                    enum_id,
                    variant_idx,
                    fields: fs,
                })?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeBuiltinVariant { dst, kind, fields } => {
                self.exec_make_builtin_variant(dst, &kind, &fields)?;
            }
            Op::MakeRange {
                dst,
                start,
                end,
                inclusive,
            } => {
                let s = start.map(|r| self.read_current_reg(r)).transpose()?;
                let e = end.map(|r| self.read_current_reg(r)).transpose()?;
                let hid = self.alloc_obj(HeapObj::Range {
                    start: s,
                    end: e,
                    inclusive,
                })?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeClosure {
                dst,
                fn_idx,
                captures,
            } => {
                let mut cap_vals = Vec::with_capacity(captures.len());
                for (reg, mode) in captures {
                    match mode {
                        CaptureMode::ByValue => {
                            let v = self.read_current_reg(reg)?;
                            let copied = self.copy_val_if_copy_agg(&v)?;
                            cap_vals.push(ClosureCapture::Owned(copied));
                        }
                        CaptureMode::ByRef => {
                            let p = self.make_reg_place(top_idx, reg, false);
                            cap_vals.push(ClosureCapture::Ref(p));
                        }
                        CaptureMode::ByRefMut => {
                            let p = self.make_reg_place(top_idx, reg, true);
                            cap_vals.push(ClosureCapture::Ref(p));
                        }
                    }
                }
                let hid = self.alloc_obj(HeapObj::Closure {
                    fn_idx,
                    captures: cap_vals,
                })?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::BoxNew { dst, val } => {
                let v = self.read_current_reg(val)?;
                let hid = self.alloc_obj(HeapObj::Box(v))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::BoxToDyn {
                dst,
                boxed_val,
                vtable_id,
            } => {
                let mut cur = self.read_current_reg(boxed_val)?;
                let box_hid = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let mut steps = 0usize;
                    while let Value::Ref(p) = &cur {
                        steps += 1;
                        if steps > 16 {
                            return Err(VmError::Limit(LimitKind::RecursionDepth));
                        }
                        cur = read_place_value(&self.module, &self.heap, &locals, p)?;
                    }
                    match cur {
                        Value::Heap(hid) if matches!(self.heap.get(hid)?, HeapObj::Box(_)) => hid,
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "BoxToDyn on non-Box {other:?}"
                            )));
                        }
                    }
                };
                let dhid = self.alloc_obj(HeapObj::DynTrait { vtable_id, box_hid })?;
                self.write_current_reg(dst, Value::Heap(dhid))?;
            }
            Op::UnsizeRef { dst, src, kind } => {
                let sv = self.read_current_reg(src)?;
                let res = self.exec_unsize_ref(&sv, kind)?;
                self.write_current_reg(dst, res)?;
            }
            Op::RefLocal { dst, src, is_mut } => {
                let p = self.make_reg_place(top_idx, src, is_mut);
                self.write_current_reg(dst, Value::Ref(p))?;
            }
            Op::RefField {
                dst,
                base,
                field_idx,
                field_name,
                is_mut,
            } => {
                let base_val = self.read_current_reg(base)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &base_val)?;
                if let Value::Cap(cid) = peeled {
                    let child = self.caps.get_cx_field(cid, &field_name)?;
                    let bhid = self.alloc_obj(HeapObj::Box(child))?;
                    self.write_current_reg(
                        dst,
                        Value::Ref(Place {
                            root: PlaceRoot::Heap(bhid),
                            proj: vec![Projection::Deref],
                            is_mut,
                        }),
                    )?;
                } else {
                    let p = self.build_field_place(top_idx, base, field_idx, &field_name, is_mut)?;
                    self.write_current_reg(dst, Value::Ref(p))?;
                }
            }
            Op::RefIndex {
                dst,
                base,
                idx,
                kind,
                is_mut,
            } => {
                let r = self.exec_ref_or_read_index(top_idx, base, idx, kind, Some(is_mut))?;
                self.write_current_reg(dst, r)?;
            }
            Op::RefVariantField {
                dst,
                src,
                field_idx,
                is_mut,
            } => {
                let sv = self.read_current_reg(src)?;
                let p = match sv {
                    Value::Ref(base_p) => append_place_proj(base_p, Projection::Field(field_idx), is_mut),
                    Value::Heap(hid) => Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![Projection::Field(field_idx)],
                        is_mut,
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "RefVariantField on {other:?}"
                        )));
                    }
                };
                self.write_current_reg(dst, Value::Ref(p))?;
            }
            Op::RefBuiltinField {
                dst,
                src,
                field_idx,
                field_name,
                is_mut,
            } => {
                let v = self.exec_builtin_field_access(
                    src,
                    field_idx,
                    field_name.as_deref(),
                    Some(is_mut),
                )?;
                self.write_current_reg(dst, v)?;
            }
            Op::RefDeref {
                dst,
                ptr_reg,
                is_mut,
            } => {
                let pv = self.read_current_reg(ptr_reg)?;
                let res = match pv {
                    Value::Ref(mut p) => {
                        p.is_mut = is_mut;
                        Value::Ref(p)
                    }
                    Value::Rc(hid) => Value::Ref(Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![Projection::Deref],
                        is_mut,
                    }),
                    Value::RefGuard(ghid) => match self.heap.get(ghid)? {
                        HeapObj::RefGuard { cell_hid, .. } => Value::Ref(Place {
                            root: PlaceRoot::Heap(*cell_hid),
                            proj: vec![Projection::Deref],
                            is_mut,
                        }),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "RefDeref on invalid RefGuard {other:?}"
                            )));
                        }
                    },
                    Value::Heap(hid) => match self.heap.get(hid)? {
                        HeapObj::DynTrait { .. } => Value::Ref(Place::heap(hid, is_mut)),
                        _ => Value::Ref(Place {
                            root: PlaceRoot::Heap(hid),
                            proj: vec![Projection::Deref],
                            is_mut,
                        }),
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "RefDeref on non-pointer {other:?}"
                        )));
                    }
                };
                self.write_current_reg(dst, res)?;
            }
            Op::DerefRead { dst, ptr_reg } => {
                let pv = self.read_current_reg(ptr_reg)?;
                let inner = self.deref_read_val(&pv)?;
                let copied = self.copy_val_if_copy_agg(&inner)?;
                self.write_current_reg(dst, copied)?;
            }
            Op::DerefWrite { ptr_reg, val } => {
                let pv = self.read_current_reg(ptr_reg)?;
                let new_val = self.read_current_reg(val)?;
                let target_place = match pv {
                    Value::Ref(p) => p,
                    Value::Rc(hid) => Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![Projection::Deref],
                        is_mut: true,
                    },
                    Value::RefGuard(ghid) => match self.heap.get(ghid)? {
                        HeapObj::RefGuard { cell_hid, .. } => Place {
                            root: PlaceRoot::Heap(*cell_hid),
                            proj: vec![Projection::Deref],
                            is_mut: true,
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "DerefWrite on invalid RefGuard {other:?}"
                            )));
                        }
                    },
                    Value::Heap(hid) => Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![Projection::Deref],
                        is_mut: true,
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "DerefWrite on non-pointer {other:?}"
                        )));
                    }
                };
                let mut locals = MutLocals {
                    frames: &mut self.frames,
                };
                write_place_value(&self.module, &mut self.heap, &mut locals, &target_place, new_val)?;
            }
            Op::ReadField {
                dst,
                base,
                field_idx,
                field_name,
            } => {
                let base_val = self.read_current_reg(base)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &base_val)?;
                if let Value::Cap(cid) = peeled {
                    let v = self.caps.get_cx_field(cid, &field_name)?;
                    self.write_current_reg(dst, v)?;
                } else {
                    let p = self.build_field_place(top_idx, base, field_idx, &field_name, false)?;
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let raw = read_place_value(&self.module, &self.heap, &locals, &p)?;
                    let v = self.copy_val_if_copy_agg(&raw)?;
                    self.write_current_reg(dst, v)?;
                }
            }
            Op::WriteField {
                base,
                field_idx,
                field_name,
                val,
            } => {
                let new_val = self.read_current_reg(val)?;
                let p = self.build_field_place(top_idx, base, field_idx, &field_name, true)?;
                let mut locals = MutLocals {
                    frames: &mut self.frames,
                };
                write_place_value(&self.module, &mut self.heap, &mut locals, &p, new_val)?;
            }
            Op::ReadIndex {
                dst,
                base,
                idx,
                kind,
            } => {
                let r = self.exec_ref_or_read_index(top_idx, base, idx, kind, None)?;
                self.write_current_reg(dst, r)?;
            }
            Op::WriteIndex {
                base,
                idx,
                kind,
                val,
            } => {
                let new_val = self.read_current_reg(val)?;
                let p_val = self.exec_ref_or_read_index(top_idx, base, idx, kind, Some(true))?;
                let Value::Ref(p) = p_val else {
                    return Err(VmError::InvalidBytecode(
                        "WriteIndex target resolved to non-Place".into(),
                    ));
                };
                let mut locals = MutLocals {
                    frames: &mut self.frames,
                };
                write_place_value(&self.module, &mut self.heap, &mut locals, &p, new_val)?;
            }
            Op::Assign { dst, src } => {
                let v = self.read_current_reg(src)?;
                if dst != src {
                    self.clear_moved_reg(src)?;
                }
                self.write_current_reg(dst, v)?;
            }
            Op::Unary { dst, op, src, ty } => {
                let sv = self.read_current_reg(src)?;
                let res = eval_unary_op(op, ty, &sv)?;
                self.write_current_reg(dst, res)?;
            }
            Op::Binary {
                dst,
                op,
                lhs,
                rhs,
                ty,
            } => {
                let lv = self.read_current_reg(lhs)?;
                let rv = self.read_current_reg(rhs)?;
                let res = if matches!(ty, ScalarTy::Str | ScalarTy::String) {
                    if op == BinOp::Add {
                        let needed = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            let a = read_str(&self.module, &self.heap, &locals, &lv)?;
                            let b = read_str(&self.module, &self.heap, &locals, &rv)?;
                            (a.len() as u64)
                                .saturating_add(b.len() as u64)
                                .saturating_add(BASE_OBJ_BYTES)
                        };
                        self.ensure_memory_for(needed)?;
                        let joined = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            let a = read_str(&self.module, &self.heap, &locals, &lv)?;
                            let b = read_str(&self.module, &self.heap, &locals, &rv)?;
                            self.heap.precheck_bytes(needed)?;
                            format!("{a}{b}")
                        };
                        self.charge_fuel(2 + (joined.len() as u64) / 16)?;
                        Value::Heap(self.alloc_str(joined)?)
                    } else {
                        let locals = ReadonlyLocals {
                            frames: &self.frames,
                        };
                        let b = eval_cmp_op(op, &self.module, &self.heap, &locals, &lv, &rv)?;
                        Value::Bool(b)
                    }
                } else {
                    eval_binary_op(op, ty, &lv, &rv)?
                };
                self.write_current_reg(dst, res)?;
            }
            Op::CmpVal { dst, op, lhs, rhs } => {
                let lv = self.read_current_reg(lhs)?;
                let rv = self.read_current_reg(rhs)?;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let b = eval_cmp_op(op, &self.module, &self.heap, &locals, &lv, &rv)?;
                self.write_current_reg(dst, Value::Bool(b))?;
            }
            Op::Cast { dst, src, from, to } => {
                let sv = self.read_current_reg(src)?;
                let res = eval_cast(from, to, &sv)?;
                self.write_current_reg(dst, res)?;
            }
            Op::EnumDiscriminant { dst, src } => {
                let sv = self.read_current_reg(src)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
                let disc = match peeled {
                    Value::Ordering(o) => o.discriminant(),
                    Value::DiffTag(t) => t.discriminant(),
                    Value::Heap(hid) => match self.heap.get(hid)? {
                        HeapObj::Enum {
                            enum_id,
                            variant_idx,
                            ..
                        } => {
                            let edesc = self.module.enums.get(*enum_id as usize).ok_or_else(|| {
                                VmError::InvalidBytecode(format!("invalid enum_id {enum_id}"))
                            })?;
                            let vdesc = edesc.variants.get(*variant_idx).ok_or_else(|| {
                                VmError::InvalidBytecode("invalid variant_idx".into())
                            })?;
                            vdesc.discriminant.unwrap_or(*variant_idx as i64)
                        }
                        HeapObj::Option(o) => i64::from(o.is_some()),
                        HeapObj::Result(r) => i64::from(r.is_err()),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "EnumDiscriminant on {other:?}"
                            )));
                        }
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "EnumDiscriminant on {other:?}"
                        )));
                    }
                };
                self.write_current_reg(dst, Value::I64(disc))?;
            }
            Op::Jump(target) => {
                self.frames[top_idx].pc = target as usize;
            }
            Op::JumpIfFalse { cond, target } => {
                let cv = self.read_current_reg(cond)?;
                if cv.as_bool() == Some(false) {
                    self.frames[top_idx].pc = target as usize;
                }
            }
            Op::JumpIfTrue { cond, target } => {
                let cv = self.read_current_reg(cond)?;
                if cv.as_bool() == Some(true) {
                    self.frames[top_idx].pc = target as usize;
                }
            }
            Op::Return(reg) => {
                if let ReturnTarget::MapEntryOrInsert { map_hid, .. } =
                    self.frames[top_idx].return_target
                {
                    self.heap.ensure_growth(map_hid, MAP_ENTRY_BYTES)?;
                }
                let ret_val = self.read_current_reg(reg)?;
                if let Some(frame) = self.frames.last_mut() {
                    for (idx, slot) in frame.regs.iter_mut().enumerate() {
                        if !frame.capture_aliases.get(idx).is_some_and(|a| a.is_some()) {
                            *slot = Value::Unit;
                        }
                    }
                }
                let popped = self.frames.pop().expect("top frame exists");
                match popped.return_target {
                    ReturnTarget::TopLevel => return Ok(Some(ret_val)),
                    other => {
                        self.deliver_inline_return(0, other, ret_val)?;
                    }
                }
            }
            Op::TestBuiltinVariant {
                dst_bool,
                src,
                kind,
            } => {
                let sv = self.read_current_reg(src)?;
                let b = self.test_builtin_variant(&sv, &kind)?;
                self.write_current_reg(dst_bool, Value::Bool(b))?;
            }
            Op::GetBuiltinField {
                dst,
                src,
                field_idx,
                field_name,
            } => {
                let v = self.exec_builtin_field_access(
                    src,
                    field_idx,
                    field_name.as_deref(),
                    None,
                )?;
                self.write_current_reg(dst, v)?;
            }
            Op::TestEnumVariant {
                dst_bool,
                src,
                enum_id,
                variant_idx,
            } => {
                let sv = self.read_current_reg(src)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
                let b = match peeled {
                    Value::Heap(hid) => matches!(
                        self.heap.get(hid)?,
                        HeapObj::Enum {
                            enum_id: eid,
                            variant_idx: vid,
                            ..
                        } if *eid == enum_id && *vid == variant_idx
                    ),
                    _ => false,
                };
                self.write_current_reg(dst_bool, Value::Bool(b))?;
            }
            Op::GetVariantField {
                dst,
                src,
                field_idx,
            } => {
                let sv = self.read_current_reg(src)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
                let Value::Heap(hid) = peeled else {
                    return Err(VmError::InvalidBytecode(
                        "GetVariantField on non-heap".into(),
                    ));
                };
                let raw = match self.heap.get(hid)? {
                    HeapObj::Enum { fields, .. } => fields.get(field_idx).cloned().ok_or_else(|| {
                        VmError::InvalidBytecode(format!("variant field {field_idx} out of bounds"))
                    })?,
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "GetVariantField on {other:?}"
                        )));
                    }
                };
                let v = self.copy_val_if_copy_agg(&raw)?;
                self.write_current_reg(dst, v)?;
            }
            Op::GetTupleField { dst, src, idx } => {
                let sv = self.read_current_reg(src)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
                let Value::Heap(hid) = peeled else {
                    return Err(VmError::InvalidBytecode(
                        "GetTupleField on non-heap".into(),
                    ));
                };
                let raw = match self.heap.get(hid)? {
                    HeapObj::Tuple(fs) => fs.get(idx).cloned().ok_or_else(|| {
                        VmError::InvalidBytecode(format!("tuple field {idx} out of bounds"))
                    })?,
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "GetTupleField on {other:?}"
                        )));
                    }
                };
                let v = self.copy_val_if_copy_agg(&raw)?;
                self.write_current_reg(dst, v)?;
            }
            Op::GetStructField {
                dst,
                src,
                field_idx,
            } => {
                let sv = self.read_current_reg(src)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
                let Value::Heap(hid) = peeled else {
                    return Err(VmError::InvalidBytecode(
                        "GetStructField on non-heap".into(),
                    ));
                };
                let raw = match self.heap.get(hid)? {
                    HeapObj::Struct { fields, .. } => {
                        fields.get(field_idx).cloned().ok_or_else(|| {
                            VmError::InvalidBytecode(format!("struct field {field_idx} out of bounds"))
                        })?
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "GetStructField on {other:?}"
                        )));
                    }
                };
                let v = self.copy_val_if_copy_agg(&raw)?;
                self.write_current_reg(dst, v)?;
            }
            Op::GetCapField {
                dst,
                src,
                field_name,
            } => {
                let sv = self.read_current_reg(src)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
                let v = match peeled {
                    Value::Cap(cid) => self.caps.get_cx_field(cid, &field_name)?,
                    Value::Heap(hid) => self.read_cap_struct_field(hid, &field_name)?,
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "GetCapField({field_name}) on {other:?}"
                        )));
                    }
                };
                self.write_current_reg(dst, v)?;
            }
            Op::SliceLen { dst_usize, src } => {
                let sv = self.read_current_reg(src)?;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let rs = resolve_slice(&self.module, &self.heap, &locals, &sv)?;
                self.write_current_reg(dst_usize, Value::Usize(rs.len() as u64))?;
            }
            Op::SliceGet { dst, src, idx } => {
                let sv = self.read_current_reg(src)?;
                let raw = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let rs = resolve_slice(&self.module, &self.heap, &locals, &sv)?;
                    read_slice_elem_at(&self.module, &self.heap, &rs, idx)?
                };
                let v = self.copy_val_if_copy_agg(&raw)?;
                self.write_current_reg(dst, v)?;
            }
            Op::EqConst {
                dst_bool,
                src,
                lit,
            } => {
                let sv = self.read_current_reg(src)?;
                let b = self.eval_eq_const(&sv, &lit)?;
                self.write_current_reg(dst_bool, Value::Bool(b))?;
            }
            Op::RangeContains {
                dst_bool,
                start,
                end,
                inclusive,
                val,
            } => {
                let vv = self.read_current_reg(val)?;
                let sv = start.map(|r| self.read_current_reg(r)).transpose()?;
                let ev = end.map(|r| self.read_current_reg(r)).transpose()?;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let ge_start = match sv {
                    None => true,
                    Some(ref s) => val_partial_cmp(&self.module, &self.heap, &locals, &vv, s, 0)?
                        .is_some_and(|o| o != Ordering::Less),
                };
                let le_end = match ev {
                    None => true,
                    Some(ref e) => val_partial_cmp(&self.module, &self.heap, &locals, &vv, e, 0)?
                        .is_some_and(|o| {
                            if inclusive {
                                o != Ordering::Greater
                            } else {
                                o == Ordering::Less
                            }
                        }),
                };
                self.write_current_reg(dst_bool, Value::Bool(ge_start && le_end))?;
            }
            Op::Call { dst, fn_idx, args } => {
                let mut avals = Vec::with_capacity(args.len());
                for r in args {
                    avals.push(self.read_current_reg(r)?);
                }
                self.invoke_fn(dst, fn_idx, avals, ReturnTarget::WriteReg { dst })?;
            }
            Op::CallClosure { dst, closure, args } => {
                let cval = self.read_current_reg(closure)?;
                let mut avals = Vec::with_capacity(args.len());
                for r in args {
                    avals.push(self.read_current_reg(r)?);
                }
                self.invoke_closure_val(cval, avals, ReturnTarget::WriteReg { dst })?;
            }
            Op::CallDyn {
                dst,
                dyn_obj,
                method_idx,
                args,
            } => {
                let dv = self.read_current_reg(dyn_obj)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &dv)?;
                let Value::Heap(dhid) = peeled else {
                    return Err(VmError::InvalidBytecode("CallDyn on non-heap".into()));
                };
                let (vtable_id, box_hid) = match self.heap.get(dhid)? {
                    HeapObj::DynTrait { vtable_id, box_hid } => (*vtable_id, *box_hid),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "CallDyn on {other:?}"
                        )));
                    }
                };
                let vt = self.module.vtables.get(vtable_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid vtable_id {vtable_id}"))
                })?;
                let target_fn = *vt.methods.get(method_idx).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid dyn method_idx {method_idx}"))
                })?;
                let tr = self.module.traits.get(vt.trait_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode("invalid trait_id".into())
                })?;
                let receiver_kind = tr
                    .methods
                    .get(method_idx)
                    .map_or(MethodReceiverKind::Ref, |m| m.receiver);
                let mut call_args = Vec::with_capacity(args.len() + 1);
                match receiver_kind {
                    MethodReceiverKind::Ref => {
                        call_args.push(Value::Ref(Place {
                            root: PlaceRoot::Heap(box_hid),
                            proj: vec![Projection::Deref],
                            is_mut: false,
                        }));
                    }
                    MethodReceiverKind::RefMut => {
                        call_args.push(Value::Ref(Place {
                            root: PlaceRoot::Heap(box_hid),
                            proj: vec![Projection::Deref],
                            is_mut: true,
                        }));
                    }
                    MethodReceiverKind::Value => {
                        let inner = match self.heap.get_mut(box_hid)? {
                            HeapObj::Box(inner) => std::mem::replace(inner, Value::Unit),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "DynTrait box_hid not Box: {other:?}"
                                )));
                            }
                        };
                        call_args.push(inner);
                    }
                    MethodReceiverKind::None => {}
                }
                for r in args {
                    call_args.push(self.read_current_reg(r)?);
                }
                self.invoke_fn(dst, target_fn, call_args, ReturnTarget::WriteReg { dst })?;
            }
            Op::CallBuiltin {
                dst,
                path,
                type_args,
                args,
            } => {
                let mut avals = Vec::with_capacity(args.len());
                for r in args {
                    avals.push(self.read_current_reg(r)?);
                }
                if let Some(needed) = estimate_builtin_alloc_bytes(&path, &avals) {
                    self.ensure_memory_for(needed)?;
                }
                let pre_fuel = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    estimate_builtin_fuel(&self.module, &self.heap, &locals, &path, &avals)
                };
                if pre_fuel > 0 {
                    self.charge_fuel(pre_fuel)?;
                }
                let (val, extra_fuel) = {
                    let mut locals = MutLocals {
                        frames: &mut self.frames,
                    };
                    let mut gc_heap = GcHeapMut::new(&mut self.heap, &mut self.gc);
                    eval_builtin_gc(
                        &self.module,
                        &mut gc_heap,
                        &mut locals,
                        &self.caps,
                        &path,
                        &type_args,
                        &avals,
                    )?
                };
                self.write_current_reg(dst, val)?;
                *post_commit = true;
                let rem_fuel = extra_fuel.saturating_sub(pre_fuel);
                if rem_fuel > 0 {
                    self.charge_fuel(rem_fuel)?;
                }
            }
            Op::CallMethod {
                dst,
                receiver,
                receiver_kind: _,
                owner,
                method,
                type_args,
                args,
            } => {
                if owner == "Iterator" && method == "peek" {
                    let recv = self.read_current_reg(receiver)?;
                    self.start_iterator_peek(dst, &recv)?;
                    return Ok(None);
                }
                let eff_type_args = if matches!(owner.as_str(), "str" | "String")
                    && method == "parse"
                    && type_args.is_empty()
                {
                    let cur_fn = self.frames[top_idx].fn_idx;
                    let cur_pc = self.frames[top_idx].pc;
                    if let Some(inferred) =
                        infer_str_parse_target(&self.module, cur_fn, cur_pc, dst)
                    {
                        vec![inferred]
                    } else {
                        type_args
                    }
                } else {
                    type_args
                };
                let recv = self.read_current_reg(receiver)?;
                let mut avals = Vec::with_capacity(args.len());
                for r in args {
                    avals.push(self.read_current_reg(r)?);
                }
                if let Some(needed) = estimate_method_alloc_bytes(&owner, &method, &avals) {
                    self.ensure_memory_for(needed)?;
                }
                let pre_fuel = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    estimate_method_fuel(
                        &self.module,
                        &self.heap,
                        &locals,
                        &owner,
                        &method,
                        &recv,
                        &avals,
                    )
                };
                if pre_fuel > 0 {
                    self.charge_fuel(pre_fuel)?;
                }
                let action = {
                    let mut locals = MutLocals {
                        frames: &mut self.frames,
                    };
                    let mut gc_heap = GcHeapMut::new(&mut self.heap, &mut self.gc);
                    eval_method_gc(
                        &self.module,
                        &mut gc_heap,
                        &mut locals,
                        &self.caps,
                        &owner,
                        &method,
                        &eff_type_args,
                        &recv,
                        &avals,
                    )?
                };
                let charge_remaining = |vm: &mut Self, total: u64| -> Result<(), VmError> {
                    let rem = total.saturating_sub(pre_fuel);
                    if rem > 0 {
                        vm.charge_fuel(rem)?;
                    }
                    Ok(())
                };
                match action {
                    MethodAction::Done { val, fuel } => {
                        self.write_current_reg(dst, val)?;
                        *post_commit = true;
                        charge_remaining(self, fuel)?;
                    }
                    MethodAction::CallClosureThenReturnSelf {
                        closure_val,
                        args,
                        self_val,
                        fuel,
                    } => {
                        charge_remaining(self, fuel)?;
                        self.invoke_closure_val(
                            closure_val,
                            args,
                            ReturnTarget::MapEntryAndModify { dst, self_val },
                        )?;
                    }
                    MethodAction::CallClosureMapEntryInsert {
                        closure_val,
                        args,
                        map_hid,
                        key_val,
                        key,
                        is_btree,
                        fuel,
                    } => {
                        charge_remaining(self, fuel)?;
                        self.invoke_closure_val(
                            closure_val,
                            args,
                            ReturnTarget::MapEntryOrInsert {
                                dst,
                                map_hid,
                                key_val,
                                key,
                                is_btree,
                            },
                        )?;
                    }
                    MethodAction::StartSortBy {
                        target,
                        closure,
                        fuel,
                    } => {
                        charge_remaining(self, fuel)?;
                        self.init_sort_by(dst, target, closure)?;
                    }
                    MethodAction::StartSortByKey {
                        target,
                        closure,
                        fuel,
                    } => {
                        charge_remaining(self, fuel)?;
                        self.init_sort_by_key(dst, target, closure)?;
                    }
                    MethodAction::StartFormatSingle {
                        mut finish,
                        val,
                        spec,
                        fuel,
                    } => {
                        charge_remaining(self, fuel)?;
                        match &mut finish {
                            FormatFinishTarget::WriteStringReg { dst: d }
                            | FormatFinishTarget::WriteBuilderRef { dst: d, .. }
                            | FormatFinishTarget::DebugStructField { dst: d, .. }
                            | FormatFinishTarget::DebugTupleField { dst: d, .. }
                            | FormatFinishTarget::DebugListOrSetEntry { dst: d, .. }
                            | FormatFinishTarget::DebugMapKey { dst: d, .. }
                            | FormatFinishTarget::DebugMapValue { dst: d, .. }
                            | FormatFinishTarget::DebugMapEntry { dst: d, .. } => *d = dst,
                        }
                        self.frames[top_idx].active_fmt =
                            Some(FormatEvalState::for_single(finish, val, spec));
                    }
                    MethodAction::StartDebugEntries {
                        builder_hid,
                        iter_hid,
                        is_map,
                        alternate,
                        ret_ref,
                        fuel,
                    } => {
                        charge_remaining(self, fuel)?;
                        self.frames[top_idx].active_fmt = Some(
                            FormatEvalState::for_debug_entries(
                                builder_hid,
                                iter_hid,
                                is_map,
                                alternate,
                                ret_ref,
                                dst,
                            ),
                        );
                    }
                    MethodAction::CallUserFn { fn_idx, args, fuel } => {
                        charge_remaining(self, fuel)?;
                        self.invoke_fn(dst, fn_idx, args, ReturnTarget::WriteReg { dst })?;
                    }
                }
            }
            Op::CapCall {
                dst,
                receiver,
                cap_type,
                method,
                host_method,
                is_async,
                args,
            } => {
                let recv = receiver.map(|r| self.read_current_reg(r)).transpose()?;
                let mut avals = Vec::with_capacity(args.len());
                for r in args {
                    avals.push(self.read_current_reg(r)?);
                }
                self.exec_cap_call(
                    dst,
                    recv.as_ref(),
                    &cap_type,
                    &method,
                    host_method.as_deref(),
                    is_async,
                    &avals,
                )?;
            }
            Op::Format {
                dst,
                template,
                args,
            } => {
                let mut pairs: Vec<(Value, FormatSpec)> = Vec::with_capacity(args.len());
                for (r, spec) in args {
                    pairs.push((self.read_current_reg(r)?, spec));
                }
                let needs_vm = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let mut needed = false;
                    for (val, spec) in &pairs {
                        if value_needs_vm_format(
                            &self.module,
                            &self.heap,
                            &locals,
                            val,
                            matches!(spec.mode, FormatMode::Display),
                            0,
                        )? {
                            needed = true;
                            break;
                        }
                    }
                    needed
                };
                if needs_vm {
                    self.frames[top_idx].active_fmt = Some(FormatEvalState::for_template(
                        dst,
                        template.segments,
                        pairs,
                    ));
                    return Ok(None);
                }
                let formatted = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    format_template(
                        &self.module,
                        &self.heap,
                        &locals,
                        &template.segments,
                        &pairs,
                    )?
                };
                self.charge_fuel(4 + (formatted.len() as u64) / 16)?;
                self.ensure_memory_for(BASE_OBJ_BYTES.saturating_add(formatted.len() as u64))?;
                let shid = self.alloc_str(formatted)?;
                self.write_current_reg(dst, Value::Heap(shid))?;
            }
            Op::Output { is_err, text } => {
                let tv = self.read_current_reg(text)?;
                let s = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &tv)?.to_string()
                };
                let next_out = self
                    .output_bytes_used
                    .checked_add(s.len())
                    .ok_or(VmError::Limit(LimitKind::Output))?;
                if next_out > self.limits.max_output_bytes {
                    return Err(VmError::Limit(LimitKind::Output));
                }
                self.charge_fuel(1 + (s.len() as u64) / 32)?;
                self.output_bytes_used = next_out;
                if is_err {
                    self.stderr.push_str(&s);
                } else {
                    self.stdout.push_str(&s);
                }
            }
            Op::AssertEqFail {
                negate,
                left,
                right,
                custom_msg,
            } => {
                let lv = self.read_current_reg(left)?;
                let rv = self.read_current_reg(right)?;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let ldbg = format_debug(&self.module, &self.heap, &locals, &lv)?;
                let rdbg = format_debug(&self.module, &self.heap, &locals, &rv)?;
                let cmp_sym = if negate { "!=" } else { "==" };
                let mut msg = format!(
                    "assertion `left {cmp_sym} right` failed\n  left: {ldbg}\n right: {rdbg}"
                );
                if let Some(mr) = custom_msg {
                    let mv = self.read_current_reg(mr)?;
                    let extra = read_str(&self.module, &self.heap, &locals, &mv)?;
                    if !extra.is_empty() {
                        msg.push_str(": ");
                        msg.push_str(extra);
                    }
                }
                return Err(vm_panic(msg));
            }
            Op::Panic { kind, msg } => {
                let text = if let Some(mr) = msg {
                    let mv = self.read_current_reg(mr)?;
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    Some(read_str(&self.module, &self.heap, &locals, &mv)?.to_string())
                } else {
                    None
                };
                let final_msg = match kind {
                    PanicKind::Panic => text.unwrap_or_else(|| "explicit panic".to_string()),
                    PanicKind::Unreachable => match text {
                        Some(t) if !t.is_empty() => {
                            format!("internal error: entered unreachable code: {t}")
                        }
                        _ => "internal error: entered unreachable code".to_string(),
                    },
                    PanicKind::Todo => match text {
                        Some(t) if !t.is_empty() => format!("not yet implemented: {t}"),
                        _ => "not yet implemented".to_string(),
                    },
                };
                return Err(vm_panic(final_msg));
            }
            Op::IterMake {
                dst,
                src,
                kind,
                extra,
            } => {
                let sv = self.read_current_reg(src)?;
                let ev = extra.map(|r| self.read_current_reg(r)).transpose()?;
                let (iter_val, fuel) = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let mut gc_heap = GcHeapMut::new(&mut self.heap, &mut self.gc);
                    make_source_iter_gc(
                        &self.module,
                        &mut gc_heap,
                        &locals,
                        &kind,
                        &sv,
                        ev.as_ref(),
                    )?
                };
                self.write_current_reg(dst, iter_val)?;
                *post_commit = true;
                self.charge_fuel(fuel)?;
            }
            Op::IterAdapt {
                dst,
                iter,
                kind,
                arg,
            } => {
                let iv = self.read_current_reg(iter)?;
                let av = arg.map(|r| self.read_current_reg(r)).transpose()?;
                let (iter_val, fuel) = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let mut gc_heap = GcHeapMut::new(&mut self.heap, &mut self.gc);
                    make_adapt_iter_gc(
                        &self.module,
                        &mut gc_heap,
                        &locals,
                        &kind,
                        &iv,
                        av.as_ref(),
                    )?
                };
                self.write_current_reg(dst, iter_val)?;
                *post_commit = true;
                self.charge_fuel(fuel)?;
            }
            Op::IterNext { dst_opt, iter } => {
                let iv = self.read_current_reg(iter)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &iv)?;
                let Value::Heap(iter_id) = peeled else {
                    return Err(VmError::InvalidBytecode("IterNext on non-Iter".into()));
                };
                self.frames[top_idx].active_iter = Some(IterEvalState::for_next(iter_id, dst_opt));
            }
            Op::IterNextJump {
                dst_item,
                iter,
                empty_target,
            } => {
                let iv = self.read_current_reg(iter)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &iv)?;
                let Value::Heap(iter_id) = peeled else {
                    return Err(VmError::InvalidBytecode("IterNextJump on non-Iter".into()));
                };
                let sync_source = matches!(
                    self.heap.get(iter_id)?,
                    HeapObj::Iter(node) if is_sync_iter_node(node)
                );
                if sync_source {
                    match self.step_source_iter(iter_id, false, None)? {
                        Some(item) => self.write_current_reg(dst_item, item)?,
                        None => {
                            self.write_current_reg(dst_item, Value::Unit)?;
                            self.frames[top_idx].pc = empty_target as usize;
                        }
                    }
                } else {
                    self.frames[top_idx].active_iter =
                        Some(IterEvalState::for_next(iter_id, dst_item));
                }
            }
            Op::DropVal { src } => {
                let old = self.read_current_reg(src)?;
                self.clear_moved_reg(src)?;
                self.heap.drop_value(old)?;
            }
            Op::ClearMoved {
                base,
                field_idx,
                dyn_idx,
            } => {
                let bv = self.read_current_reg(base)?;
                if let Value::Heap(hid) = bv {
                    let idx = match dyn_idx {
                        Some(dreg) => {
                            let iv = self.read_current_reg(dreg)?;
                            as_usize_vm(&iv, "ClearMoved")?
                        }
                        None => field_idx as usize,
                    };
                    self.heap.clear_moved_slot(hid, idx)?;
                }
            }
            Op::MakeFuture {
                dst,
                fn_idx,
                captures,
                args,
            } => {
                let mut cap_vals = Vec::with_capacity(captures.len());
                for (reg, mode) in captures {
                    match mode {
                        CaptureMode::ByValue => {
                            let v = self.read_current_reg(reg)?;
                            let copied = self.copy_val_if_copy_agg(&v)?;
                            cap_vals.push(ClosureCapture::Owned(copied));
                        }
                        CaptureMode::ByRef => {
                            let p = self.make_reg_place(top_idx, reg, false);
                            cap_vals.push(ClosureCapture::Ref(p));
                        }
                        CaptureMode::ByRefMut => {
                            let p = self.make_reg_place(top_idx, reg, true);
                            cap_vals.push(ClosureCapture::Ref(p));
                        }
                    }
                }
                let mut arg_vals = Vec::with_capacity(args.len());
                for r in args {
                    arg_vals.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Future(FutureState::PendingFn {
                    fn_idx,
                    captures: cap_vals,
                    args: arg_vals,
                }))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::MakeCapFuture {
                dst,
                receiver,
                cap_type,
                method,
                host_method,
                args,
            } => {
                let recv_val = receiver.map(|r| self.read_current_reg(r)).transpose()?;
                let mut arg_vals = Vec::with_capacity(args.len());
                for r in args {
                    arg_vals.push(self.read_current_reg(r)?);
                }
                let hid = self.alloc_obj(HeapObj::Future(FutureState::PendingCapCall {
                    receiver: recv_val,
                    cap_type,
                    method,
                    host_method,
                    args: arg_vals,
                }))?;
                self.write_current_reg(dst, Value::Heap(hid))?;
            }
            Op::AwaitFuture { dst, future } => {
                let fv = self.read_current_reg(future)?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &fv)?;
                match peeled {
                    Value::Cap(cap_id) => {
                        let CapEntry::AgentHandle { id } = self.caps.get(cap_id)? else {
                            return Err(VmError::InvalidBytecode(
                                "AwaitFuture on non-AgentHandle capability".into(),
                            ));
                        };
                        let id = id.clone();
                        self.charge_global_host_call(None, "agents")?;
                        let mut req_args = BTreeMap::new();
                        req_args.insert("id".to_string(), JsonValue::String(id));
                        self.pending_host_call = Some(PendingHostCall {
                            dst,
                            request: HostCallRequest {
                                capability: "agents".to_string(),
                                method: "wait".to_string(),
                                args: JsonValue::Object(req_args),
                                payload: Vec::new(),
                            },
                            cap_id: None,
                            kind: PendingHostCallKind::AgentsWait,
                        });
                    }
                    Value::Heap(fid) => {
                        let st = match self.heap.get(fid)? {
                            HeapObj::Future(st) => st.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "AwaitFuture on non-Future {other:?}"
                                )));
                            }
                        };
                        match st {
                            FutureState::PendingFn {
                                fn_idx,
                                captures,
                                args,
                            } => {
                                if self.frames.len() >= self.limits.max_recursion_depth {
                                    return Err(VmError::Limit(LimitKind::RecursionDepth));
                                }
                                if let HeapObj::Future(slot) = self.heap.get_mut(fid)? {
                                    *slot = FutureState::Completed;
                                }
                                self.start_pending_fn_future(
                                    fn_idx,
                                    captures,
                                    args,
                                    ReturnTarget::WriteReg { dst },
                                )?;
                            }
                            FutureState::PendingCapCall {
                                receiver,
                                cap_type,
                                method,
                                host_method,
                                args,
                            } => {
                                self.exec_cap_call(
                                    dst,
                                    receiver.as_ref(),
                                    &cap_type,
                                    &method,
                                    host_method.as_deref(),
                                    true,
                                    &args,
                                )?;
                                if let HeapObj::Future(slot) = self.heap.get_mut(fid)? {
                                    *slot = FutureState::Completed;
                                }
                            }
                            FutureState::Suspended {
                                base_frame_idx,
                                mut frames,
                            } => {
                                if self.frames.len() + frames.len() > self.limits.max_recursion_depth {
                                    return Err(VmError::Limit(LimitKind::RecursionDepth));
                                }
                                let new_base = self.frames.len();
                                self.rebase_suspended_frames(&mut frames, base_frame_idx, new_base)?;
                                if let Some(first) = frames.first_mut() {
                                    first.return_target = ReturnTarget::WriteReg { dst };
                                }
                                if let HeapObj::Future(slot) = self.heap.get_mut(fid)? {
                                    *slot = FutureState::Completed;
                                }
                                self.frames.extend(frames);
                            }
                            FutureState::Ready(v) => {
                                if let HeapObj::Future(slot) = self.heap.get_mut(fid)? {
                                    *slot = FutureState::Completed;
                                }
                                self.write_current_reg(dst, v)?;
                            }
                            FutureState::AwaitingCapReply | FutureState::Completed => {
                                return Err(vm_panic("`async fn` resumed after completion"));
                            }
                        }
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "AwaitFuture on {other:?}"
                        )));
                    }
                }
            }
            Op::JoinFutures { dst, items, is_any } => {
                let iv = self.read_current_reg(items)?;
                let slots = extract_futures_vec(&self.module, &self.heap, &self.frames, &iv)?;
                if slots.is_empty() {
                    if is_any {
                        let err_val = self.alloc_err(&TineError::InvalidInput(
                            "join_any requires at least one future".into(),
                        ))?;
                        self.write_current_reg(dst, err_val)?;
                    } else {
                        let empty = self.alloc_obj(HeapObj::Vec(Vec::new()))?;
                        self.write_current_reg(dst, Value::Heap(empty))?;
                    }
                } else {
                    let n = slots.len();
                    self.frames[top_idx].active_join = Some(JoinEvalState {
                        dst,
                        is_any,
                        slots,
                        results: vec![None; n],
                        cursor: 0,
                    });
                }
            }
        }
        Ok(None)
    }

    fn deref_read_val(&self, val: &Value) -> Result<Value, VmError> {
        let locals = ReadonlyLocals {
            frames: &self.frames,
        };
        match val {
            Value::Ref(p) => read_place_value(&self.module, &self.heap, &locals, p),
            Value::Rc(hid) => match self.heap.get(*hid)? {
                HeapObj::RcBox {
                    val: Some(inner), ..
                } => Ok(inner.clone()),
                other => Err(VmError::InvalidBytecode(format!(
                    "DerefRead on empty/invalid RcBox {other:?}"
                ))),
            },
            Value::RefGuard(ghid) => match self.heap.get(*ghid)? {
                HeapObj::RefGuard { cell_hid, .. } => match self.heap.get(*cell_hid)? {
                    HeapObj::RefCell { val, .. } => Ok(val.clone()),
                    other => Err(VmError::InvalidBytecode(format!(
                        "DerefRead RefGuard target not RefCell: {other:?}"
                    ))),
                },
                other => Err(VmError::InvalidBytecode(format!(
                    "DerefRead invalid RefGuard: {other:?}"
                ))),
            },
            Value::Heap(hid) => match self.heap.get(*hid)? {
                HeapObj::Box(inner) | HeapObj::Cell(inner) => Ok(inner.clone()),
                HeapObj::RcBox {
                    val: Some(inner), ..
                } => Ok(inner.clone()),
                HeapObj::RefCell { val, .. } => Ok(val.clone()),
                _ => Err(VmError::InvalidBytecode(
                    "DerefRead on non-pointer Heap object".into(),
                )),
            },
            other => Err(VmError::InvalidBytecode(format!(
                "DerefRead on non-pointer {other:?}"
            ))),
        }
    }

    fn exec_unsize_ref(&mut self, sv: &Value, kind: UnsizeRefKind) -> Result<Value, VmError> {
        match kind {
            UnsizeRefKind::ArrayToSlice
            | UnsizeRefKind::DerefSlice
            | UnsizeRefKind::DerefStr => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, sv)?;
                match peeled {
                    Value::Heap(hid) => Ok(Value::Ref(Place::heap(hid, false))),
                    Value::Ref(mut p) => {
                        p.is_mut = false;
                        Ok(Value::Ref(p))
                    }
                    other => Err(VmError::InvalidBytecode(format!(
                        "UnsizeRef({kind:?}) on {other:?}"
                    ))),
                }
            }
            UnsizeRefKind::RefMutToRef => match sv {
                Value::Ref(p) => {
                    let mut out = p.clone();
                    out.is_mut = false;
                    Ok(Value::Ref(out))
                }
                other => Ok(other.clone()),
            },
        }
    }

    fn build_field_place(
        &self,
        frame_idx: usize,
        base_reg: Reg,
        field_idx: Option<usize>,
        field_name: &str,
        is_mut: bool,
    ) -> Result<Place, VmError> {
        let base_val = self.read_current_reg(base_reg)?;
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &base_val)?;
        let proj = match peeled {
            Value::Heap(hid) => match self.heap.get(hid)? {
                HeapObj::Struct { struct_id, .. } => {
                    let idx = match field_idx {
                        Some(i) => i,
                        None => {
                            let sdesc = self.module.structs.get(*struct_id as usize).ok_or_else(|| {
                                VmError::InvalidBytecode("invalid struct_id".into())
                            })?;
                            sdesc
                                .field_names
                                .iter()
                                .position(|n| n == field_name)
                                .ok_or_else(|| {
                                    VmError::InvalidBytecode(format!(
                                        "unknown struct field `{field_name}`"
                                    ))
                                })?
                        }
                    };
                    Projection::Field(idx)
                }
                HeapObj::Tuple(_) => Projection::Field(field_idx.unwrap_or(0)),
                HeapObj::CapStruct { .. }
                | HeapObj::RegexMatch { .. }
                | HeapObj::DiffLine { .. } => Projection::CapField(field_name.to_string()),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "field access `{field_name}` on {other:?}"
                    )));
                }
            },
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "field access `{field_name}` on non-heap {other:?}"
                )));
            }
        };
        let base_place = match base_val {
            Value::Ref(p) => append_place_proj(p, proj, is_mut),
            Value::Rc(rhid) => Place {
                root: PlaceRoot::Heap(rhid),
                proj: vec![Projection::Deref, proj],
                is_mut,
            },
            Value::RefGuard(ghid) => match self.heap.get(ghid)? {
                HeapObj::RefGuard { cell_hid, .. } => Place {
                    root: PlaceRoot::Heap(*cell_hid),
                    proj: vec![Projection::Deref, proj],
                    is_mut,
                },
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "build_field_place invalid RefGuard {other:?}"
                    )));
                }
            },
            Value::Heap(_) => {
                let mut bp = self.make_reg_place(frame_idx, base_reg, is_mut);
                bp.proj.push(proj);
                bp
            }
            _ => unreachable!(),
        };
        Ok(base_place)
    }

    fn exec_ref_or_read_index(
        &mut self,
        frame_idx: usize,
        base_reg: Reg,
        idx_reg: Reg,
        kind: IndexKind,
        as_ref_mut: Option<bool>,
    ) -> Result<Value, VmError> {
        let base_val = self.read_current_reg(base_reg)?;
        let idx_val = self.read_current_reg(idx_reg)?;

        match kind {
            IndexKind::Vec | IndexKind::Slice | IndexKind::Array => {
                let i = as_usize_vm(&idx_val, "index")?;
                let rs = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    resolve_slice(&self.module, &self.heap, &locals, &base_val)?
                };
                let len = rs.len();
                if i >= len {
                    return Err(vm_panic(format!(
                        "index out of bounds: the len is {len} but the index is {i}"
                    )));
                }
                if let Some(is_mut) = as_ref_mut {
                    let p = match rs {
                        ResolvedSlice::HeapVec { hid, start, .. }
                        | ResolvedSlice::HeapArray { hid, start, .. } => Place {
                            root: PlaceRoot::Heap(hid),
                            proj: vec![Projection::Index(start + i)],
                            is_mut,
                        },
                        ResolvedSlice::StaticBytes {
                            pool_idx, start, ..
                        } => Place {
                            root: PlaceRoot::StaticBytes(pool_idx),
                            proj: vec![Projection::Index(start + i)],
                            is_mut: false,
                        },
                        ResolvedSlice::HeapStrBytes { hid, start, .. } => Place {
                            root: PlaceRoot::Heap(hid),
                            proj: vec![Projection::AsBytes, Projection::Index(start + i)],
                            is_mut: false,
                        },
                        ResolvedSlice::StaticStrBytes {
                            pool_idx, start, ..
                        } => Place {
                            root: PlaceRoot::StaticStr(pool_idx),
                            proj: vec![Projection::AsBytes, Projection::Index(start + i)],
                            is_mut: false,
                        },
                    };
                    Ok(Value::Ref(p))
                } else {
                    let elem = read_slice_elem_at(&self.module, &self.heap, &rs, i)?;
                    self.copy_val_if_copy_agg(&elem)
                }
            }
            IndexKind::SliceRange => {
                let (start_opt, end_opt, inclusive) = self.read_range_bounds(&idx_val)?;
                let rs = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    resolve_slice(&self.module, &self.heap, &locals, &base_val)?
                };
                let len = rs.len();
                let (s, e) = resolve_concrete_range_bounds(start_opt, end_opt, inclusive, len)?;
                let p = match rs {
                    ResolvedSlice::HeapVec { hid, start, .. }
                    | ResolvedSlice::HeapArray { hid, start, .. } => Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![Projection::SliceRange {
                            start: start + s,
                            end: start + e,
                        }],
                        is_mut: as_ref_mut.unwrap_or(false),
                    },
                    ResolvedSlice::StaticBytes {
                        pool_idx, start, ..
                    } => Place {
                        root: PlaceRoot::StaticBytes(pool_idx),
                        proj: vec![Projection::SliceRange {
                            start: start + s,
                            end: start + e,
                        }],
                        is_mut: false,
                    },
                    ResolvedSlice::HeapStrBytes { hid, start, .. } => Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![
                            Projection::AsBytes,
                            Projection::SliceRange {
                                start: start + s,
                                end: start + e,
                            },
                        ],
                        is_mut: false,
                    },
                    ResolvedSlice::StaticStrBytes {
                        pool_idx, start, ..
                    } => Place {
                        root: PlaceRoot::StaticStr(pool_idx),
                        proj: vec![
                            Projection::AsBytes,
                            Projection::SliceRange {
                                start: start + s,
                                end: start + e,
                            },
                        ],
                        is_mut: false,
                    },
                };
                Ok(Value::Ref(p))
            }
            IndexKind::StrRange => {
                let (start_opt, end_opt, inclusive) = self.read_range_bounds(&idx_val)?;
                let rs = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    resolve_str(&self.module, &self.heap, &locals, &base_val)?
                };
                let (s, e) = {
                    let full = borrow_resolved_str(&self.module, &self.heap, &rs)?;
                    let len = full.len();
                    let (s, e) =
                        resolve_concrete_range_bounds(start_opt, end_opt, inclusive, len)?;
                    if !full.is_char_boundary(s) {
                        return Err(vm_panic(format!(
                            "start byte index {s} is not a char boundary; it is inside a multi-byte UTF-8 character"
                        )));
                    }
                    if !full.is_char_boundary(e) {
                        return Err(vm_panic(format!(
                            "end byte index {e} is not a char boundary; it is inside a multi-byte UTF-8 character"
                        )));
                    }
                    (s, e)
                };
                Ok(Value::Ref(Place {
                    root: rs.root,
                    proj: vec![Projection::SliceRange {
                        start: rs.start + s,
                        end: rs.start + e,
                    }],
                    is_mut: as_ref_mut.unwrap_or(false),
                }))
            }
            IndexKind::MapKey => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &base_val)?;
                let Value::Heap(map_hid) = peeled else {
                    return Err(VmError::InvalidBytecode("MapKey index on non-heap".into()));
                };
                let vk = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    lookup_value_to_key(&self.module, &self.heap, &locals, &idx_val)?
                };
                let found_val = match self.heap.get(map_hid)? {
                    HeapObj::BTreeMap(m) => m.get(&vk).map(|(_, v)| v.clone()),
                    HeapObj::HashMap(m) => m.get(&vk).map(|(_, v)| v.clone()),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "MapKey index on {other:?}"
                        )));
                    }
                };
                let Some(val) = found_val else {
                    return Err(vm_panic("no entry found for key"));
                };
                if let Some(is_mut) = as_ref_mut {
                    Ok(Value::Ref(Place {
                        root: PlaceRoot::Heap(map_hid),
                        proj: vec![Projection::MapKey(vk)],
                        is_mut,
                    }))
                } else {
                    self.copy_val_if_copy_agg(&val)
                }
            }
            IndexKind::JsonKey => {
                let _ = frame_idx;
                let key = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &idx_val)?.to_string()
                };
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &base_val)?;
                let obj_hid = match peeled {
                    Value::Heap(hid) => match self.heap.get(hid)? {
                        HeapObj::Json(JsonRepr::Object(ohid)) => Some(*ohid),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(ohid) = obj_hid {
                    let vk = ValueKey::String(key);
                    if let HeapObj::BTreeMap(m) = self.heap.get(ohid)?
                        && let Some((_, v)) = m.get(&vk)
                    {
                        let val = v.clone();
                        return if let Some(is_mut) = as_ref_mut {
                            Ok(Value::Ref(Place {
                                root: PlaceRoot::Heap(ohid),
                                proj: vec![Projection::MapKey(vk)],
                                is_mut,
                            }))
                        } else {
                            Ok(val)
                        };
                    }
                }
                if as_ref_mut.is_some() {
                    Ok(Value::Ref(Place {
                        root: PlaceRoot::StaticJsonNull,
                        proj: Vec::new(),
                        is_mut: false,
                    }))
                } else {
                    Ok(Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Null))?))
                }
            }
            IndexKind::JsonIndex => {
                let i = as_usize_vm(&idx_val, "JsonIndex")?;
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &base_val)?;
                let arr_hid = match peeled {
                    Value::Heap(hid) => match self.heap.get(hid)? {
                        HeapObj::Json(JsonRepr::Array(ahid)) => Some(*ahid),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(ahid) = arr_hid
                    && let HeapObj::Vec(v) = self.heap.get(ahid)?
                    && let Some(item) = v.get(i)
                {
                    let val = item.clone();
                    return if let Some(is_mut) = as_ref_mut {
                        Ok(Value::Ref(Place {
                            root: PlaceRoot::Heap(ahid),
                            proj: vec![Projection::Index(i)],
                            is_mut,
                        }))
                    } else {
                        Ok(val)
                    };
                }
                if as_ref_mut.is_some() {
                    Ok(Value::Ref(Place {
                        root: PlaceRoot::StaticJsonNull,
                        proj: Vec::new(),
                        is_mut: false,
                    }))
                } else {
                    Ok(Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Null))?))
                }
            }
        }
    }

    fn read_range_bounds(
        &self,
        val: &Value,
    ) -> Result<(Option<usize>, Option<usize>, bool), VmError> {
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, val)?;
        let Value::Heap(hid) = peeled else {
            return Err(VmError::InvalidBytecode("expected Range value".into()));
        };
        let HeapObj::Range {
            start,
            end,
            inclusive,
        } = self.heap.get(hid)?
        else {
            return Err(VmError::InvalidBytecode("expected Range heap object".into()));
        };
        let s = start.as_ref().map(|v| as_usize_vm(v, "range start")).transpose()?;
        let e = end.as_ref().map(|v| as_usize_vm(v, "range end")).transpose()?;
        Ok((s, e, *inclusive))
    }

    fn exec_make_cap_struct(
        &mut self,
        dst: Reg,
        kind: CapStructKind,
        fields: &[(String, Reg)],
    ) -> Result<(), VmError> {
        let mut map = BTreeMap::new();
        for (name, r) in fields {
            map.insert(name.clone(), self.read_current_reg(*r)?);
        }
        let hid = match kind {
            CapStructKind::Cap(CapTyKind::Grant) => {
                // Fallback if constructed via CapStructKind
                self.alloc_obj(HeapObj::CapStruct {
                    kind: CapTyKind::Grant,
                    fields: map,
                })?
            }
            CapStructKind::Cap(ctk) => self.alloc_obj(HeapObj::CapStruct {
                kind: ctk,
                fields: map,
            })?,
            CapStructKind::RegexMatch => {
                let start = match map.get("start") {
                    Some(Value::U64(u)) => *u,
                    Some(Value::Usize(u)) => *u,
                    _ => 0,
                };
                let end = match map.get("end") {
                    Some(Value::U64(u)) => *u,
                    Some(Value::Usize(u)) => *u,
                    _ => 0,
                };
                let txt = map.get("text").cloned().unwrap_or(Value::Unit);
                let s = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &txt)?.to_string()
                };
                let thid = self.alloc_str(s)?;
                self.alloc_obj(HeapObj::RegexMatch {
                    start,
                    end,
                    text: thid,
                })?
            }
        };
        self.write_current_reg(dst, Value::Heap(hid))
    }

    fn exec_make_builtin_variant(
        &mut self,
        dst: Reg,
        kind: &BuiltinVariantKind,
        fields: &[(Option<String>, Reg)],
    ) -> Result<(), VmError> {
        let mut vals = Vec::with_capacity(fields.len());
        for (n, r) in fields {
            vals.push((n.clone(), self.read_current_reg(*r)?));
        }
        let val = match kind {
            BuiltinVariantKind::OptionNone => Value::Heap(self.alloc_obj(HeapObj::Option(None))?),
            BuiltinVariantKind::OptionSome => {
                let v = vals.into_iter().next().map(|(_, v)| v).unwrap_or(Value::Unit);
                Value::Heap(self.alloc_obj(HeapObj::Option(Some(v)))?)
            }
            BuiltinVariantKind::ResultOk => {
                let v = vals.into_iter().next().map(|(_, v)| v).unwrap_or(Value::Unit);
                Value::Heap(self.alloc_obj(HeapObj::Result(Ok(v)))?)
            }
            BuiltinVariantKind::ResultErr => {
                let v = vals.into_iter().next().map(|(_, v)| v).unwrap_or(Value::Unit);
                Value::Heap(self.alloc_obj(HeapObj::Result(Err(v)))?)
            }
            BuiltinVariantKind::JsonNull => {
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Null))?)
            }
            BuiltinVariantKind::JsonBool => {
                let b = vals.first().and_then(|(_, v)| v.as_bool()).unwrap_or(false);
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Bool(b)))?)
            }
            BuiltinVariantKind::JsonInt => {
                let i = match vals.first().map(|(_, v)| v) {
                    Some(Value::I64(i)) => *i,
                    Some(Value::I32(i)) => *i as i64,
                    _ => 0,
                };
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Int(i)))?)
            }
            BuiltinVariantKind::JsonFloat => {
                let f = match vals.first().map(|(_, v)| v) {
                    Some(Value::F64(f)) => *f,
                    _ => 0.0,
                };
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Float(f)))?)
            }
            BuiltinVariantKind::JsonString => {
                let v = &vals[0].1;
                let s = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, v)?.to_string()
                };
                let shid = self.alloc_str(s)?;
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::String(shid)))?)
            }
            BuiltinVariantKind::JsonArray => {
                let v = peel_val_ref(&self.module, &self.heap, &self.frames, &vals[0].1)?;
                let Value::Heap(ah) = v else {
                    return Err(VmError::InvalidBytecode("JsonArray expects Vec".into()));
                };
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Array(ah)))?)
            }
            BuiltinVariantKind::JsonObject => {
                let v = peel_val_ref(&self.module, &self.heap, &self.frames, &vals[0].1)?;
                let Value::Heap(oh) = v else {
                    return Err(VmError::InvalidBytecode("JsonObject expects BTreeMap".into()));
                };
                Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Object(oh)))?)
            }
            BuiltinVariantKind::GrantDir => {
                let mut cap = String::new();
                let mut root = String::new();
                let mut writable = false;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                for (name, v) in &vals {
                    match name.as_deref() {
                        Some("capability") => {
                            cap = read_str(&self.module, &self.heap, &locals, v)?.to_string();
                        }
                        Some("root") => {
                            root = read_str(&self.module, &self.heap, &locals, v)?.to_string();
                        }
                        Some("writable") => writable = v.as_bool().unwrap_or(false),
                        _ => {}
                    }
                }
                Value::Heap(self.alloc_obj(HeapObj::Grant(GrantVal::Dir {
                    capability: cap,
                    root,
                    writable,
                }))?)
            }
            BuiltinVariantKind::GrantFile => {
                let mut cap = String::new();
                let mut path = String::new();
                let mut writable = false;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                for (name, v) in &vals {
                    match name.as_deref() {
                        Some("capability") => {
                            cap = read_str(&self.module, &self.heap, &locals, v)?.to_string();
                        }
                        Some("path") => {
                            path = read_str(&self.module, &self.heap, &locals, v)?.to_string();
                        }
                        Some("writable") => writable = v.as_bool().unwrap_or(false),
                        _ => {}
                    }
                }
                Value::Heap(self.alloc_obj(HeapObj::Grant(GrantVal::File {
                    capability: cap,
                    path,
                    writable,
                }))?)
            }
            BuiltinVariantKind::GrantVc => {
                let mut repo = String::new();
                let mut rev: Option<String> = None;
                let mut root = ".".to_string();
                let mut writable = false;
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                for (name, v) in &vals {
                    match name.as_deref() {
                        Some("repo") => {
                            repo = read_str(&self.module, &self.heap, &locals, v)?.to_string();
                        }
                        Some("rev") => {
                            let pv = peel_val_ref(&self.module, &self.heap, &self.frames, v)?;
                            if let Value::Heap(ohid) = pv
                                && let HeapObj::Option(opt) = self.heap.get(ohid)?
                            {
                                rev = match opt {
                                    Some(sv) => Some(read_str(&self.module, &self.heap, &locals, sv)?.to_string()),
                                    None => None,
                                };
                            }
                        }
                        Some("root") => {
                            root = read_str(&self.module, &self.heap, &locals, v)?.to_string();
                        }
                        Some("writable") => writable = v.as_bool().unwrap_or(false),
                        _ => {}
                    }
                }
                Value::Heap(self.alloc_obj(HeapObj::Grant(GrantVal::Vc {
                    repo,
                    rev,
                    root,
                    writable,
                }))?)
            }
            BuiltinVariantKind::DiffTagEqual => Value::DiffTag(DiffTagVal::Equal),
            BuiltinVariantKind::DiffTagDelete => Value::DiffTag(DiffTagVal::Delete),
            BuiltinVariantKind::DiffTagInsert => Value::DiffTag(DiffTagVal::Insert),
            BuiltinVariantKind::OrderingLess => Value::Ordering(OrderingVal::Less),
            BuiltinVariantKind::OrderingEqual => Value::Ordering(OrderingVal::Equal),
            BuiltinVariantKind::OrderingGreater => Value::Ordering(OrderingVal::Greater),
            BuiltinVariantKind::FmtAlignmentLeft => Value::FmtAlignment(0),
            BuiltinVariantKind::FmtAlignmentRight => Value::FmtAlignment(1),
            BuiltinVariantKind::FmtAlignmentCenter => Value::FmtAlignment(2),
            BuiltinVariantKind::FmtError => Value::FmtError,
            BuiltinVariantKind::TineError(variant) => {
                let msg = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let v = vals.first().map(|(_, v)| v).unwrap_or(&Value::Unit);
                    read_str(&self.module, &self.heap, &locals, v)?.to_string()
                };
                let mhid = self.alloc_str(msg)?;
                Value::Heap(self.alloc_obj(HeapObj::TineError {
                    variant: variant.clone(),
                    message: mhid,
                })?)
            }
        };
        self.write_current_reg(dst, val)
    }

    fn test_builtin_variant(
        &self,
        sv: &Value,
        kind: &BuiltinVariantKind,
    ) -> Result<bool, VmError> {
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, sv)?;
        match (&peeled, kind) {
            (Value::Ordering(o), BuiltinVariantKind::OrderingLess) => Ok(*o == OrderingVal::Less),
            (Value::Ordering(o), BuiltinVariantKind::OrderingEqual) => Ok(*o == OrderingVal::Equal),
            (Value::Ordering(o), BuiltinVariantKind::OrderingGreater) => {
                Ok(*o == OrderingVal::Greater)
            }
            (Value::FmtAlignment(a), BuiltinVariantKind::FmtAlignmentLeft) => Ok(*a == 0),
            (Value::FmtAlignment(a), BuiltinVariantKind::FmtAlignmentRight) => Ok(*a == 1),
            (Value::FmtAlignment(a), BuiltinVariantKind::FmtAlignmentCenter) => Ok(*a == 2),
            (Value::FmtError, BuiltinVariantKind::FmtError) => Ok(true),
            (Value::DiffTag(t), BuiltinVariantKind::DiffTagEqual) => Ok(*t == DiffTagVal::Equal),
            (Value::DiffTag(t), BuiltinVariantKind::DiffTagDelete) => Ok(*t == DiffTagVal::Delete),
            (Value::DiffTag(t), BuiltinVariantKind::DiffTagInsert) => Ok(*t == DiffTagVal::Insert),
            (Value::Ref(p), BuiltinVariantKind::JsonNull)
                if matches!(p.root, PlaceRoot::StaticJsonNull) =>
            {
                Ok(true)
            }
            (Value::Heap(hid), _) => match self.heap.get(*hid)? {
                HeapObj::Option(o) => Ok(match kind {
                    BuiltinVariantKind::OptionSome => o.is_some(),
                    BuiltinVariantKind::OptionNone => o.is_none(),
                    _ => false,
                }),
                HeapObj::Result(r) => Ok(match kind {
                    BuiltinVariantKind::ResultOk => r.is_ok(),
                    BuiltinVariantKind::ResultErr => r.is_err(),
                    _ => false,
                }),
                HeapObj::Json(jr) => Ok(matches!(
                    (jr, kind),
                    (JsonRepr::Null, BuiltinVariantKind::JsonNull)
                        | (JsonRepr::Bool(_), BuiltinVariantKind::JsonBool)
                        | (JsonRepr::Int(_), BuiltinVariantKind::JsonInt)
                        | (JsonRepr::Float(_), BuiltinVariantKind::JsonFloat)
                        | (JsonRepr::String(_), BuiltinVariantKind::JsonString)
                        | (JsonRepr::Array(_), BuiltinVariantKind::JsonArray)
                        | (JsonRepr::Object(_), BuiltinVariantKind::JsonObject)
                )),
                HeapObj::Grant(g) => Ok(matches!(
                    (g, kind),
                    (GrantVal::Dir { .. }, BuiltinVariantKind::GrantDir)
                        | (GrantVal::File { .. }, BuiltinVariantKind::GrantFile)
                        | (GrantVal::Vc { .. }, BuiltinVariantKind::GrantVc)
                )),
                HeapObj::TineError { variant, .. } => Ok(matches!(
                    kind,
                    BuiltinVariantKind::TineError(kvar) if kvar == variant
                )),
                _ => Ok(false),
            },
            _ => Ok(false),
        }
    }

    fn exec_builtin_field_access(
        &mut self,
        src_reg: Reg,
        field_idx: usize,
        field_name: Option<&str>,
        as_ref_mut: Option<bool>,
    ) -> Result<Value, VmError> {
        let sv = self.read_current_reg(src_reg)?;
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &sv)?;
        let Value::Heap(hid) = peeled else {
            return Err(VmError::InvalidBytecode(format!(
                "Get/RefBuiltinField on non-heap {peeled:?}"
            )));
        };
        if let Some(is_mut) = as_ref_mut {
            let obj = self.heap.get(hid)?.clone();
            match obj {
                HeapObj::Option(_) | HeapObj::Result(_) => Ok(Value::Ref(Place {
                    root: PlaceRoot::Heap(hid),
                    proj: vec![Projection::Field(field_idx)],
                    is_mut,
                })),
                HeapObj::Json(JsonRepr::String(sh) | JsonRepr::Array(sh) | JsonRepr::Object(sh)) => {
                    Ok(Value::Ref(Place::heap(sh, is_mut)))
                }
                HeapObj::Json(_) => Ok(Value::Ref(Place {
                    root: PlaceRoot::Heap(hid),
                    proj: vec![Projection::Field(0)],
                    is_mut,
                })),
                HeapObj::TineError { message, .. } => Ok(Value::Ref(Place::heap(message, false))),
                HeapObj::Grant(GrantVal::Dir {
                    capability,
                    root,
                    writable,
                }) => match field_name {
                    Some("capability") => Ok(Value::Ref(Place::heap(
                        self.alloc_str(capability)?,
                        false,
                    ))),
                    Some("root") => {
                        Ok(Value::Ref(Place::heap(self.alloc_str(root)?, false)))
                    }
                    Some("writable") => {
                        let bhid = self.alloc_obj(HeapObj::Box(Value::Bool(writable)))?;
                        Ok(Value::Ref(Place {
                            root: PlaceRoot::Heap(bhid),
                            proj: vec![Projection::Deref],
                            is_mut: false,
                        }))
                    }
                    other => Err(VmError::InvalidBytecode(format!(
                        "unknown Grant::Dir field {other:?}"
                    ))),
                },
                HeapObj::Grant(GrantVal::File {
                    capability,
                    path,
                    writable,
                }) => match field_name {
                    Some("capability") => Ok(Value::Ref(Place::heap(
                        self.alloc_str(capability)?,
                        false,
                    ))),
                    Some("path") => {
                        Ok(Value::Ref(Place::heap(self.alloc_str(path)?, false)))
                    }
                    Some("writable") => {
                        let bhid = self.alloc_obj(HeapObj::Box(Value::Bool(writable)))?;
                        Ok(Value::Ref(Place {
                            root: PlaceRoot::Heap(bhid),
                            proj: vec![Projection::Deref],
                            is_mut: false,
                        }))
                    }
                    other => Err(VmError::InvalidBytecode(format!(
                        "unknown Grant::File field {other:?}"
                    ))),
                },
                HeapObj::Grant(GrantVal::Vc {
                    repo,
                    rev,
                    root,
                    writable,
                }) => match field_name {
                    Some("repo") => Ok(Value::Ref(Place::heap(
                        self.alloc_str(repo)?,
                        false,
                    ))),
                    Some("rev") => {
                        let rev_opt = match rev {
                            Some(s) => Some(Value::Heap(self.alloc_str(s)?)),
                            None => None,
                        };
                        let ohid = self.alloc_obj(HeapObj::Option(rev_opt))?;
                        Ok(Value::Ref(Place::heap(ohid, false)))
                    }
                    Some("root") => {
                        Ok(Value::Ref(Place::heap(self.alloc_str(root)?, false)))
                    }
                    Some("writable") => {
                        let bhid = self.alloc_obj(HeapObj::Box(Value::Bool(writable)))?;
                        Ok(Value::Ref(Place {
                            root: PlaceRoot::Heap(bhid),
                            proj: vec![Projection::Deref],
                            is_mut: false,
                        }))
                    }
                    other => Err(VmError::InvalidBytecode(format!(
                        "unknown Grant::Vc field {other:?}"
                    ))),
                },
                HeapObj::CapStruct { .. }
                | HeapObj::RegexMatch { .. }
                | HeapObj::DiffLine { .. } => {
                    let fname = field_name.unwrap_or("").to_string();
                    Ok(Value::Ref(Place {
                        root: PlaceRoot::Heap(hid),
                        proj: vec![Projection::CapField(fname)],
                        is_mut,
                    }))
                }
                other => Err(VmError::InvalidBytecode(format!(
                    "RefBuiltinField on {other:?}"
                ))),
            }
        } else {
            let obj = self.heap.get(hid)?.clone();
            let raw = match obj {
                HeapObj::Option(Some(v)) => v,
                HeapObj::Result(Ok(v) | Err(v)) => v,
                HeapObj::Json(JsonRepr::Bool(b)) => Value::Bool(b),
                HeapObj::Json(JsonRepr::Int(i)) => Value::I64(i),
                HeapObj::Json(JsonRepr::Float(f)) => Value::F64(f),
                HeapObj::Json(JsonRepr::String(sh) | JsonRepr::Array(sh) | JsonRepr::Object(sh)) => {
                    Value::Heap(sh)
                }
                HeapObj::TineError { message, .. } => Value::Heap(message),
                HeapObj::Grant(GrantVal::Dir {
                    capability,
                    root,
                    writable,
                }) => match field_name {
                    Some("capability") => Value::Heap(self.alloc_str(capability)?),
                    Some("root") => Value::Heap(self.alloc_str(root)?),
                    Some("writable") => Value::Bool(writable),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "unknown Grant::Dir field {other:?}"
                        )));
                    }
                },
                HeapObj::Grant(GrantVal::File {
                    capability,
                    path,
                    writable,
                }) => match field_name {
                    Some("capability") => Value::Heap(self.alloc_str(capability)?),
                    Some("path") => Value::Heap(self.alloc_str(path)?),
                    Some("writable") => Value::Bool(writable),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "unknown Grant::File field {other:?}"
                        )));
                    }
                },
                HeapObj::Grant(GrantVal::Vc {
                    repo,
                    rev,
                    root,
                    writable,
                }) => match field_name {
                    Some("repo") => Value::Heap(self.alloc_str(repo)?),
                    Some("rev") => {
                        let rev_opt = match rev {
                            Some(s) => Some(Value::Heap(self.alloc_str(s)?)),
                            None => None,
                        };
                        Value::Heap(self.alloc_obj(HeapObj::Option(rev_opt))?)
                    }
                    Some("root") => Value::Heap(self.alloc_str(root)?),
                    Some("writable") => Value::Bool(writable),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "unknown Grant::Vc field {other:?}"
                        )));
                    }
                },
                HeapObj::CapStruct { .. }
                | HeapObj::RegexMatch { .. }
                | HeapObj::DiffLine { .. } => {
                    self.read_cap_struct_field(hid, field_name.unwrap_or(""))?
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "GetBuiltinField on {other:?}"
                    )));
                }
            };
            self.copy_val_if_copy_agg(&raw)
        }
    }

    fn read_cap_struct_field(&self, hid: HeapId, field_name: &str) -> Result<Value, VmError> {
        match self.heap.get(hid)? {
            HeapObj::CapStruct { fields, .. } => fields
                .get(field_name)
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode(format!("unknown CapStruct field `{field_name}`"))),
            HeapObj::RegexMatch { start, end, text } => match field_name {
                "start" => Ok(Value::Usize(*start)),
                "end" => Ok(Value::Usize(*end)),
                "text" => Ok(Value::Heap(*text)),
                _ => Err(VmError::InvalidBytecode(format!(
                    "unknown Match field `{field_name}`"
                ))),
            },
            HeapObj::DiffLine { tag, value } => match field_name {
                "tag" => Ok(Value::DiffTag(*tag)),
                "value" => Ok(Value::Heap(*value)),
                _ => Err(VmError::InvalidBytecode(format!(
                    "unknown DiffLine field `{field_name}`"
                ))),
            },
            other => Err(VmError::InvalidBytecode(format!(
                "read_cap_struct_field({field_name}) on {other:?}"
            ))),
        }
    }

    fn eval_eq_const(&self, sv: &Value, lit: &CheckedLit) -> Result<bool, VmError> {
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, sv)?;
        match lit {
            CheckedLit::Bool(b) => Ok(peeled.as_bool() == Some(*b)),
            CheckedLit::Char(c) => Ok(matches!(peeled, Value::Char(v) if v == *c)),
            CheckedLit::Int { val, .. } => Ok(match peeled {
                Value::I8(x) => (x as i128) == *val,
                Value::I16(x) => (x as i128) == *val,
                Value::I32(x) => (x as i128) == *val,
                Value::I64(x) | Value::Isize(x) => (x as i128) == *val,
                Value::I128(x) => x == *val,
                Value::U8(x) => (x as i128) == *val,
                Value::U16(x) => (x as i128) == *val,
                Value::U32(x) => (x as i128) == *val,
                Value::U64(x) | Value::Usize(x) => (x as i128) == *val,
                Value::U128(x) => *val >= 0 && x == (*val as u128),
                _ => false,
            }),
            CheckedLit::UInt(target) => Ok(matches!(peeled, Value::U128(x) if x == *target)),
            CheckedLit::Float(bits) => {
                let target = *bits;
                Ok(matches!(peeled, Value::F64(f) if f == target))
            }
            CheckedLit::Float32(bits) => {
                let target = *bits;
                Ok(matches!(peeled, Value::F32(f) if f == target))
            }
            CheckedLit::Str(s) => {
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                match read_str(&self.module, &self.heap, &locals, sv) {
                    Ok(actual) => Ok(actual == s.as_str()),
                    Err(_) => Ok(false),
                }
            }
            CheckedLit::Byte(b) => Ok(peeled == Value::U8(*b)),
            CheckedLit::ByteStr(bs) => {
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let rs = resolve_slice(&self.module, &self.heap, &locals, sv)?;
                if rs.len() != bs.len() {
                    return Ok(false);
                }
                for (i, expected_b) in bs.iter().enumerate() {
                    let elem = read_slice_elem_at(&self.module, &self.heap, &rs, i)?;
                    if elem != Value::U8(*expected_b) {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }

    // ── Capability Calls (`Op::CapCall`) ─────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    fn exec_cap_call(
        &mut self,
        dst: Reg,
        receiver: Option<&Value>,
        cap_type: &str,
        method: &str,
        host_method: Option<&str>,
        is_async: bool,
        args: &[Value],
    ) -> Result<(), VmError> {
        // Non-async capability / companion-struct methods execute immediately without host calls
        if !is_async {
            self.charge_fuel(2)?;
            let res = self.exec_sync_cap_method(receiver, cap_type, method, args)?;
            return self.write_current_reg(dst, res);
        }

        match (cap_type, method) {
            ("Dir", _) => self.exec_dir_host_call(dst, receiver, method, host_method, args),
            ("FileCap", _) => self.exec_file_host_call(dst, receiver, method, host_method, args),
            ("Vc", "repo") => self.exec_vc_repo_host_call(dst, receiver, args),
            ("VcRepo", "at") => self.exec_vc_at_host_call(dst, receiver, args),
            ("VcTree", _) => self.exec_vc_tree_host_call(dst, receiver, method, args),
            ("Agents", "spawn") => {
                let task_val = peel_val_ref(&self.module, &self.heap, &self.frames, &args[0])?;
                let task_json = task_val_to_json(&self.module, &self.heap, &self.frames, &task_val)?;
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "agents")?;
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "agents".to_string(),
                        method: "spawn".to_string(),
                        args: task_json,
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::AgentsSpawn,
                });
                Ok(())
            }
            ("Agents", "send") => {
                let handle_id = extract_agent_handle_id(&self.module, &self.heap, &self.frames, &self.caps, &args[0])?;
                let msg = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &args[1])?.to_string()
                };
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "agents")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("id".to_string(), JsonValue::String(handle_id));
                req_args.insert("message".to_string(), JsonValue::String(msg));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "agents".to_string(),
                        method: "send".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::Unit,
                });
                Ok(())
            }
            ("Agents", "wait") => {
                let handle_id = extract_agent_handle_id(&self.module, &self.heap, &self.frames, &self.caps, &args[0])?;
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "agents")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("id".to_string(), JsonValue::String(handle_id));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "agents".to_string(),
                        method: "wait".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::AgentsWait,
                });
                Ok(())
            }
            ("Agents", "join_all") => {
                let handle_cids = extract_agent_handles_vec(&self.module, &self.heap, &self.frames, &args[0])?;
                if handle_cids.is_empty() {
                    let empty = self.alloc_obj(HeapObj::Vec(Vec::new()))?;
                    return self.write_current_reg(dst, Value::Heap(empty));
                }
                let ids: Vec<JsonValue> = handle_cids
                    .iter()
                    .map(|cid| {
                        let CapEntry::AgentHandle { id } = self.caps.get(*cid)? else {
                            return Err(VmError::InvalidBytecode("expected AgentHandle".into()));
                        };
                        Ok(JsonValue::String(id.clone()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.charge_global_host_call(None, "agents")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("ids".to_string(), JsonValue::Array(ids));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "agents".to_string(),
                        method: "join_all".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: None,
                    kind: PendingHostCallKind::AgentsJoinAll {
                        count: handle_cids.len(),
                    },
                });
                Ok(())
            }
            ("Agents", "join_any") => {
                let handle_cids = extract_agent_handles_vec(&self.module, &self.heap, &self.frames, &args[0])?;
                if handle_cids.is_empty() {
                    let res = self.alloc_err(&TineError::InvalidInput(
                        "join_any requires at least one AgentHandle".into(),
                    ))?;
                    return self.write_current_reg(dst, res);
                }
                let ids: Vec<JsonValue> = handle_cids
                    .iter()
                    .map(|cid| {
                        let CapEntry::AgentHandle { id } = self.caps.get(*cid)? else {
                            return Err(VmError::InvalidBytecode("expected AgentHandle".into()));
                        };
                        Ok(JsonValue::String(id.clone()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.charge_global_host_call(None, "agents")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("ids".to_string(), JsonValue::Array(ids));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "agents".to_string(),
                        method: "join_any".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: None,
                    kind: PendingHostCallKind::AgentsJoinAny {
                        remaining_handles: handle_cids,
                    },
                });
                Ok(())
            }
            ("Judge", method @ ("ask" | "judge" | "noul" | "choice" | "score")) => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                let input = crate::json_conv::value_to_json(
                    &self.module,
                    &self.heap,
                    Some(&CheckedTy::JsonValue),
                    &args[0],
                    0,
                )?;
                let opts_ty = CheckedTy::Option(Box::new(CheckedTy::BTreeMap {
                    key: Box::new(CheckedTy::String),
                    val: Box::new(CheckedTy::JsonValue),
                }));
                let (questions, opts_arg_idx) = if matches!(method, "ask" | "judge") {
                    let qs = crate::json_conv::value_to_json(
                        &self.module,
                        &self.heap,
                        Some(&CheckedTy::Vec(Box::new(CheckedTy::Cap(
                            CapTyKind::JudgeQuestion,
                        )))),
                        &args[1],
                        0,
                    )?;
                    (qs, 2usize)
                } else if method == "choice" {
                    let prompt = {
                        let locals = ReadonlyLocals {
                            frames: &self.frames,
                        };
                        read_str(&self.module, &self.heap, &locals, &args[1])?.to_string()
                    };
                    let options = crate::json_conv::value_to_json(
                        &self.module,
                        &self.heap,
                        Some(&CheckedTy::Vec(Box::new(CheckedTy::String))),
                        &args[2],
                        0,
                    )?;
                    let mut q = BTreeMap::new();
                    q.insert("id".to_string(), JsonValue::String("q1".to_string()));
                    q.insert("type".to_string(), JsonValue::String("choice".to_string()));
                    q.insert("prompt".to_string(), JsonValue::String(prompt));
                    q.insert("options".to_string(), options);
                    (JsonValue::Array(vec![JsonValue::Object(q)]), 3usize)
                } else {
                    let prompt = {
                        let locals = ReadonlyLocals {
                            frames: &self.frames,
                        };
                        read_str(&self.module, &self.heap, &locals, &args[1])?.to_string()
                    };
                    let mut q = BTreeMap::new();
                    q.insert("id".to_string(), JsonValue::String("q1".to_string()));
                    q.insert("type".to_string(), JsonValue::String(method.to_string()));
                    q.insert("prompt".to_string(), JsonValue::String(prompt));
                    (JsonValue::Array(vec![JsonValue::Object(q)]), 2usize)
                };
                let opts = crate::json_conv::value_to_json(
                    &self.module,
                    &self.heap,
                    Some(&opts_ty),
                    &args[opts_arg_idx],
                    0,
                )?;
                self.charge_global_host_call(Some(cap_id), "judge")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("input".to_string(), input);
                req_args.insert("questions".to_string(), questions);
                if opts != JsonValue::Null {
                    req_args.insert("opts".to_string(), opts);
                }
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "judge".to_string(),
                        method: method.to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::JudgeAsk,
                });
                Ok(())
            }
            ("Judge", "check_command") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                let command = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                };
                self.charge_global_host_call(Some(cap_id), "judge")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("command".to_string(), JsonValue::String(command));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "judge".to_string(),
                        method: "check_command".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::JudgeCheckCommand,
                });
                Ok(())
            }
            ("Exec", method @ ("run" | "bash" | "exec")) => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                let CapEntry::Exec { allowed, .. } = self.caps.get(cap_id)? else {
                    return Err(VmError::InvalidBytecode("expected Exec capability".into()));
                };
                if !allowed {
                    let res = self.alloc_err(&TineError::PermissionDenied(
                        "cx.exec is not granted at Tier 0".into(),
                    ))?;
                    return self.write_current_reg(dst, res);
                }
                let command = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                };
                let opts = crate::json_conv::value_to_json(
                    &self.module,
                    &self.heap,
                    Some(&CheckedTy::Option(Box::new(CheckedTy::Cap(CapTyKind::ExecOpts)))),
                    &args[1],
                    0,
                )?;
                self.charge_global_host_call(Some(cap_id), "exec")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("command".to_string(), JsonValue::String(command));
                if opts != JsonValue::Null {
                    req_args.insert("opts".to_string(), opts);
                }
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "exec".to_string(),
                        method: method.to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::ExecRun,
                });
                Ok(())
            }
            ("Transcript", "read") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "transcript")?;
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "transcript".to_string(),
                        method: "read".to_string(),
                        args: JsonValue::Object(BTreeMap::new()),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::TranscriptRead,
                });
                Ok(())
            }
            ("Transcript", "propose_edits") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                let arg = crate::json_conv::value_to_json(
                    &self.module,
                    &self.heap,
                    Some(&CheckedTy::Vec(Box::new(CheckedTy::Cap(
                        CapTyKind::TranscriptTurn,
                    )))),
                    &args[0],
                    0,
                )?;
                self.charge_global_host_call(Some(cap_id), "transcript")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("arg".to_string(), arg);
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "transcript".to_string(),
                        method: "propose_edits".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::TranscriptPropose,
                });
                Ok(())
            }
            ("Transcript", "stats") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "transcript")?;
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "transcript".to_string(),
                        method: "stats".to_string(),
                        args: JsonValue::Object(BTreeMap::new()),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::TranscriptStats,
                });
                Ok(())
            }
            ("Clock", "now") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "clock")?;
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "clock".to_string(),
                        method: "now".to_string(),
                        args: JsonValue::Object(BTreeMap::new()),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::ClockNow,
                });
                Ok(())
            }
            ("Rand", "u64") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                self.charge_global_host_call(Some(cap_id), "rand")?;
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "rand".to_string(),
                        method: "u64".to_string(),
                        args: JsonValue::Object(BTreeMap::new()),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::RandU64,
                });
                Ok(())
            }
            ("Rand", "range") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                let low = as_u64_vm(&args[0], "rand.range low")?;
                let high = as_u64_vm(&args[1], "rand.range high")?;
                if low >= high {
                    let res = self.alloc_err(&TineError::InvalidInput(format!(
                        "rand.range requires low < high, got [{low}, {high})"
                    )))?;
                    return self.write_current_reg(dst, res);
                }
                self.charge_global_host_call(Some(cap_id), "rand")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("low".to_string(), JsonValue::String(low.to_string()));
                req_args.insert("high".to_string(), JsonValue::String(high.to_string()));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "rand".to_string(),
                        method: "range".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::RandRange,
                });
                Ok(())
            }
            ("Rand", "shuffle") => {
                let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
                let target = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    resolve_mut_slice(&self.module, &self.heap, &locals, &args[0])?
                };
                let len = target.end.saturating_sub(target.start);
                if len <= 1 {
                    let res = alloc_result_ok_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), Value::Unit)?;
                    return self.write_current_reg(dst, res);
                }
                let slice_place = Place {
                    root: PlaceRoot::Heap(target.hid),
                    proj: vec![Projection::SliceRange {
                        start: target.start,
                        end: target.end,
                    }],
                    is_mut: true,
                };
                let first_i = len - 1;
                self.charge_global_host_call(Some(cap_id), "rand")?;
                let mut req_args = BTreeMap::new();
                req_args.insert("low".to_string(), JsonValue::String("0".to_string()));
                req_args.insert("high".to_string(), JsonValue::String((first_i + 1).to_string()));
                self.pending_host_call = Some(PendingHostCall {
                    dst,
                    request: HostCallRequest {
                        capability: "rand".to_string(),
                        method: "range".to_string(),
                        args: JsonValue::Object(req_args),
                        payload: Vec::new(),
                    },
                    cap_id: Some(cap_id),
                    kind: PendingHostCallKind::RandShuffle {
                        rand_cap_id: cap_id,
                        slice_place,
                        i: first_i,
                        len,
                    },
                });
                Ok(())
            }
            _ => Err(VmError::InvalidBytecode(format!(
                "unsupported async CapCall `{cap_type}::{method}`"
            ))),
        }
    }

    fn exec_dir_host_call(
        &mut self,
        dst: Reg,
        receiver: Option<&Value>,
        method: &str,
        host_method: Option<&str>,
        args: &[Value],
    ) -> Result<(), VmError> {
        let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
        let (capability, root, writable, max_host_calls) = match self.caps.get(cap_id)? {
            CapEntry::Dir {
                capability,
                root,
                writable,
                max_host_calls,
                ..
            } => (
                capability.clone(),
                root.clone(),
                *writable,
                *max_host_calls,
            ),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected Dir capability, got {other:?}"
                )));
            }
        };

        let requires_write = matches!(
            method,
            "write" | "write_bytes" | "create_dir_all" | "remove_file" | "rename"
        );
        if requires_write && !writable {
            let msg = match method {
                "create_dir_all" => "cannot create directories using a read-only directory capability",
                "remove_file" => "cannot remove file using a read-only directory capability",
                "rename" => "cannot rename using a read-only directory capability",
                _ => "cannot write using a read-only directory capability",
            };
            let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &TineError::PermissionDenied(msg.into()))?;
            return self.write_current_reg(dst, res);
        }

        let locals = ReadonlyLocals {
            frames: &self.frames,
        };
        let resolve_dir = |rel: &str| -> Result<String, TineError> {
            tine_std::path::join(&root, rel)
        };

        let mut req_args = BTreeMap::new();
        req_args.insert("root".to_string(), JsonValue::String(root.clone()));

        let kind = match method {
            "glob" => {
                let pat = read_str(&self.module, &self.heap, &locals, &args[0])?;
                let resolved = match resolve_dir(pat) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                req_args.insert("pattern".to_string(), JsonValue::String(resolved));
                PendingHostCallKind::DirGlob
            }
            "read_to_string" | "read" | "metadata" | "exists" | "read_dir"
            | "create_dir_all" | "remove_file" | "file" | "subdir" => {
                let rel = read_str(&self.module, &self.heap, &locals, &args[0])?;
                let resolved = match resolve_dir(rel) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                req_args.insert("path".to_string(), JsonValue::String(resolved.clone()));
                if matches!(method, "file" | "subdir") {
                    req_args.insert("writable".to_string(), JsonValue::Bool(writable));
                }
                match method {
                    "read_to_string" => PendingHostCallKind::DirReadToString,
                    "read" => PendingHostCallKind::DirRead,
                    "metadata" => PendingHostCallKind::DirMetadata,
                    "exists" => PendingHostCallKind::DirExists,
                    "read_dir" => PendingHostCallKind::DirReadDir,
                    "file" => PendingHostCallKind::DirFile {
                        capability: capability.clone(),
                        root: root.clone(),
                        path: resolved,
                        writable,
                        max_host_calls,
                    },
                    "subdir" => PendingHostCallKind::DirSubdir {
                        capability: capability.clone(),
                        root: resolved,
                        writable,
                        max_host_calls,
                    },
                    _ => PendingHostCallKind::Unit,
                }
            }
            "write" => {
                let rel = read_str(&self.module, &self.heap, &locals, &args[0])?;
                let resolved = match resolve_dir(rel) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                let contents = read_str(&self.module, &self.heap, &locals, &args[1])?.to_string();
                req_args.insert("path".to_string(), JsonValue::String(resolved));
                req_args.insert("contents".to_string(), JsonValue::String(contents));
                PendingHostCallKind::Unit
            }
            "write_bytes" => {
                let rel = read_str(&self.module, &self.heap, &locals, &args[0])?;
                let resolved = match resolve_dir(rel) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                let rs = resolve_slice(&self.module, &self.heap, &locals, &args[1])?;
                let mut enc = Vec::with_capacity(rs.len());
                for i in 0..rs.len() {
                    let elem = read_slice_elem_at(&self.module, &self.heap, &rs, i)?;
                    match elem {
                        Value::U8(b) => enc.push(JsonValue::Int(b as i64)),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "write_bytes element not u8: {other:?}"
                            )));
                        }
                    }
                }
                req_args.insert("path".to_string(), JsonValue::String(resolved));
                req_args.insert("bytes".to_string(), JsonValue::Array(enc));
                PendingHostCallKind::Unit
            }
            "rename" => {
                let from_rel = read_str(&self.module, &self.heap, &locals, &args[0])?;
                let resolved_from = match resolve_dir(from_rel) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                let to_rel = read_str(&self.module, &self.heap, &locals, &args[1])?;
                let resolved_to = match resolve_dir(to_rel) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                req_args.insert("from".to_string(), JsonValue::String(resolved_from));
                req_args.insert("to".to_string(), JsonValue::String(resolved_to));
                PendingHostCallKind::Unit
            }
            _ => {
                return Err(VmError::InvalidBytecode(format!(
                    "unknown Dir method `{method}`"
                )));
            }
        };

        self.charge_global_host_call(Some(cap_id), &capability)?;
        self.pending_host_call = Some(PendingHostCall {
            dst,
            request: HostCallRequest {
                capability,
                method: host_method.unwrap_or(method).to_string(),
                args: JsonValue::Object(req_args),
                payload: Vec::new(),
            },
            cap_id: Some(cap_id),
            kind,
        });
        Ok(())
    }

    fn exec_file_host_call(
        &mut self,
        dst: Reg,
        receiver: Option<&Value>,
        method: &str,
        host_method: Option<&str>,
        _args: &[Value],
    ) -> Result<(), VmError> {
        let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
        let (capability, root, path) = match self.caps.get(cap_id)? {
            CapEntry::FileCap {
                capability,
                root,
                path,
                ..
            } => (capability.clone(), root.clone(), path.clone()),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected FileCap capability, got {other:?}"
                )));
            }
        };
        let kind = match method {
            "read_to_string" => PendingHostCallKind::FileReadToString,
            "read" => PendingHostCallKind::FileRead,
            _ => {
                return Err(VmError::InvalidBytecode(format!(
                    "unknown FileCap method `{method}`"
                )));
            }
        };
        self.charge_global_host_call(Some(cap_id), &capability)?;
        let mut req_args = BTreeMap::new();
        req_args.insert("root".to_string(), JsonValue::String(root));
        req_args.insert("path".to_string(), JsonValue::String(path));
        self.pending_host_call = Some(PendingHostCall {
            dst,
            request: HostCallRequest {
                capability,
                method: host_method.unwrap_or(method).to_string(),
                args: JsonValue::Object(req_args),
                payload: Vec::new(),
            },
            cap_id: Some(cap_id),
            kind,
        });
        Ok(())
    }

    fn exec_vc_repo_host_call(
        &mut self,
        dst: Reg,
        receiver: Option<&Value>,
        args: &[Value],
    ) -> Result<(), VmError> {
        let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
        let max_host_calls = match self.caps.get(cap_id)? {
            CapEntry::Vc { max_host_calls, .. } => *max_host_calls,
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected Vc capability, got {other:?}"
                )));
            }
        };
        let repo = {
            let locals = ReadonlyLocals {
                frames: &self.frames,
            };
            read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
        };
        self.charge_global_host_call(Some(cap_id), "vc")?;
        let mut req_args = BTreeMap::new();
        req_args.insert("repo".to_string(), JsonValue::String(repo.clone()));
        self.pending_host_call = Some(PendingHostCall {
            dst,
            request: HostCallRequest {
                capability: "vc".to_string(),
                method: "repo".to_string(),
                args: JsonValue::Object(req_args),
                payload: Vec::new(),
            },
            cap_id: Some(cap_id),
            kind: PendingHostCallKind::VcRepo {
                repo,
                max_host_calls,
            },
        });
        Ok(())
    }

    fn exec_vc_at_host_call(
        &mut self,
        dst: Reg,
        receiver: Option<&Value>,
        args: &[Value],
    ) -> Result<(), VmError> {
        let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
        let (repo, writable, max_host_calls) = match self.caps.get(cap_id)? {
            CapEntry::VcRepo {
                repo,
                writable,
                max_host_calls,
                ..
            } => (repo.clone(), *writable, *max_host_calls),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected VcRepo capability, got {other:?}"
                )));
            }
        };
        let rev = {
            let locals = ReadonlyLocals {
                frames: &self.frames,
            };
            read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
        };
        self.charge_global_host_call(Some(cap_id), "vc")?;
        let mut req_args = BTreeMap::new();
        req_args.insert("repo".to_string(), JsonValue::String(repo.clone()));
        req_args.insert("rev".to_string(), JsonValue::String(rev.clone()));
        req_args.insert("writable".to_string(), JsonValue::Bool(writable));
        self.pending_host_call = Some(PendingHostCall {
            dst,
            request: HostCallRequest {
                capability: "vc".to_string(),
                method: "at".to_string(),
                args: JsonValue::Object(req_args),
                payload: Vec::new(),
            },
            cap_id: Some(cap_id),
            kind: PendingHostCallKind::VcAt {
                repo,
                rev,
                writable,
                max_host_calls,
            },
        });
        Ok(())
    }

    fn exec_vc_tree_host_call(
        &mut self,
        dst: Reg,
        receiver: Option<&Value>,
        method: &str,
        args: &[Value],
    ) -> Result<(), VmError> {
        let cap_id = extract_cap_id(&self.module, &self.heap, &self.frames, receiver)?;
        let (repo, rev, root, writable, max_host_calls) = match self.caps.get(cap_id)? {
            CapEntry::VcTree {
                repo,
                rev,
                root,
                writable,
                max_host_calls,
                ..
            } => (
                repo.clone(),
                rev.clone(),
                root.clone(),
                *writable,
                *max_host_calls,
            ),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected VcTree capability, got {other:?}"
                )));
            }
        };

        if matches!(method, "commit" | "submit") && !writable {
            let msg = if method == "commit" {
                "cannot commit using a read-only vc handle"
            } else {
                "cannot submit using a read-only vc handle"
            };
            let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &TineError::PermissionDenied(msg.into()))?;
            return self.write_current_reg(dst, res);
        }

        let mut req_args = BTreeMap::new();
        req_args.insert("repo".to_string(), JsonValue::String(repo.clone()));
        req_args.insert("rev".to_string(), JsonValue::String(rev.clone()));
        req_args.insert("root".to_string(), JsonValue::String(root.clone()));
        req_args.insert("writable".to_string(), JsonValue::Bool(writable));
        let mut req_payload: Vec<u8> = Vec::new();

        let kind = match method {
            "subdir" | "read" | "list" | "stat" | "blame" => {
                let rel = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                };
                let resolved = match tine_std::path::join(&root, &rel) {
                    Ok(r) => r,
                    Err(e) => {
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                        return self.write_current_reg(dst, res);
                    }
                };
                req_args.insert("path".to_string(), JsonValue::String(resolved.clone()));
                match method {
                    "subdir" => PendingHostCallKind::VcSubdir {
                        repo,
                        rev,
                        root: resolved,
                        writable,
                        max_host_calls,
                    },
                    "read" => PendingHostCallKind::VcRead,
                    "list" => PendingHostCallKind::VcList,
                    "stat" => PendingHostCallKind::VcStat,
                    "blame" => PendingHostCallKind::VcBlame,
                    _ => unreachable!(),
                }
            }
            "diff" => {
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let a = read_str(&self.module, &self.heap, &locals, &args[0])?.to_string();
                let b = read_str(&self.module, &self.heap, &locals, &args[1])?.to_string();
                req_args.insert("a".to_string(), JsonValue::String(a));
                req_args.insert("b".to_string(), JsonValue::String(b));
                PendingHostCallKind::VcDiff
            }
            "search" => {
                let regex_str = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                };
                let paths_peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &args[1])?;
                let paths_json = match paths_peeled {
                    Value::Heap(ohid) => match self.heap.get(ohid)? {
                        HeapObj::Option(None) => JsonValue::Null,
                        HeapObj::Option(Some(vec_v)) => {
                            let vec_peeled = peel_val_ref(&self.module, &self.heap, &self.frames, vec_v)?;
                            let Value::Heap(vhid) = vec_peeled else {
                                return Err(VmError::InvalidBytecode(
                                    "expected Vec<String> in VcTree::search paths".into(),
                                ));
                            };
                            let HeapObj::Vec(items) = self.heap.get(vhid)? else {
                                return Err(VmError::InvalidBytecode(
                                    "expected Vec<String> in VcTree::search paths".into(),
                                ));
                            };
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            let mut resolved_ps = Vec::with_capacity(items.len());
                            for item in items {
                                let raw = read_str(&self.module, &self.heap, &locals, item)?;
                                match tine_std::path::join(&root, raw) {
                                    Ok(r) => resolved_ps.push(JsonValue::String(r)),
                                    Err(e) => {
                                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                                        return self.write_current_reg(dst, res);
                                    }
                                }
                            }
                            JsonValue::Array(resolved_ps)
                        }
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected Option<Vec<String>> in VcTree::search, got {other:?}"
                            )));
                        }
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "expected Option in VcTree::search, got {other:?}"
                        )));
                    }
                };
                req_args.insert("regex".to_string(), JsonValue::String(regex_str));
                req_args.insert("paths".to_string(), paths_json);
                PendingHostCallKind::VcSearch
            }
            "log" => {
                let opt_peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &args[0])?;
                let path_json = match opt_peeled {
                    Value::Heap(ohid) => match self.heap.get(ohid)? {
                        HeapObj::Option(None) => JsonValue::Null,
                        HeapObj::Option(Some(sv)) => {
                            let raw = {
                                let locals = ReadonlyLocals {
                                    frames: &self.frames,
                                };
                                read_str(&self.module, &self.heap, &locals, sv)?.to_string()
                            };
                            match tine_std::path::join(&root, &raw) {
                                Ok(r) => JsonValue::String(r),
                                Err(e) => {
                                    let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                                    return self.write_current_reg(dst, res);
                                }
                            }
                        }
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected Option<&str> in VcTree::log, got {other:?}"
                            )));
                        }
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "expected Option in VcTree::log, got {other:?}"
                        )));
                    }
                };
                let limit = as_u64_vm(&args[1], "VcTree::log limit")? as u32;
                req_args.insert("path".to_string(), path_json);
                req_args.insert("limit".to_string(), JsonValue::Int(limit as i64));
                PendingHostCallKind::VcLog
            }
            "findings" | "status" => {
                let change_id = {
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                };
                req_args.insert("change_id".to_string(), JsonValue::String(change_id));
                if method == "findings" {
                    PendingHostCallKind::VcFindings
                } else {
                    PendingHostCallKind::VcStatus
                }
            }
            "commit" => {
                let req_peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &args[0])?;
                let Value::Heap(req_hid) = req_peeled else {
                    return Err(VmError::InvalidBytecode("expected CommitReq".into()));
                };
                let (base_rev, change_id, expected_change_rev, description, edits_hid) = {
                    let HeapObj::CapStruct { fields, .. } = self.heap.get(req_hid)? else {
                        return Err(VmError::InvalidBytecode("expected CommitReq CapStruct".into()));
                    };
                    let locals = ReadonlyLocals {
                        frames: &self.frames,
                    };
                    let base_rev =
                        read_str(&self.module, &self.heap, &locals, &fields["base_rev"])?
                            .to_string();
                    let change_id =
                        read_str(&self.module, &self.heap, &locals, &fields["change_id"])?
                            .to_string();
                    let expected_change_rev = read_str(
                        &self.module,
                        &self.heap,
                        &locals,
                        &fields["expected_change_rev"],
                    )?
                    .to_string();
                    let description =
                        read_str(&self.module, &self.heap, &locals, &fields["description"])?
                            .to_string();
                    let Value::Heap(edits_hid) = fields["edits"] else {
                        return Err(VmError::InvalidBytecode("CommitReq.edits not Vec".into()));
                    };
                    (
                        base_rev,
                        change_id,
                        expected_change_rev,
                        description,
                        edits_hid,
                    )
                };
                let mut edits_json = Vec::new();
                let edit_vals = match self.heap.get(edits_hid)? {
                    HeapObj::Vec(v) => v.clone(),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "CommitReq.edits expected Vec, got {other:?}"
                        )));
                    }
                };
                for ev in &edit_vals {
                    let e_peeled = peel_val_ref(&self.module, &self.heap, &self.frames, ev)?;
                    let Value::Heap(ehid) = e_peeled else {
                        return Err(VmError::InvalidBytecode("expected VcEdit".into()));
                    };
                    let (raw_path, content_val) = {
                        let HeapObj::CapStruct { fields, .. } = self.heap.get(ehid)? else {
                            return Err(VmError::InvalidBytecode("expected VcEdit CapStruct".into()));
                        };
                        let locals = ReadonlyLocals {
                            frames: &self.frames,
                        };
                        let rp = read_str(&self.module, &self.heap, &locals, &fields["path"])?
                            .to_string();
                        (rp, fields["content"].clone())
                    };
                    let resolved = match tine_std::path::join(&root, &raw_path) {
                        Ok(r) => r,
                        Err(e) => {
                            let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &e)?;
                            return self.write_current_reg(dst, res);
                        }
                    };
                    if tine_std::path::is_protected_vc_path(&resolved) {
                        let err = TineError::PermissionDenied(format!(
                            "protected path `{resolved}` cannot be modified via cx.vc"
                        ));
                        let res = alloc_result_err_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), &err)?;
                        return self.write_current_reg(dst, res);
                    }
                    let mut em = BTreeMap::new();
                    em.insert("path".to_string(), JsonValue::String(resolved));
                    let c_peeled = peel_val_ref(&self.module, &self.heap, &self.frames, &content_val)?;
                    match c_peeled {
                        Value::Heap(ohid) => match self.heap.get(ohid)? {
                            HeapObj::Option(None) => {
                                em.insert("content".to_string(), JsonValue::Null);
                            }
                            HeapObj::Option(Some(bv)) => {
                                let b_peeled =
                                    peel_val_ref(&self.module, &self.heap, &self.frames, bv)?;
                                let Value::Heap(bvhid) = b_peeled else {
                                    return Err(VmError::InvalidBytecode(
                                        "VcEdit.content expected Vec<u8>".into(),
                                    ));
                                };
                                let HeapObj::Vec(bytes) = self.heap.get(bvhid)? else {
                                    return Err(VmError::InvalidBytecode(
                                        "VcEdit.content expected Vec<u8>".into(),
                                    ));
                                };
                                if self.binary_vc_payload {
                                    let offset = req_payload.len();
                                    let len = bytes.len();
                                    req_payload.reserve(len);
                                    for b in bytes {
                                        let Value::U8(u) = b else {
                                            return Err(VmError::InvalidBytecode(format!(
                                                "expected u8 in VcEdit.content, got {b:?}"
                                            )));
                                        };
                                        req_payload.push(*u);
                                    }
                                    em.insert(
                                        "content_offset".to_string(),
                                        JsonValue::Int(offset as i64),
                                    );
                                    em.insert(
                                        "content_len".to_string(),
                                        JsonValue::Int(len as i64),
                                    );
                                } else {
                                    let mut arr = Vec::with_capacity(bytes.len());
                                    for b in bytes {
                                        let byte = match b {
                                            Value::U8(u) => *u as i64,
                                            other => {
                                                return Err(VmError::InvalidBytecode(format!(
                                                    "expected u8 in VcEdit.content, got {other:?}"
                                                )));
                                            }
                                        };
                                        arr.push(JsonValue::Int(byte));
                                    }
                                    em.insert("content".to_string(), JsonValue::Array(arr));
                                }
                            }
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected Option in VcEdit.content, got {other:?}"
                                )));
                            }
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected Option in VcEdit.content, got {other:?}"
                            )));
                        }
                    }
                    edits_json.push(JsonValue::Object(em));
                }
                req_args.insert("base_rev".to_string(), JsonValue::String(base_rev));
                req_args.insert("change_id".to_string(), JsonValue::String(change_id));
                req_args.insert(
                    "expected_change_rev".to_string(),
                    JsonValue::String(expected_change_rev),
                );
                req_args.insert("edits".to_string(), JsonValue::Array(edits_json));
                req_args.insert("description".to_string(), JsonValue::String(description));
                PendingHostCallKind::VcCommit
            }
            "check" => {
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let change_id =
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string();
                let affected = peel_val_ref(&self.module, &self.heap, &self.frames, &args[1])?
                    .as_bool()
                    .unwrap_or(false);
                req_args.insert("change_id".to_string(), JsonValue::String(change_id));
                req_args.insert("affected".to_string(), JsonValue::Bool(affected));
                PendingHostCallKind::VcCheck
            }
            "submit" => {
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let change_id =
                    read_str(&self.module, &self.heap, &locals, &args[0])?.to_string();
                let expected_rev =
                    read_str(&self.module, &self.heap, &locals, &args[1])?.to_string();
                let stack = peel_val_ref(&self.module, &self.heap, &self.frames, &args[2])?
                    .as_bool()
                    .unwrap_or(false);
                req_args.insert("change_id".to_string(), JsonValue::String(change_id));
                req_args.insert("expected_rev".to_string(), JsonValue::String(expected_rev));
                req_args.insert("stack".to_string(), JsonValue::Bool(stack));
                PendingHostCallKind::VcSubmit
            }
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "unsupported VcTree method `{other}`"
                )));
            }
        };

        self.charge_global_host_call(Some(cap_id), "vc")?;
        self.pending_host_call = Some(PendingHostCall {
            dst,
            request: HostCallRequest {
                capability: "vc".to_string(),
                method: method.to_string(),
                args: JsonValue::Object(req_args),
                payload: req_payload,
            },
            cap_id: Some(cap_id),
            kind,
        });
        Ok(())
    }

    fn exec_sync_cap_method(
        &mut self,
        receiver: Option<&Value>,
        cap_type: &str,
        method: &str,
        args: &[Value],
    ) -> Result<Value, VmError> {
        let recv = receiver.ok_or_else(|| {
            VmError::InvalidBytecode(format!("sync CapCall `{cap_type}::{method}` missing receiver"))
        })?;
        match cap_type {
            "Dir" => {
                let cid = extract_cap_id(&self.module, &self.heap, &self.frames, Some(recv))?;
                let (capability, root, writable, max_host_calls, host_calls_used) =
                    match self.caps.get(cid)? {
                        CapEntry::Dir {
                            capability,
                            root,
                            writable,
                            max_host_calls,
                            host_calls_used,
                        } => (
                            capability.clone(),
                            root.clone(),
                            *writable,
                            *max_host_calls,
                            *host_calls_used,
                        ),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected Dir, got {other:?}"
                            )));
                        }
                    };
                match method {
                    "is_writable" => Ok(Value::Bool(writable)),
                    "root" => {
                        let shid = self.alloc_str(root)?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "read_only" => {
                        let new_cid = self.caps.alloc(CapEntry::Dir {
                            capability,
                            root,
                            writable: false,
                            max_host_calls,
                            host_calls_used,
                        });
                        Ok(Value::Cap(new_cid))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown sync Dir method `{method}`"
                    ))),
                }
            }
            "FileCap" => {
                let cid = extract_cap_id(&self.module, &self.heap, &self.frames, Some(recv))?;
                let (capability, root, path, writable, max_host_calls, host_calls_used) =
                    match self.caps.get(cid)? {
                        CapEntry::FileCap {
                            capability,
                            root,
                            path,
                            writable,
                            max_host_calls,
                            host_calls_used,
                        } => (
                            capability.clone(),
                            root.clone(),
                            path.clone(),
                            *writable,
                            *max_host_calls,
                            *host_calls_used,
                        ),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected FileCap, got {other:?}"
                            )));
                        }
                    };
                match method {
                    "is_writable" => Ok(Value::Bool(writable)),
                    "path" => {
                        let shid = self.alloc_str(path)?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "read_only" => {
                        let new_cid = self.caps.alloc(CapEntry::FileCap {
                            capability,
                            root,
                            path,
                            writable: false,
                            max_host_calls,
                            host_calls_used,
                        });
                        Ok(Value::Cap(new_cid))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown sync FileCap method `{method}`"
                    ))),
                }
            }
            "AgentHandle" => {
                let cid = extract_cap_id(&self.module, &self.heap, &self.frames, Some(recv))?;
                let CapEntry::AgentHandle { id } = self.caps.get(cid)? else {
                    return Err(VmError::InvalidBytecode("expected AgentHandle".into()));
                };
                match method {
                    "id" => {
                        let shid = self.alloc_str(id.clone())?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown AgentHandle method `{method}`"
                    ))),
                }
            }
            "VcRepo" => {
                let cid = extract_cap_id(&self.module, &self.heap, &self.frames, Some(recv))?;
                let (repo, writable, max_host_calls, host_calls_used) =
                    match self.caps.get(cid)? {
                        CapEntry::VcRepo {
                            repo,
                            writable,
                            max_host_calls,
                            host_calls_used,
                        } => (
                            repo.clone(),
                            *writable,
                            *max_host_calls,
                            *host_calls_used,
                        ),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected VcRepo, got {other:?}"
                            )));
                        }
                    };
                match method {
                    "repo" => {
                        let shid = self.alloc_str(repo)?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "is_writable" => Ok(Value::Bool(writable)),
                    "read_only" => {
                        let new_cid = self.caps.alloc(CapEntry::VcRepo {
                            repo,
                            writable: false,
                            max_host_calls,
                            host_calls_used,
                        });
                        Ok(Value::Cap(new_cid))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown sync VcRepo method `{method}`"
                    ))),
                }
            }
            "VcTree" => {
                let cid = extract_cap_id(&self.module, &self.heap, &self.frames, Some(recv))?;
                let (repo, rev, root, writable, max_host_calls, host_calls_used) =
                    match self.caps.get(cid)? {
                        CapEntry::VcTree {
                            repo,
                            rev,
                            root,
                            writable,
                            max_host_calls,
                            host_calls_used,
                        } => (
                            repo.clone(),
                            rev.clone(),
                            root.clone(),
                            *writable,
                            *max_host_calls,
                            *host_calls_used,
                        ),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected VcTree, got {other:?}"
                            )));
                        }
                    };
                match method {
                    "repo" => {
                        let shid = self.alloc_str(repo)?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "rev" => {
                        let shid = self.alloc_str(rev)?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "root" => {
                        let shid = self.alloc_str(root)?;
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "is_writable" => Ok(Value::Bool(writable)),
                    "read_only" => {
                        let new_cid = self.caps.alloc(CapEntry::VcTree {
                            repo,
                            rev,
                            root,
                            writable: false,
                            max_host_calls,
                            host_calls_used,
                        });
                        Ok(Value::Cap(new_cid))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown sync VcTree method `{method}`"
                    ))),
                }
            }
            "Task" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(thid) = peeled else {
                    return Err(VmError::InvalidBytecode("Task method on non-heap".into()));
                };
                match method {
                    "budget_microusd" => {
                        let b = as_u64_vm(&args[0], "Task::budget_microusd")?;
                        let ohid = self.alloc_obj(HeapObj::Option(Some(Value::U64(b))))?;
                        match self.heap.get_mut(thid)? {
                            HeapObj::CapStruct { fields, .. } => {
                                fields.insert("budget_microusd".to_string(), Value::Heap(ohid));
                            }
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected Task CapStruct, got {other:?}"
                                )));
                            }
                        }
                        Ok(Value::Heap(thid))
                    }
                    "grant" => {
                        let g = value_to_grant(&self.heap, &self.caps, &args[0])?;
                        let ghid = self.alloc_obj(HeapObj::Grant(g))?;
                        let grants_hid = match self.heap.get(thid)? {
                            HeapObj::CapStruct { fields, .. } => match fields.get("grants") {
                                Some(Value::Heap(vh)) => *vh,
                                _ => {
                                    return Err(VmError::InvalidBytecode(
                                        "Task missing grants Vec".into(),
                                    ));
                                }
                            },
                            _ => return Err(VmError::InvalidBytecode("expected Task".into())),
                        };
                        self.heap.ensure_growth(grants_hid, SLOT_BYTES)?;
                        match self.heap.get_mut(grants_hid)? {
                            HeapObj::Vec(v) => v.push(Value::Heap(ghid)),
                            _ => return Err(VmError::InvalidBytecode("Task grants not Vec".into())),
                        }
                        self.heap.sync_slot_cost(grants_hid)?;
                        Ok(Value::Heap(thid))
                    }
                    "profile" => {
                        let prof = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                        };
                        let shid = self.alloc_str(prof)?;
                        let ohid = self.alloc_obj(HeapObj::Option(Some(Value::Heap(shid))))?;
                        match self.heap.get_mut(thid)? {
                            HeapObj::CapStruct { fields, .. } => {
                                fields.insert("profile".to_string(), Value::Heap(ohid));
                            }
                            _ => return Err(VmError::InvalidBytecode("expected Task".into())),
                        }
                        Ok(Value::Heap(thid))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown Task method `{method}`"
                    ))),
                }
            }
            "Report" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(rhid) = peeled else {
                    return Err(VmError::InvalidBytecode("Report method on non-heap".into()));
                };
                match method {
                    "found" | "ok" => self.read_cap_struct_field(rhid, method),
                    "summary" | "text" | "status" => {
                        let v = self.read_cap_struct_field(rhid, method)?;
                        let Value::Heap(shid) = v else {
                            return Err(VmError::InvalidBytecode("Report str field not heap".into()));
                        };
                        Ok(Value::Ref(Place::heap(shid, false)))
                    }
                    "data" => {
                        let v = self.read_cap_struct_field(rhid, "data")?;
                        match v {
                            Value::Heap(dhid) => Ok(Value::Ref(Place::heap(dhid, false))),
                            Value::Ref(p) => Ok(Value::Ref(p)),
                            _ => Ok(Value::Ref(Place {
                                root: PlaceRoot::StaticJsonNull,
                                proj: Vec::new(),
                                is_mut: false,
                            })),
                        }
                    }
                    "to_json_value" => {
                        let fields = match self.heap.get(rhid)? {
                            HeapObj::CapStruct { fields, .. } => fields.clone(),
                            _ => return Err(VmError::InvalidBytecode("expected Report".into())),
                        };
                        let mut map = BTreeMap::new();
                        for key in ["found", "summary", "text", "status", "ok", "data"] {
                            let val = fields.get(key).cloned().unwrap_or(Value::Unit);
                            let jval = match key {
                                "found" | "ok" => {
                                    let bhid = self.alloc_obj(HeapObj::Json(JsonRepr::Bool(
                                        val.as_bool().unwrap_or(false),
                                    )))?;
                                    Value::Heap(bhid)
                                }
                                "summary" | "text" | "status" => {
                                    let Value::Heap(sh) = val else {
                                        return Err(VmError::InvalidBytecode(
                                            "Report field not string".into(),
                                        ));
                                    };
                                    Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::String(sh)))?)
                                }
                                "data" => match val {
                                    Value::Heap(_) => val,
                                    _ => Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Null))?),
                                },
                                _ => unreachable!(),
                            };
                            let khid = self.alloc_str(key.to_string())?;
                            map.insert(ValueKey::String(key.to_string()), (Value::Heap(khid), jval));
                        }
                        let mhid = self.alloc_obj(HeapObj::BTreeMap(map))?;
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Json(JsonRepr::Object(mhid)))?))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown Report method `{method}`"
                    ))),
                }
            }
            "JudgeAnswer" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(ahid) = peeled else {
                    return Err(VmError::InvalidBytecode("JudgeAnswer method on non-heap".into()));
                };
                let ans = self.read_cap_struct_field(ahid, "answer")?;
                let Value::Heap(jhid) = ans else {
                    return Err(VmError::InvalidBytecode("JudgeAnswer.answer not Json".into()));
                };
                match method {
                    "as_str" => {
                        let opt = match self.heap.get(jhid)? {
                            HeapObj::Json(JsonRepr::String(sh)) => {
                                Some(Value::Ref(Place::heap(*sh, false)))
                            }
                            _ => None,
                        };
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Option(opt))?))
                    }
                    "as_bool" => {
                        let opt = match self.heap.get(jhid)? {
                            HeapObj::Json(JsonRepr::Bool(b)) => Some(Value::Bool(*b)),
                            _ => None,
                        };
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Option(opt))?))
                    }
                    "as_f64" => {
                        let opt = match self.heap.get(jhid)? {
                            HeapObj::Json(JsonRepr::Int(i)) => Some(Value::F64(*i as f64)),
                            HeapObj::Json(JsonRepr::Float(f)) => Some(Value::F64(*f)),
                            _ => None,
                        };
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Option(opt))?))
                    }
                    "as_i64" => {
                        let opt = match self.heap.get(jhid)? {
                            HeapObj::Json(JsonRepr::Int(i)) => Some(Value::I64(*i)),
                            HeapObj::Json(JsonRepr::Float(f)) => {
                                let f = *f;
                                if f.is_finite()
                                    && f.fract() == 0.0
                                    && f >= (i64::MIN as f64)
                                    && f < 9_223_372_036_854_775_808.0
                                {
                                    Some(Value::I64(f as i64))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Option(opt))?))
                    }
                    "is_yes" => Ok(Value::Bool(self.is_judge_answer_yes(ahid)?)),
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown JudgeAnswer method `{method}`"
                    ))),
                }
            }
            "JudgeResponse" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(rhid) = peeled else {
                    return Err(VmError::InvalidBytecode("JudgeResponse method on non-heap".into()));
                };
                let map_hid = match self.heap.get(rhid)? {
                    HeapObj::CapStruct { fields, .. } => match fields.get("answers") {
                        Some(Value::Heap(h)) => *h,
                        _ => return Err(VmError::InvalidBytecode("JudgeResponse missing answers".into())),
                    },
                    _ => return Err(VmError::InvalidBytecode("expected JudgeResponse".into())),
                };
                match method {
                    "len" => {
                        let len = match self.heap.get(map_hid)? {
                            HeapObj::BTreeMap(m) => m.len() as u64,
                            _ => return Err(VmError::InvalidBytecode("JudgeResponse.answers not BTreeMap".into())),
                        };
                        Ok(Value::Usize(len))
                    }
                    "is_empty" => {
                        let empty = match self.heap.get(map_hid)? {
                            HeapObj::BTreeMap(m) => m.is_empty(),
                            _ => return Err(VmError::InvalidBytecode("JudgeResponse.answers not BTreeMap".into())),
                        };
                        Ok(Value::Bool(empty))
                    }
                    "get" => {
                        let key = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                        };
                        let vk = ValueKey::String(key);
                        let found = match self.heap.get(map_hid)? {
                            HeapObj::BTreeMap(m) => m.contains_key(&vk),
                            _ => return Err(VmError::InvalidBytecode("JudgeResponse.answers not BTreeMap".into())),
                        };
                        let opt = if found {
                            Some(Value::Ref(Place {
                                root: PlaceRoot::Heap(map_hid),
                                proj: vec![Projection::MapKey(vk)],
                                is_mut: false,
                            }))
                        } else {
                            None
                        };
                        Ok(Value::Heap(self.alloc_obj(HeapObj::Option(opt))?))
                    }
                    "all_yes" | "any_yes" => {
                        let entries: Vec<Value> = match self.heap.get(map_hid)? {
                            HeapObj::BTreeMap(m) => m.values().map(|(_, v)| v.clone()).collect(),
                            _ => return Err(VmError::InvalidBytecode("JudgeResponse.answers not BTreeMap".into())),
                        };
                        let mut yes_flags = Vec::with_capacity(entries.len());
                        for val in entries {
                            let Value::Heap(ahid) = val else {
                                return Err(VmError::InvalidBytecode("JudgeAnswer not heap".into()));
                            };
                            yes_flags.push(self.is_judge_answer_yes(ahid)?);
                        }
                        let res = if method == "all_yes" {
                            !yes_flags.is_empty() && yes_flags.into_iter().all(|b| b)
                        } else {
                            yes_flags.into_iter().any(|b| b)
                        };
                        Ok(Value::Bool(res))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown JudgeResponse method `{method}`"
                    ))),
                }
            }
            "CommandCheckResult" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(chid) = peeled else {
                    return Err(VmError::InvalidBytecode(
                        "CommandCheckResult method on non-heap".into(),
                    ));
                };
                match method {
                    "is_allowed" => self.read_cap_struct_field(chid, "allowed"),
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown CommandCheckResult method `{method}`"
                    ))),
                }
            }
            "ExecOpts" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(ehid) = peeled else {
                    return Err(VmError::InvalidBytecode("ExecOpts method on non-heap".into()));
                };
                match method {
                    "cwd" => {
                        let cwd = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            read_str(&self.module, &self.heap, &locals, &args[0])?.to_string()
                        };
                        let shid = self.alloc_str(cwd)?;
                        let ohid = self.alloc_obj(HeapObj::Option(Some(Value::Heap(shid))))?;
                        match self.heap.get_mut(ehid)? {
                            HeapObj::CapStruct { fields, .. } => {
                                fields.insert("cwd".to_string(), Value::Heap(ohid));
                            }
                            _ => return Err(VmError::InvalidBytecode("expected ExecOpts".into())),
                        }
                        Ok(Value::Heap(ehid))
                    }
                    "timeout_ms" => {
                        let ms = as_u64_vm(&args[0], "ExecOpts::timeout_ms")?;
                        let ohid = self.alloc_obj(HeapObj::Option(Some(Value::U64(ms))))?;
                        match self.heap.get_mut(ehid)? {
                            HeapObj::CapStruct { fields, .. } => {
                                fields.insert("timeout_ms".to_string(), Value::Heap(ohid));
                            }
                            _ => return Err(VmError::InvalidBytecode("expected ExecOpts".into())),
                        }
                        Ok(Value::Heap(ehid))
                    }
                    "env" => {
                        let (k, v) = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            let k = read_str(&self.module, &self.heap, &locals, &args[0])?.to_string();
                            let v = read_str(&self.module, &self.heap, &locals, &args[1])?.to_string();
                            (k, v)
                        };
                        let existing_opt = self.read_cap_struct_field(ehid, "env")?;
                        let existing_map_hid = match existing_opt {
                            Value::Heap(ohid) => match self.heap.get(ohid)? {
                                HeapObj::Option(Some(Value::Heap(mhid))) => Some(*mhid),
                                HeapObj::Option(None) => None,
                                _ => return Err(VmError::InvalidBytecode("ExecOpts.env invalid Option".into())),
                            },
                            _ => return Err(VmError::InvalidBytecode("ExecOpts.env not heap".into())),
                        };
                        let khid = self.alloc_str(k.clone())?;
                        let vhid = self.alloc_str(v)?;
                        let vk = ValueKey::String(k);
                        if let Some(mhid) = existing_map_hid {
                            self.heap.ensure_growth(mhid, MAP_ENTRY_BYTES)?;
                            match self.heap.get_mut(mhid)? {
                                HeapObj::BTreeMap(m) => {
                                    m.insert(vk, (Value::Heap(khid), Value::Heap(vhid)));
                                }
                                _ => return Err(VmError::InvalidBytecode("ExecOpts.env not BTreeMap".into())),
                            }
                            self.heap.sync_slot_cost(mhid)?;
                        } else {
                            let mut map = BTreeMap::new();
                            map.insert(vk, (Value::Heap(khid), Value::Heap(vhid)));
                            let mhid = self.alloc_obj(HeapObj::BTreeMap(map))?;
                            let ohid = self.alloc_obj(HeapObj::Option(Some(Value::Heap(mhid))))?;
                            match self.heap.get_mut(ehid)? {
                                HeapObj::CapStruct { fields, .. } => {
                                    fields.insert("env".to_string(), Value::Heap(ohid));
                                }
                                _ => return Err(VmError::InvalidBytecode("expected ExecOpts".into())),
                            }
                        }
                        Ok(Value::Heap(ehid))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown ExecOpts method `{method}`"
                    ))),
                }
            }
            "ExecResult" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(ehid) = peeled else {
                    return Err(VmError::InvalidBytecode(
                        "ExecResult method on non-heap".into(),
                    ));
                };
                match method {
                    "success" => {
                        let code = self.read_cap_struct_field(ehid, "status")?;
                        Ok(Value::Bool(matches!(code, Value::I32(0))))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown ExecResult method `{method}`"
                    ))),
                }
            }
            "TranscriptProposeResult" => {
                let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
                let Value::Heap(phid) = peeled else {
                    return Err(VmError::InvalidBytecode(
                        "TranscriptProposeResult method on non-heap".into(),
                    ));
                };
                match method {
                    "is_adopted" => {
                        let st = self.read_cap_struct_field(phid, "status")?;
                        let Value::Heap(shid) = st else {
                            return Err(VmError::InvalidBytecode(
                                "TranscriptProposeResult.status not string".into(),
                            ));
                        };
                        let adopted = matches!(self.heap.get(shid)?, HeapObj::String(s) if s == "adopted");
                        Ok(Value::Bool(adopted))
                    }
                    _ => Err(VmError::InvalidBytecode(format!(
                        "unknown TranscriptProposeResult method `{method}`"
                    ))),
                }
            }
            _ => Err(VmError::InvalidBytecode(format!(
                "unknown sync CapCall `{cap_type}::{method}`"
            ))),
        }
    }

    // ── Non-Recursive Active Formatter Pipeline ───────────────────────────────

    fn alloc_std_json(&mut self, val: &JsonValue) -> Result<Value, VmError> {
        let mut wrapped = GcHeapMut::uncollected(&mut self.heap);
        crate::json_conv::std_json_to_heap(&mut wrapped, val, 0)
    }

    fn alloc_std_json_map(&mut self, map: &BTreeMap<String, JsonValue>) -> Result<HeapId, VmError> {
        let mut out = BTreeMap::new();
        for (k, v) in map {
            let khid = self.heap.alloc_string(k.clone())?;
            let jval = self.alloc_std_json(v)?;
            out.insert(ValueKey::String(k.clone()), (Value::Heap(khid), jval));
        }
        self.heap.alloc(HeapObj::BTreeMap(out))
    }

    fn is_judge_answer_yes(&self, ahid: HeapId) -> Result<bool, VmError> {
        let ans = self.read_cap_struct_field(ahid, "answer")?;
        let Value::Heap(jhid) = ans else {
            return Ok(false);
        };
        match self.heap.get(jhid)? {
            HeapObj::Json(JsonRepr::Bool(true)) => Ok(true),
            HeapObj::Json(JsonRepr::String(sh)) => match self.heap.get(*sh)? {
                HeapObj::String(s) => Ok(s == "yes"),
                _ => Ok(false),
            },
            _ => Ok(false),
        }
    }

    fn drive_active_fmt(&mut self) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        let mut state = self.frames[top_idx].active_fmt.take().ok_or_else(|| {
            VmError::InvalidBytecode("drive_active_fmt called without active_fmt".into())
        })?;
        let res = self.drive_active_fmt_inner(top_idx, &mut state);
        match res {
            Ok(true) => Ok(()),
            Ok(false) => {
                if self.frames[top_idx].active_fmt.is_none() {
                    self.frames[top_idx].active_fmt = Some(state);
                }
                Ok(())
            }
            Err(err) => {
                if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory))
                    && self.frames.len().saturating_sub(1) == top_idx
                    && self.frames[top_idx].active_fmt.is_none()
                {
                    self.frames[top_idx].active_fmt = Some(state);
                }
                Err(err)
            }
        }
    }

    fn drive_active_fmt_inner(
        &mut self,
        top_idx: usize,
        state: &mut FormatEvalState,
    ) -> Result<bool, VmError> {
        let fn_idx = self.frames[top_idx].fn_idx;
        loop {
            if state.stack.is_empty() {
                let fuel_cp = self.checkpoint_fuel(top_idx, fn_idx);
                let saved_gc = self.gc.gc_cycles;
                let final_len = state.last_str.as_deref().map_or(0, str::len);
                match &state.finish {
                    FormatFinishTarget::WriteStringReg { dst } => {
                        let dst = *dst;
                        self.charge_fuel(5 + (final_len as u64) / 16)?;
                        let needed = BASE_OBJ_BYTES.saturating_add(final_len as u64);
                        if let Err(err) =
                            self.ensure_memory_for_with(needed, crate::gc::GcExtraRoots::Fmt(state))
                        {
                            if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory))
                                && self.gc.gc_cycles == saved_gc
                            {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        if let Err(err) = self.heap.precheck_bytes(needed) {
                            if self.gc.gc_cycles == saved_gc {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        let final_str = state.last_str.take().unwrap_or_default();
                        let shid = self.alloc_str(final_str)?;
                        self.write_current_reg(dst, Value::Heap(shid))?;
                        return Ok(true);
                    }
                    FormatFinishTarget::WriteBuilderRef { ret_ref, dst } => {
                        self.charge_fuel(1)?;
                        let dst = *dst;
                        let ret_ref = ret_ref.clone();
                        self.write_current_reg(dst, ret_ref)?;
                        return Ok(true);
                    }
                    FormatFinishTarget::DebugStructField {
                        builder_hid,
                        field_name,
                        ret_ref,
                        dst,
                    } => {
                        let builder_hid = *builder_hid;
                        let dst = *dst;
                        let ret_ref = ret_ref.clone();
                        self.charge_fuel(4 + (final_len as u64) / 16)?;
                        let add = (field_name.len() + final_len + 32) as u64;
                        if let Err(err) = self.heap.ensure_growth(builder_hid, add) {
                            if self.gc.gc_cycles == saved_gc {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        let field_name = field_name.clone();
                        let final_str = state.last_str.take().unwrap_or_default();
                        match self.heap.get_mut(builder_hid)? {
                            HeapObj::DebugBuilder(st) => {
                                st.entries.push((Some(field_name), final_str));
                            }
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected DebugBuilder, got {other:?}"
                                )));
                            }
                        }
                        self.heap.sync_slot_cost(builder_hid)?;
                        self.write_current_reg(dst, ret_ref)?;
                        return Ok(true);
                    }
                    FormatFinishTarget::DebugTupleField {
                        builder_hid,
                        ret_ref,
                        dst,
                    }
                    | FormatFinishTarget::DebugListOrSetEntry {
                        builder_hid,
                        ret_ref,
                        dst,
                    } => {
                        let builder_hid = *builder_hid;
                        let dst = *dst;
                        let ret_ref = ret_ref.clone();
                        self.charge_fuel(4 + (final_len as u64) / 16)?;
                        if let Err(err) = self
                            .heap
                            .ensure_growth(builder_hid, (final_len + 32) as u64)
                        {
                            if self.gc.gc_cycles == saved_gc {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        let final_str = state.last_str.take().unwrap_or_default();
                        match self.heap.get_mut(builder_hid)? {
                            HeapObj::DebugBuilder(st) => st.entries.push((None, final_str)),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected DebugBuilder, got {other:?}"
                                )));
                            }
                        }
                        self.heap.sync_slot_cost(builder_hid)?;
                        self.write_current_reg(dst, ret_ref)?;
                        return Ok(true);
                    }
                    FormatFinishTarget::DebugMapKey {
                        builder_hid,
                        ret_ref,
                        dst,
                    } => {
                        let builder_hid = *builder_hid;
                        let dst = *dst;
                        let ret_ref = ret_ref.clone();
                        self.charge_fuel(4 + (final_len as u64) / 16)?;
                        if let Err(err) = self
                            .heap
                            .ensure_growth(builder_hid, (final_len + 16) as u64)
                        {
                            if self.gc.gc_cycles == saved_gc {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        let final_str = state.last_str.take().unwrap_or_default();
                        match self.heap.get_mut(builder_hid)? {
                            HeapObj::DebugBuilder(st) => st.pending_key = Some(final_str),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected DebugBuilder, got {other:?}"
                                )));
                            }
                        }
                        self.heap.sync_slot_cost(builder_hid)?;
                        self.write_current_reg(dst, ret_ref)?;
                        return Ok(true);
                    }
                    FormatFinishTarget::DebugMapValue {
                        builder_hid,
                        ret_ref,
                        dst,
                    } => {
                        let builder_hid = *builder_hid;
                        let dst = *dst;
                        let ret_ref = ret_ref.clone();
                        self.charge_fuel(4 + (final_len as u64) / 16)?;
                        if let Err(err) = self
                            .heap
                            .ensure_growth(builder_hid, (final_len + 32) as u64)
                        {
                            if self.gc.gc_cycles == saved_gc {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        let final_str = state.last_str.take().unwrap_or_default();
                        match self.heap.get_mut(builder_hid)? {
                            HeapObj::DebugBuilder(st) => {
                                let k = st.pending_key.take();
                                st.entries.push((k, final_str));
                            }
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected DebugBuilder, got {other:?}"
                                )));
                            }
                        }
                        self.heap.sync_slot_cost(builder_hid)?;
                        self.write_current_reg(dst, ret_ref)?;
                        return Ok(true);
                    }
                    FormatFinishTarget::DebugMapEntry {
                        builder_hid,
                        key_str: None,
                        val_v,
                        alternate,
                        ret_ref,
                        dst,
                    } => {
                        self.charge_fuel(1)?;
                        let spec = fmt_debug_spec(*alternate);
                        let val_v_clone = val_v.clone();
                        let final_str = state.last_str.take().unwrap_or_default();
                        state.finish = FormatFinishTarget::DebugMapEntry {
                            builder_hid: *builder_hid,
                            key_str: Some(final_str),
                            val_v: val_v_clone.clone(),
                            alternate: *alternate,
                            ret_ref: ret_ref.clone(),
                            dst: *dst,
                        };
                        state.stack.push(FmtFrame::Value {
                            val: val_v_clone,
                            spec,
                            apply_outer_pad: true,
                            phase: FmtValuePhase::Start,
                        });
                        continue;
                    }
                    FormatFinishTarget::DebugMapEntry {
                        builder_hid,
                        key_str: Some(k),
                        ret_ref,
                        dst,
                        ..
                    } => {
                        let builder_hid = *builder_hid;
                        let dst = *dst;
                        let ret_ref = ret_ref.clone();
                        let k_len = k.len();
                        self.charge_fuel(4 + ((k_len + final_len) as u64) / 16)?;
                        if let Err(err) = self
                            .heap
                            .ensure_growth(builder_hid, (k_len + final_len + 32) as u64)
                        {
                            if self.gc.gc_cycles == saved_gc {
                                self.rollback_fuel(top_idx, fn_idx, fuel_cp);
                            }
                            return Err(err);
                        }
                        let k = match &mut state.finish {
                            FormatFinishTarget::DebugMapEntry { key_str, .. } => {
                                key_str.take().unwrap_or_default()
                            }
                            _ => unreachable!(),
                        };
                        let final_str = state.last_str.take().unwrap_or_default();
                        match self.heap.get_mut(builder_hid)? {
                            HeapObj::DebugBuilder(st) => st.entries.push((Some(k), final_str)),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected DebugBuilder, got {other:?}"
                                )));
                            }
                        }
                        self.heap.sync_slot_cost(builder_hid)?;
                        self.write_current_reg(dst, ret_ref)?;
                        return Ok(true);
                    }
                }
            }
            self.charge_fuel(1)?;

            let frame_idx = state.stack.len() - 1;
            enum StepAction {
                Continue,
                InvokeUserFmt {
                    fn_idx: FnIdx,
                    target_hid: HeapId,
                    fmt_st: crate::heap::FmtState,
                },
                PullIter {
                    iter_hid: HeapId,
                },
            }
            let action = match &mut state.stack[frame_idx] {
                FmtFrame::Template {
                    segments,
                    args,
                    seg_idx,
                    waiting_child,
                    buf,
                } => {
                    if *waiting_child {
                        buf.push_str(&state.last_str.take().unwrap_or_default());
                        *waiting_child = false;
                        *seg_idx += 1;
                        StepAction::Continue
                    } else if *seg_idx >= segments.len() {
                        let out = std::mem::take(buf);
                        state.stack.pop();
                        state.last_str = Some(out);
                        StepAction::Continue
                    } else {
                        match segments[*seg_idx].clone() {
                            FormatSegment::Literal(lit) => {
                                buf.push_str(&lit);
                                *seg_idx += 1;
                                StepAction::Continue
                            }
                            FormatSegment::Placeholder { arg_index, spec } => {
                                let (val, _) = args[arg_index].clone();
                                let is_display = matches!(spec.mode, FormatMode::Display);
                                let needs = {
                                    let locals = ReadonlyLocals {
                                        frames: &self.frames,
                                    };
                                    value_needs_vm_format(
                                        &self.module,
                                        &self.heap,
                                        &locals,
                                        &val,
                                        is_display,
                                        0,
                                    )?
                                };
                                if needs {
                                    *waiting_child = true;
                                    state.stack.push(FmtFrame::Value {
                                        val,
                                        spec,
                                        apply_outer_pad: true,
                                        phase: FmtValuePhase::Start,
                                    });
                                    StepAction::Continue
                                } else {
                                    let locals = ReadonlyLocals {
                                        frames: &self.frames,
                                    };
                                    let s = format_value_with_spec(
                                        &self.module,
                                        &self.heap,
                                        &locals,
                                        &val,
                                        &spec,
                                    )?;
                                    buf.push_str(&s);
                                    *seg_idx += 1;
                                    StepAction::Continue
                                }
                            }
                        }
                    }
                }
                FmtFrame::Value {
                    val,
                    spec,
                    apply_outer_pad,
                    phase,
                } => match *phase {
                    FmtValuePhase::WaitUserFmt { fmt_hid } => {
                        let ret_val = state.pending_user_ret.take().ok_or_else(|| {
                            VmError::InvalidBytecode("WaitUserFmt missing return value".into())
                        })?;
                        let is_err = matches!(
                            peel_val_ref(&self.module, &self.heap, &self.frames, &ret_val)?,
                            Value::Heap(rhid) if matches!(self.heap.get(rhid)?, HeapObj::Result(Err(_)))
                        );
                        if is_err {
                            return Err(VmError::Panic(VmPanic {
                                message: "a formatting trait implementation returned an error when the underlying stream did not: Error"
                                    .to_string(),
                                fn_idx: Some(self.frames[top_idx].fn_idx),
                                pc: Some(self.frames[top_idx].pc as u32),
                            }));
                        }
                        let out = match self.heap.get(fmt_hid)? {
                            HeapObj::Formatter(fs) => fs.buf.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected Formatter, got {other:?}"
                                )));
                            }
                        };
                        state.stack.pop();
                        state.last_str = Some(out);
                        StepAction::Continue
                    }
                    FmtValuePhase::WaitChild => {
                        let mut s = state.last_str.take().unwrap_or_default();
                        if *apply_outer_pad {
                            s = apply_spec_alignment_if_needed(&s, spec);
                        }
                        state.stack.pop();
                        state.last_str = Some(s);
                        StepAction::Continue
                    }
                    FmtValuePhase::Start => {
                        let is_display = matches!(spec.mode, FormatMode::Display);
                        let needs = {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            value_needs_vm_format(
                                &self.module,
                                &self.heap,
                                &locals,
                                val,
                                is_display,
                                0,
                            )?
                        };
                        if !needs {
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            let s = format_value_with_spec(
                                &self.module,
                                &self.heap,
                                &locals,
                                val,
                                spec,
                            )?;
                            state.stack.pop();
                            state.last_str = Some(s);
                            StepAction::Continue
                        } else {
                            let mut cur = val.clone();
                            let mut resolved_fn: Option<(FnIdx, HeapId)> = None;
                            let locals = ReadonlyLocals {
                                frames: &self.frames,
                            };
                            for _ in 0..32 {
                                cur = peel_for_cmp(&self.module, &self.heap, &locals, &cur)?;
                                if let Value::Heap(hid) = cur {
                                    match self.heap.get(hid)? {
                                        HeapObj::Box(inner) | HeapObj::DynError(inner) => {
                                            cur = inner.clone();
                                        }
                                        HeapObj::DynTrait { box_hid, .. } => {
                                            cur = Value::Heap(*box_hid);
                                        }
                                        HeapObj::Struct { struct_id, .. } => {
                                            if let Some(d) =
                                                self.module.structs.get(*struct_id as usize)
                                            {
                                                let fopt = if is_display {
                                                    d.display_fn
                                                } else {
                                                    d.debug_fn
                                                };
                                                if let Some(fn_idx) = fopt {
                                                    resolved_fn = Some((fn_idx, hid));
                                                }
                                            }
                                            break;
                                        }
                                        HeapObj::Enum { enum_id, .. } => {
                                            if let Some(d) =
                                                self.module.enums.get(*enum_id as usize)
                                            {
                                                let fopt = if is_display {
                                                    d.display_fn
                                                } else {
                                                    d.debug_fn
                                                };
                                                if let Some(fn_idx) = fopt {
                                                    resolved_fn = Some((fn_idx, hid));
                                                }
                                            }
                                            break;
                                        }
                                        _ => break,
                                    }
                                } else {
                                    break;
                                }
                            }
                            if let Some((fn_idx, target_hid)) = resolved_fn {
                                let fmt_st = fmt_state_from_spec(spec);
                                StepAction::InvokeUserFmt {
                                    fn_idx,
                                    target_hid,
                                    fmt_st,
                                }
                            } else if !is_display {
                                let alternate = fmt_state_from_spec(spec).alternate;
                                let container_opt = match &cur {
                                    Value::Ref(p) => {
                                        if let Ok(rs) =
                                            resolve_slice(&self.module, &self.heap, &locals, &cur)
                                            && (p.proj.iter().any(|pr| {
                                                matches!(
                                                    pr,
                                                    Projection::SliceRange { .. }
                                                        | Projection::AsBytes
                                                )
                                            }) || matches!(p.root, PlaceRoot::StaticBytes(_)))
                                        {
                                            let elems =
                                                read_slice_elems(&self.module, &self.heap, &rs)?;
                                            Some((FmtContainerKind::List, elems))
                                        } else {
                                            None
                                        }
                                    }
                                    Value::Heap(hid) => match self.heap.get(*hid)? {
                                        HeapObj::Vec(v) | HeapObj::Array(v) => {
                                            Some((FmtContainerKind::List, v.clone()))
                                        }
                                        HeapObj::Tuple(elems) => {
                                            Some((FmtContainerKind::Tuple, elems.clone()))
                                        }
                                        HeapObj::Option(Some(v)) => {
                                            Some((FmtContainerKind::OptionSome, vec![v.clone()]))
                                        }
                                        HeapObj::Result(Ok(v)) => Some((
                                            FmtContainerKind::ResultVariant(true),
                                            vec![v.clone()],
                                        )),
                                        HeapObj::Result(Err(v)) => Some((
                                            FmtContainerKind::ResultVariant(false),
                                            vec![v.clone()],
                                        )),
                                        HeapObj::RefCell { val, borrow_state }
                                            if *borrow_state >= 0 =>
                                        {
                                            Some((
                                                FmtContainerKind::Struct {
                                                    name: "RefCell".to_string(),
                                                    field_names: vec!["value".to_string()],
                                                },
                                                vec![val.clone()],
                                            ))
                                        }
                                        HeapObj::Cell(val) => Some((
                                            FmtContainerKind::Struct {
                                                name: "Cell".to_string(),
                                                field_names: vec!["value".to_string()],
                                            },
                                            vec![val.clone()],
                                        )),
                                        HeapObj::BTreeSet(s) => Some((
                                            FmtContainerKind::Set,
                                            s.values().cloned().collect(),
                                        )),
                                        HeapObj::HashSet(s) => Some((
                                            FmtContainerKind::Set,
                                            s.values().cloned().collect(),
                                        )),
                                        HeapObj::BTreeMap(m) => Some((
                                            FmtContainerKind::Map,
                                            m.values()
                                                .flat_map(|(k, v)| [k.clone(), v.clone()])
                                                .collect(),
                                        )),
                                        HeapObj::HashMap(m) => Some((
                                            FmtContainerKind::Map,
                                            m.values()
                                                .flat_map(|(k, v)| [k.clone(), v.clone()])
                                                .collect(),
                                        )),
                                        HeapObj::Struct { struct_id, fields } => {
                                            let desc = &self.module.structs[*struct_id as usize];
                                            if desc.is_tuple {
                                                Some((
                                                    FmtContainerKind::TupleStruct {
                                                        name: desc.name.clone(),
                                                    },
                                                    fields.clone(),
                                                ))
                                            } else {
                                                Some((
                                                    FmtContainerKind::Struct {
                                                        name: desc.name.clone(),
                                                        field_names: desc.field_names.clone(),
                                                    },
                                                    fields.clone(),
                                                ))
                                            }
                                        }
                                        HeapObj::Enum {
                                            enum_id,
                                            variant_idx,
                                            fields,
                                        } => {
                                            let vdesc = &self.module.enums[*enum_id as usize]
                                                .variants[*variant_idx];
                                            if vdesc.is_tuple {
                                                Some((
                                                    FmtContainerKind::TupleStruct {
                                                        name: vdesc.name.clone(),
                                                    },
                                                    fields.clone(),
                                                ))
                                            } else {
                                                Some((
                                                    FmtContainerKind::Struct {
                                                        name: vdesc.name.clone(),
                                                        field_names: vdesc.field_names.clone(),
                                                    },
                                                    fields.clone(),
                                                ))
                                            }
                                        }
                                        _ => None,
                                    },
                                    _ => None,
                                };
                                if let Some((kind, items)) = container_opt {
                                    *phase = FmtValuePhase::WaitChild;
                                    state.stack.push(FmtFrame::Container {
                                        kind,
                                        items,
                                        next_idx: 0,
                                        rendered: Vec::new(),
                                        alternate,
                                    });
                                    StepAction::Continue
                                } else {
                                    let s = format_value_with_spec(
                                        &self.module,
                                        &self.heap,
                                        &locals,
                                        val,
                                        spec,
                                    )?;
                                    state.stack.pop();
                                    state.last_str = Some(s);
                                    StepAction::Continue
                                }
                            } else {
                                let s = format_value_with_spec(
                                    &self.module,
                                    &self.heap,
                                    &locals,
                                    val,
                                    spec,
                                )?;
                                state.stack.pop();
                                state.last_str = Some(s);
                                StepAction::Continue
                            }
                        }
                    }
                },
                FmtFrame::Container {
                    kind,
                    items,
                    next_idx,
                    rendered,
                    alternate,
                } => {
                    if rendered.len() < *next_idx {
                        rendered.push(state.last_str.take().unwrap_or_default());
                    }
                    if *next_idx < items.len() {
                        let child = items[*next_idx].clone();
                        *next_idx += 1;
                        let child_spec = fmt_debug_spec(*alternate);
                        state.stack.push(FmtFrame::Value {
                            val: child,
                            spec: child_spec,
                            apply_outer_pad: false,
                            phase: FmtValuePhase::Start,
                        });
                        StepAction::Continue
                    } else {
                        let out = render_container_debug(kind, rendered, *alternate);
                        state.stack.pop();
                        state.last_str = Some(out);
                        StepAction::Continue
                    }
                }
                FmtFrame::DebugEntries {
                    builder_hid,
                    iter_hid,
                    is_map,
                    alternate,
                    step,
                    pending_key,
                    pending_val,
                } => match *step {
                    0 => {
                        if let Some(opt_item) = state.pending_iter_item.take() {
                            match opt_item {
                                None => {
                                    state.stack.pop();
                                    state.last_str = Some(String::new());
                                    StepAction::Continue
                                }
                                Some(item) => {
                                    let spec = fmt_debug_spec(*alternate);
                                    if !*is_map {
                                        *step = 1;
                                        state.stack.push(FmtFrame::Value {
                                            val: item,
                                            spec,
                                            apply_outer_pad: true,
                                            phase: FmtValuePhase::Start,
                                        });
                                        StepAction::Continue
                                    } else {
                                        let peeled = peel_val_ref(
                                            &self.module,
                                            &self.heap,
                                            &self.frames,
                                            &item,
                                        )?;
                                        let (k, v) = match peeled {
                                            Value::Heap(thid) => match self.heap.get(thid)? {
                                                HeapObj::Tuple(kv) if kv.len() >= 2 => {
                                                    (kv[0].clone(), kv[1].clone())
                                                }
                                                other => {
                                                    return Err(VmError::InvalidBytecode(
                                                        format!(
                                                            "DebugMap::entries expects tuple, got {other:?}"
                                                        ),
                                                    ));
                                                }
                                            },
                                            other => {
                                                return Err(VmError::InvalidBytecode(format!(
                                                    "DebugMap::entries expects tuple, got {other:?}"
                                                )));
                                            }
                                        };
                                        *pending_val = Some(v);
                                        *step = 1;
                                        state.stack.push(FmtFrame::Value {
                                            val: k,
                                            spec,
                                            apply_outer_pad: true,
                                            phase: FmtValuePhase::Start,
                                        });
                                        StepAction::Continue
                                    }
                                }
                            }
                        } else {
                            StepAction::PullIter {
                                iter_hid: *iter_hid,
                            }
                        }
                    }
                    1 => {
                        if !*is_map {
                            let s_len = state.last_str.as_deref().map_or(0, str::len);
                            self.heap.ensure_growth(*builder_hid, (s_len + 32) as u64)?;
                            let s = state.last_str.take().unwrap_or_default();
                            match self.heap.get_mut(*builder_hid)? {
                                HeapObj::DebugBuilder(st) => st.entries.push((None, s)),
                                other => {
                                    return Err(VmError::InvalidBytecode(format!(
                                        "expected DebugBuilder, got {other:?}"
                                    )));
                                }
                            }
                            self.heap.sync_slot_cost(*builder_hid)?;
                            *step = 0;
                            StepAction::Continue
                        } else {
                            let s = state.last_str.take().unwrap_or_default();
                            *pending_key = Some(s);
                            let v = pending_val.take().ok_or_else(|| {
                                VmError::InvalidBytecode("DebugEntries missing map value".into())
                            })?;
                            *step = 2;
                            let val_spec = fmt_debug_spec(*alternate);
                            state.stack.push(FmtFrame::Value {
                                val: v,
                                spec: val_spec,
                                apply_outer_pad: true,
                                phase: FmtValuePhase::Start,
                            });
                            StepAction::Continue
                        }
                    }
                    2 => {
                        let vs_len = state.last_str.as_deref().map_or(0, str::len);
                        let ks_len = pending_key.as_ref().map_or(0, |k| k.len());
                        let add = ks_len + vs_len + 32;
                        self.heap.ensure_growth(*builder_hid, add as u64)?;
                        let vs = state.last_str.take().unwrap_or_default();
                        let ks = pending_key.take();
                        match self.heap.get_mut(*builder_hid)? {
                            HeapObj::DebugBuilder(st) => st.entries.push((ks, vs)),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "expected DebugBuilder, got {other:?}"
                                )));
                            }
                        }
                        self.heap.sync_slot_cost(*builder_hid)?;
                        *step = 0;
                        StepAction::Continue
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "invalid DebugEntries step {other}"
                        )));
                    }
                },
            };

            match action {
                StepAction::Continue => continue,
                StepAction::InvokeUserFmt {
                    fn_idx,
                    target_hid,
                    fmt_st,
                } => {
                    self.ensure_memory_for_with(
                        BASE_OBJ_BYTES,
                        crate::gc::GcExtraRoots::Fmt(state),
                    )?;
                    let fmt_hid = self.alloc_obj(HeapObj::Formatter(fmt_st))?;
                    if let FmtFrame::Value { phase, .. } = &mut state.stack[frame_idx] {
                        *phase = FmtValuePhase::WaitUserFmt { fmt_hid };
                    }
                    let self_ref = Value::Ref(Place::heap(target_hid, false));
                    let fmt_ref = Value::Ref(Place::heap(fmt_hid, true));
                    self.invoke_fn(
                        0,
                        fn_idx,
                        vec![self_ref, fmt_ref],
                        ReturnTarget::FmtAdvance,
                    )?;
                    return Ok(false);
                }
                StepAction::PullIter { iter_hid } => {
                    self.frames[top_idx].active_iter = Some(IterEvalState::for_fmt(iter_hid));
                    return Ok(false);
                }
            }
        }
    }

    // ── Non-Recursive Iterator Pipeline State Machine ────────────────────────

    fn start_iterator_peek(&mut self, dst_opt: Reg, recv: &Value) -> Result<(), VmError> {
        let peeled = peel_val_ref(&self.module, &self.heap, &self.frames, recv)?;
        let Value::Heap(peekable_id) = peeled else {
            return Err(VmError::InvalidBytecode("Iterator::peek on non-heap".into()));
        };
        let (inner_id, cached) = match self.heap.get(peekable_id)? {
            HeapObj::Iter(IterNode::Peekable { inner, peeked }) => (*inner, peeked.clone()),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "Iterator::peek on non-Peekable {other:?}"
                )));
            }
        };
        if let Some(cached_opt) = cached {
            let opt = if cached_opt.is_some() {
                Some(Value::Ref(Place {
                    root: PlaceRoot::Heap(peekable_id),
                    proj: vec![Projection::IterPeekedItem],
                    is_mut: false,
                }))
            } else {
                None
            };
            let ohid = self.alloc_obj(HeapObj::Option(opt))?;
            return self.write_current_reg(dst_opt, Value::Heap(ohid));
        }
        let top_idx = self.frames.len() - 1;
        self.frames[top_idx].active_iter =
            Some(IterEvalState::for_peek(peekable_id, inner_id, dst_opt));
        Ok(())
    }

    fn drive_active_iter(&mut self) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        let fn_idx = self.frames[top_idx].fn_idx;
        loop {
            let iter_fuel_cp = self.checkpoint_fuel(top_idx, fn_idx);
            let iter_saved_gc = self.gc.gc_cycles;
            self.charge_fuel(1)?;
            let Some(mut state) = self.frames[top_idx].active_iter.take() else {
                return Ok(());
            };
            let Some(top_iter_frame) = state.stack.last().cloned() else {
                let res_opt = state.pending_value.clone().unwrap_or(None);
                match state.target {
                    IterFinishTarget::WriteIterNext { dst_opt } => {
                        let caller_fn = self.frames[top_idx].fn_idx;
                        let caller_pc = self.frames[top_idx].pc;
                        let jump_target = caller_pc
                            .checked_sub(1)
                            .and_then(|idx| {
                                self.module.functions.get(caller_fn as usize)?.code.get(idx)
                            })
                            .and_then(|op| match op {
                                Op::IterNextJump { empty_target, .. } => Some(*empty_target),
                                _ => None,
                            });
                        if let Some(empty_target) = jump_target {
                            match res_opt {
                                Some(item) => self.write_current_reg(dst_opt, item)?,
                                None => {
                                    self.write_current_reg(dst_opt, Value::Unit)?;
                                    self.frames[top_idx].pc = empty_target as usize;
                                }
                            }
                        } else {
                            if let Err(err) = self.ensure_memory_for_with(
                                BASE_OBJ_BYTES + SLOT_BYTES,
                                crate::gc::GcExtraRoots::Iter(&state),
                            ) {
                                self.frames[top_idx].active_iter = Some(state);
                                if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory))
                                    && self.gc.gc_cycles == iter_saved_gc
                                {
                                    self.rollback_fuel(top_idx, fn_idx, iter_fuel_cp);
                                }
                                return Err(err);
                            }
                            let ohid = self.alloc_obj(HeapObj::Option(res_opt))?;
                            self.write_current_reg(dst_opt, Value::Heap(ohid))?;
                        }
                    }
                    IterFinishTarget::WritePeek {
                        peekable_id,
                        dst_opt,
                    } => {
                        if let Err(err) = self.ensure_memory_for_with(
                            BASE_OBJ_BYTES + SLOT_BYTES,
                            crate::gc::GcExtraRoots::Iter(&state),
                        ) {
                            self.frames[top_idx].active_iter = Some(state);
                            if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory))
                                && self.gc.gc_cycles == iter_saved_gc
                            {
                                self.rollback_fuel(top_idx, fn_idx, iter_fuel_cp);
                            }
                            return Err(err);
                        }
                        let has_some = res_opt.is_some();
                        let opt = if has_some {
                            Some(Value::Ref(Place {
                                root: PlaceRoot::Heap(peekable_id),
                                proj: vec![Projection::IterPeekedItem],
                                is_mut: false,
                            }))
                        } else {
                            None
                        };
                        let ohid = self.alloc_obj(HeapObj::Option(opt))?;
                        match self.heap.get_mut(peekable_id)? {
                            HeapObj::Iter(IterNode::Peekable { peeked, .. }) => {
                                *peeked = Some(res_opt);
                            }
                            _ => {
                                return Err(VmError::InvalidBytecode(
                                    "WritePeek target not Peekable".into(),
                                ));
                            }
                        }
                        self.write_current_reg(dst_opt, Value::Heap(ohid))?;
                    }
                    IterFinishTarget::FeedFormat => {
                        if let Some(fmt_state) = self.frames[top_idx].active_fmt.as_mut() {
                            fmt_state.pending_iter_item = Some(res_opt);
                        } else {
                            return Err(VmError::InvalidBytecode(
                                "IterFinishTarget::FeedFormat without active_fmt".into(),
                            ));
                        }
                        return Ok(());
                    }
                }
                return Ok(());
            };

            let iter_id = top_iter_frame.iter_id;
            let reverse = top_iter_frame.reverse;

            match top_iter_frame.phase {
                IterFramePhase::Start => {
                    let node_clone = match self.heap.get(iter_id)? {
                        HeapObj::Iter(n) => n.clone(),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "expected Iter heap obj, got {other:?}"
                            )));
                        }
                    };
                    match node_clone {
                        // Synchronous source iterators
                        IterNode::SliceIter { .. }
                        | IterNode::SliceWindows { .. }
                        | IterNode::SliceChunks { .. }
                        | IterNode::VecIntoIter { .. }
                        | IterNode::StrChars { .. }
                        | IterNode::StrBytes { .. }
                        | IterNode::StrLines { .. }
                        | IterNode::StrSplit { .. }
                        | IterNode::StrRsplit { .. }
                        | IterNode::StrSplitWhitespace { .. }
                        | IterNode::MapIter { .. }
                        | IterNode::MapIntoIter { .. }
                        | IterNode::SetIter { .. }
                        | IterNode::SetIntoIter { .. }
                        | IterNode::OptionIter { .. }
                        | IterNode::OptionIntoIter { .. }
                        | IterNode::Range { .. }
                        | IterNode::Once { .. }
                        | IterNode::Repeat { .. }
                        | IterNode::Empty => {
                            let v = match self.step_source_iter(iter_id, reverse, Some(&state)) {
                                Ok(v) => v,
                                Err(err) => {
                                    if matches!(
                                        err,
                                        VmError::Limit(LimitKind::Fuel | LimitKind::Memory)
                                    ) {
                                        self.frames[top_idx].active_iter = Some(state);
                                        if self.gc.gc_cycles == iter_saved_gc {
                                            self.rollback_fuel(top_idx, fn_idx, iter_fuel_cp);
                                        }
                                    }
                                    return Err(err);
                                }
                            };
                            state.stack.pop();
                            state.pending_value = Some(v);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        // Non-closure adapters
                        IterNode::Rev { inner } => {
                            let last = state.stack.last_mut().unwrap();
                            last.phase = IterFramePhase::ForwardResult;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse: !reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Peekable { inner, mut peeked } => {
                            if let Some(cached) = peeked.take() {
                                if let HeapObj::Iter(IterNode::Peekable {
                                    peeked: slot,
                                    ..
                                }) = self.heap.get_mut(iter_id)?
                                {
                                    *slot = None;
                                }
                                state.stack.pop();
                                state.pending_value = Some(cached);
                                self.frames[top_idx].active_iter = Some(state);
                            } else {
                                let last = state.stack.last_mut().unwrap();
                                last.phase = IterFramePhase::ForwardResult;
                                state.stack.push(IterFrame {
                                    iter_id: inner,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                                self.frames[top_idx].active_iter = Some(state);
                            }
                        }
                        IterNode::Copied { inner } => {
                            let last = state.stack.last_mut().unwrap();
                            last.phase = IterFramePhase::CopiedWait;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Cloned { inner } => {
                            let last = state.stack.last_mut().unwrap();
                            last.phase = IterFramePhase::ClonedWait;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Enumerate { inner, .. } => {
                            if reverse {
                                return Err(VmError::InvalidBytecode(
                                    "reverse iteration not supported on Enumerate".into(),
                                ));
                            }
                            let last = state.stack.last_mut().unwrap();
                            last.phase = IterFramePhase::EnumerateWait;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Take { inner, remaining } => {
                            if reverse {
                                return Err(VmError::InvalidBytecode(
                                    "reverse iteration not supported on Take".into(),
                                ));
                            }
                            if remaining == 0 {
                                state.stack.pop();
                                state.pending_value = Some(None);
                                self.frames[top_idx].active_iter = Some(state);
                            } else {
                                if let HeapObj::Iter(IterNode::Take {
                                    remaining: rem_slot,
                                    ..
                                }) = self.heap.get_mut(iter_id)?
                                {
                                    *rem_slot -= 1;
                                }
                                let last = state.stack.last_mut().unwrap();
                                last.phase = IterFramePhase::TakeWait;
                                state.stack.push(IterFrame {
                                    iter_id: inner,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                                self.frames[top_idx].active_iter = Some(state);
                            }
                        }
                        IterNode::Skip { inner, .. } => {
                            if reverse {
                                return Err(VmError::InvalidBytecode(
                                    "reverse iteration not supported on Skip".into(),
                                ));
                            }
                            let last = state.stack.last_mut().unwrap();
                            last.phase = IterFramePhase::SkipWait;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Chain {
                            first,
                            second,
                            first_done,
                            second_done,
                        } => {
                            if !reverse {
                                if !first_done {
                                    state.stack.last_mut().unwrap().phase =
                                        IterFramePhase::ChainFirstWait;
                                    state.stack.push(IterFrame {
                                        iter_id: first,
                                        reverse: false,
                                        phase: IterFramePhase::Start,
                                    });
                                } else if !second_done {
                                    state.stack.last_mut().unwrap().phase =
                                        IterFramePhase::ChainSecondWait;
                                    state.stack.push(IterFrame {
                                        iter_id: second,
                                        reverse: false,
                                        phase: IterFramePhase::Start,
                                    });
                                } else {
                                    state.stack.pop();
                                    state.pending_value = Some(None);
                                }
                            } else if !second_done {
                                state.stack.last_mut().unwrap().phase =
                                    IterFramePhase::ChainSecondWait;
                                state.stack.push(IterFrame {
                                    iter_id: second,
                                    reverse: true,
                                    phase: IterFramePhase::Start,
                                });
                            } else if !first_done {
                                state.stack.last_mut().unwrap().phase =
                                    IterFramePhase::ChainFirstWait;
                                state.stack.push(IterFrame {
                                    iter_id: first,
                                    reverse: true,
                                    phase: IterFramePhase::Start,
                                });
                            } else {
                                state.stack.pop();
                                state.pending_value = Some(None);
                            }
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Zip { left, .. } => {
                            if reverse {
                                return Err(VmError::InvalidBytecode(
                                    "reverse iteration not supported on Zip".into(),
                                ));
                            }
                            state.stack.last_mut().unwrap().phase = IterFramePhase::ZipLeftWait;
                            state.stack.push(IterFrame {
                                iter_id: left,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        // Closure adapters
                        IterNode::Map { inner, .. } => {
                            state.stack.last_mut().unwrap().phase = IterFramePhase::MapWaitInput;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Filter { inner, .. } => {
                            state.stack.last_mut().unwrap().phase = IterFramePhase::FilterWaitInput;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::FilterMap { inner, .. } => {
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::FilterMapWaitInput;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Inspect { inner, .. } => {
                            state.stack.last_mut().unwrap().phase = IterFramePhase::InspectWaitInput;
                            state.stack.push(IterFrame {
                                iter_id: inner,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::Flatten { inner, current_sub } => {
                            if let Some(sub_id) = current_sub {
                                state.stack.last_mut().unwrap().phase =
                                    IterFramePhase::FlattenWaitSub;
                                state.stack.push(IterFrame {
                                    iter_id: sub_id,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                            } else {
                                state.stack.last_mut().unwrap().phase =
                                    IterFramePhase::FlattenWaitOuter;
                                state.stack.push(IterFrame {
                                    iter_id: inner,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                            }
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::FlatMap {
                            inner, current_sub, ..
                        } => {
                            if let Some(sub_id) = current_sub {
                                state.stack.last_mut().unwrap().phase =
                                    IterFramePhase::FlatMapWaitSub;
                                state.stack.push(IterFrame {
                                    iter_id: sub_id,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                            } else {
                                state.stack.last_mut().unwrap().phase =
                                    IterFramePhase::FlatMapWaitOuter;
                                state.stack.push(IterFrame {
                                    iter_id: inner,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                            }
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        IterNode::FromFn { closure } => {
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::FromFnWaitClosure;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                closure,
                                Vec::new(),
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                        IterNode::Successors { mut next, func, .. } => {
                            let Some(item) = next.take() else {
                                state.pending_value = Some(None);
                                state.stack.pop();
                                self.frames[top_idx].active_iter = Some(state);
                                continue;
                            };
                            if let HeapObj::Iter(IterNode::Successors {
                                next: ns,
                                cur_item: cs,
                                ..
                            }) = self.heap.get_mut(iter_id)?
                            {
                                *ns = None;
                                *cs = Some(item);
                            }
                            let item_ref = Value::Ref(Place {
                                root: PlaceRoot::Heap(iter_id),
                                proj: vec![Projection::SuccessorsCurItem],
                                is_mut: false,
                            });
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::SuccessorsWaitClosure;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                func,
                                vec![item_ref],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                        IterNode::UserIter {
                            next_fn,
                            next_back_fn,
                            ..
                        } => {
                            let fn_idx = if reverse {
                                next_back_fn.ok_or_else(|| {
                                    VmError::InvalidBytecode(
                                        "DoubleEndedIterator::rev on UserIter without next_back_fn"
                                            .into(),
                                    )
                                })?
                            } else {
                                next_fn
                            };
                            let state_ref = Value::Ref(Place {
                                root: PlaceRoot::Heap(iter_id),
                                proj: vec![Projection::UserIterState],
                                is_mut: true,
                            });
                            state.stack.last_mut().unwrap().phase = IterFramePhase::UserIterWait;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_fn(
                                0,
                                fn_idx,
                                vec![state_ref],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                    }
                }
                IterFramePhase::ForwardResult | IterFramePhase::TakeWait => {
                    state.stack.pop();
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::CopiedWait | IterFramePhase::ClonedWait => {
                    let child_res = state.pending_value.as_ref().and_then(|o| o.as_ref());
                    let out = match child_res {
                        None => None,
                        Some(v) => {
                            let derefed = self.deref_read_val(v)?;
                            match self.clone_val_deep(&derefed) {
                                Ok(c) => Some(c),
                                Err(err) => {
                                    if matches!(
                                        err,
                                        VmError::Limit(LimitKind::Fuel | LimitKind::Memory)
                                    ) {
                                        self.frames[top_idx].active_iter = Some(state);
                                    }
                                    return Err(err);
                                }
                            }
                        }
                    };
                    state.stack.pop();
                    state.pending_value = Some(out);
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::EnumerateWait => {
                    if state.pending_value.as_ref().and_then(|o| o.as_ref()).is_some()
                        && let Err(err) = self.ensure_memory_for_with(
                            BASE_OBJ_BYTES + 2 * SLOT_BYTES,
                            crate::gc::GcExtraRoots::Iter(&state),
                        )
                    {
                        self.frames[top_idx].active_iter = Some(state);
                        return Err(err);
                    }
                    let child_res = state.pending_value.take().unwrap_or(None);
                    let out = match child_res {
                        None => None,
                        Some(v) => {
                            let idx = match self.heap.get_mut(iter_id)? {
                                HeapObj::Iter(IterNode::Enumerate { count, .. }) => {
                                    let cur = *count;
                                    *count += 1;
                                    cur
                                }
                                _ => {
                                    return Err(VmError::InvalidBytecode(
                                        "expected Enumerate".into(),
                                    ));
                                }
                            };
                            let thid = self
                                .heap
                                .alloc(HeapObj::Tuple(vec![Value::Usize(idx as u64), v]))?;
                            Some(Value::Heap(thid))
                        }
                    };
                    state.stack.pop();
                    state.pending_value = Some(out);
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::SkipWait => {
                    let child_res = state.pending_value.take().unwrap_or(None);
                    match child_res {
                        None => {
                            if let HeapObj::Iter(IterNode::Skip { remaining, .. }) =
                                self.heap.get_mut(iter_id)?
                            {
                                *remaining = 0;
                            }
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(v) => {
                            let (inner_id, rem_left) = match self.heap.get_mut(iter_id)? {
                                HeapObj::Iter(IterNode::Skip {
                                    inner, remaining, ..
                                }) => {
                                    if *remaining > 0 {
                                        *remaining -= 1;
                                        (*inner, true)
                                    } else {
                                        (*inner, false)
                                    }
                                }
                                _ => {
                                    return Err(VmError::InvalidBytecode("expected Skip".into()));
                                }
                            };
                            if rem_left {
                                state.stack.push(IterFrame {
                                    iter_id: inner_id,
                                    reverse,
                                    phase: IterFramePhase::Start,
                                });
                            } else {
                                state.stack.pop();
                                state.pending_value = Some(Some(v));
                            }
                            self.frames[top_idx].active_iter = Some(state);
                        }
                    }
                }
                IterFramePhase::ChainFirstWait => {
                    let child_res = state.pending_value.take().unwrap_or(None);
                    if child_res.is_some() {
                        state.stack.pop();
                        state.pending_value = Some(child_res);
                        self.frames[top_idx].active_iter = Some(state);
                    } else {
                        let (second, second_done) = match self.heap.get_mut(iter_id)? {
                            HeapObj::Iter(IterNode::Chain {
                                second,
                                first_done,
                                second_done,
                                ..
                            }) => {
                                *first_done = true;
                                (*second, *second_done)
                            }
                            _ => return Err(VmError::InvalidBytecode("expected Chain".into())),
                        };
                        if !reverse && !second_done {
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::ChainSecondWait;
                            state.stack.push(IterFrame {
                                iter_id: second,
                                reverse: false,
                                phase: IterFramePhase::Start,
                            });
                        } else {
                            state.stack.pop();
                            state.pending_value = Some(None);
                        }
                        self.frames[top_idx].active_iter = Some(state);
                    }
                }
                IterFramePhase::ChainSecondWait => {
                    let child_res = state.pending_value.take().unwrap_or(None);
                    if child_res.is_some() {
                        state.stack.pop();
                        state.pending_value = Some(child_res);
                        self.frames[top_idx].active_iter = Some(state);
                    } else {
                        let (first, first_done) = match self.heap.get_mut(iter_id)? {
                            HeapObj::Iter(IterNode::Chain {
                                first,
                                first_done,
                                second_done,
                                ..
                            }) => {
                                *second_done = true;
                                (*first, *first_done)
                            }
                            _ => return Err(VmError::InvalidBytecode("expected Chain".into())),
                        };
                        if reverse && !first_done {
                            state.stack.last_mut().unwrap().phase = IterFramePhase::ChainFirstWait;
                            state.stack.push(IterFrame {
                                iter_id: first,
                                reverse: true,
                                phase: IterFramePhase::Start,
                            });
                        } else {
                            state.stack.pop();
                            state.pending_value = Some(None);
                        }
                        self.frames[top_idx].active_iter = Some(state);
                    }
                }
                IterFramePhase::ZipLeftWait => {
                    let left_res = state.pending_value.take().unwrap_or(None);
                    match left_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(l_item) => {
                            let right_id = match self.heap.get(iter_id)? {
                                HeapObj::Iter(IterNode::Zip { right, .. }) => *right,
                                _ => return Err(VmError::InvalidBytecode("expected Zip".into())),
                            };
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::ZipWaitRight { left_item: l_item };
                            state.stack.push(IterFrame {
                                iter_id: right_id,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                    }
                }
                IterFramePhase::ZipWaitRight { left_item } => {
                    if state.pending_value.as_ref().and_then(|o| o.as_ref()).is_some()
                        && let Err(err) = self.ensure_memory_for_with(
                            BASE_OBJ_BYTES + 2 * SLOT_BYTES,
                            crate::gc::GcExtraRoots::Iter(&state),
                        )
                    {
                        self.frames[top_idx].active_iter = Some(state);
                        return Err(err);
                    }
                    let right_res = state.pending_value.take().unwrap_or(None);
                    let out = match right_res {
                        None => None,
                        Some(r_item) => {
                            let thid = self.alloc_obj(HeapObj::Tuple(vec![left_item, r_item]))?;
                            Some(Value::Heap(thid))
                        }
                    };
                    state.stack.pop();
                    state.pending_value = Some(out);
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::MapWaitInput => {
                    let input_res = state.pending_value.take().unwrap_or(None);
                    match input_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(item) => {
                            let func = match self.heap.get(iter_id)? {
                                HeapObj::Iter(IterNode::Map { func, .. }) => func.clone(),
                                _ => return Err(VmError::InvalidBytecode("expected Map".into())),
                            };
                            state.stack.last_mut().unwrap().phase = IterFramePhase::MapWaitClosure;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                func,
                                vec![item],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                    }
                }
                IterFramePhase::MapWaitClosure => {
                    let mapped = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode("MapWaitClosure missing closure return".into())
                    })?;
                    state.stack.pop();
                    state.pending_value = Some(Some(mapped));
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::FilterWaitInput => {
                    let input_res = state.pending_value.take().unwrap_or(None);
                    match input_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(item) => {
                            let pred = match self.heap.get_mut(iter_id)? {
                                HeapObj::Iter(IterNode::Filter {
                                    pred,
                                    pending_item,
                                    ..
                                }) => {
                                    *pending_item = Some(item);
                                    pred.clone()
                                }
                                _ => {
                                    return Err(VmError::InvalidBytecode("expected Filter".into()));
                                }
                            };
                            let item_ref = Value::Ref(Place {
                                root: PlaceRoot::Heap(iter_id),
                                proj: vec![Projection::IterPendingItem],
                                is_mut: false,
                            });
                            state.stack.last_mut().unwrap().phase = IterFramePhase::FilterWaitPred;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                pred,
                                vec![item_ref],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                    }
                }
                IterFramePhase::FilterWaitPred => {
                    let pred_val = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode("FilterWaitPred missing closure return".into())
                    })?;
                    let keep = pred_val.as_bool() == Some(true);
                    let (pending, inner_id) = match self.heap.get_mut(iter_id)? {
                        HeapObj::Iter(IterNode::Filter {
                            inner,
                            pending_item,
                            ..
                        }) => (pending_item.take(), *inner),
                        _ => return Err(VmError::InvalidBytecode("expected Filter".into())),
                    };
                    if keep {
                        state.stack.pop();
                        state.pending_value = Some(pending);
                    } else {
                        state.stack.last_mut().unwrap().phase = IterFramePhase::FilterWaitInput;
                        state.stack.push(IterFrame {
                            iter_id: inner_id,
                            reverse,
                            phase: IterFramePhase::Start,
                        });
                    }
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::FilterMapWaitInput => {
                    let input_res = state.pending_value.take().unwrap_or(None);
                    match input_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(item) => {
                            let func = match self.heap.get(iter_id)? {
                                HeapObj::Iter(IterNode::FilterMap { func, .. }) => func.clone(),
                                _ => {
                                    return Err(VmError::InvalidBytecode(
                                        "expected FilterMap".into(),
                                    ));
                                }
                            };
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::FilterMapWaitClosure;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                func,
                                vec![item],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                    }
                }
                IterFramePhase::FilterMapWaitClosure => {
                    let opt_val = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode(
                            "FilterMapWaitClosure missing closure return".into(),
                        )
                    })?;
                    let mapped_opt = match peel_val_ref(&self.module, &self.heap, &self.frames, &opt_val)? {
                        Value::Heap(ohid) => match self.heap.get(ohid)? {
                            HeapObj::Option(o) => o.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "FilterMap expected Option, got {other:?}"
                                )));
                            }
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "FilterMap expected Option, got {other:?}"
                            )));
                        }
                    };
                    if let Some(mapped) = mapped_opt {
                        state.stack.pop();
                        state.pending_value = Some(Some(mapped));
                    } else {
                        let inner_id = match self.heap.get(iter_id)? {
                            HeapObj::Iter(IterNode::FilterMap { inner, .. }) => *inner,
                            _ => {
                                return Err(VmError::InvalidBytecode(
                                    "expected FilterMap".into(),
                                ));
                            }
                        };
                        state.stack.last_mut().unwrap().phase = IterFramePhase::FilterMapWaitInput;
                        state.stack.push(IterFrame {
                            iter_id: inner_id,
                            reverse,
                            phase: IterFramePhase::Start,
                        });
                    }
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::InspectWaitInput => {
                    let input_res = state.pending_value.take().unwrap_or(None);
                    match input_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(item) => {
                            let func = match self.heap.get_mut(iter_id)? {
                                HeapObj::Iter(IterNode::Inspect {
                                    func,
                                    pending_item,
                                    ..
                                }) => {
                                    *pending_item = Some(item);
                                    func.clone()
                                }
                                _ => {
                                    return Err(VmError::InvalidBytecode("expected Inspect".into()));
                                }
                            };
                            let item_ref = Value::Ref(Place {
                                root: PlaceRoot::Heap(iter_id),
                                proj: vec![Projection::IterPendingItem],
                                is_mut: false,
                            });
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::InspectWaitClosure;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                func,
                                vec![item_ref],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                    }
                }
                IterFramePhase::InspectWaitClosure => {
                    let _ = state.pending_value.take();
                    let pending = match self.heap.get_mut(iter_id)? {
                        HeapObj::Iter(IterNode::Inspect { pending_item, .. }) => {
                            pending_item.take()
                        }
                        _ => return Err(VmError::InvalidBytecode("expected Inspect".into())),
                    };
                    state.stack.pop();
                    state.pending_value = Some(pending);
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::FlattenWaitSub => {
                    let sub_res = state.pending_value.take().unwrap_or(None);
                    if sub_res.is_some() {
                        state.stack.pop();
                        state.pending_value = Some(sub_res);
                    } else {
                        let inner_id = match self.heap.get_mut(iter_id)? {
                            HeapObj::Iter(IterNode::Flatten {
                                inner, current_sub, ..
                            }) => {
                                *current_sub = None;
                                *inner
                            }
                            _ => return Err(VmError::InvalidBytecode("expected Flatten".into())),
                        };
                        state.stack.last_mut().unwrap().phase = IterFramePhase::FlattenWaitOuter;
                        state.stack.push(IterFrame {
                            iter_id: inner_id,
                            reverse,
                            phase: IterFramePhase::Start,
                        });
                    }
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::FlattenWaitOuter => {
                    let outer_res = state.pending_value.take().unwrap_or(None);
                    match outer_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(sub_val) => {
                            let sub_id = self.value_into_iter_hid(&sub_val)?;
                            match self.heap.get_mut(iter_id)? {
                                HeapObj::Iter(IterNode::Flatten { current_sub, .. }) => {
                                    *current_sub = Some(sub_id);
                                }
                                _ => {
                                    return Err(VmError::InvalidBytecode("expected Flatten".into()));
                                }
                            }
                            state.stack.last_mut().unwrap().phase = IterFramePhase::FlattenWaitSub;
                            state.stack.push(IterFrame {
                                iter_id: sub_id,
                                reverse,
                                phase: IterFramePhase::Start,
                            });
                            self.frames[top_idx].active_iter = Some(state);
                        }
                    }
                }
                IterFramePhase::FlatMapWaitSub => {
                    let sub_res = state.pending_value.take().unwrap_or(None);
                    if sub_res.is_some() {
                        state.stack.pop();
                        state.pending_value = Some(sub_res);
                    } else {
                        let inner_id = match self.heap.get_mut(iter_id)? {
                            HeapObj::Iter(IterNode::FlatMap {
                                inner, current_sub, ..
                            }) => {
                                *current_sub = None;
                                *inner
                            }
                            _ => return Err(VmError::InvalidBytecode("expected FlatMap".into())),
                        };
                        state.stack.last_mut().unwrap().phase = IterFramePhase::FlatMapWaitOuter;
                        state.stack.push(IterFrame {
                            iter_id: inner_id,
                            reverse,
                            phase: IterFramePhase::Start,
                        });
                    }
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::FlatMapWaitOuter => {
                    let outer_res = state.pending_value.take().unwrap_or(None);
                    match outer_res {
                        None => {
                            state.stack.pop();
                            state.pending_value = Some(None);
                            self.frames[top_idx].active_iter = Some(state);
                        }
                        Some(item) => {
                            let func = match self.heap.get(iter_id)? {
                                HeapObj::Iter(IterNode::FlatMap { func, .. }) => func.clone(),
                                _ => return Err(VmError::InvalidBytecode("expected FlatMap".into())),
                            };
                            state.stack.last_mut().unwrap().phase =
                                IterFramePhase::FlatMapWaitClosure;
                            self.frames[top_idx].active_iter = Some(state);
                            return self.invoke_closure_val(
                                func,
                                vec![item],
                                ReturnTarget::IterAdvance { iter_id },
                            );
                        }
                    }
                }
                IterFramePhase::FlatMapWaitClosure => {
                    let sub_val = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode("FlatMapWaitClosure missing closure return".into())
                    })?;
                    let sub_id = self.value_into_iter_hid(&sub_val)?;
                    match self.heap.get_mut(iter_id)? {
                        HeapObj::Iter(IterNode::FlatMap { current_sub, .. }) => {
                            *current_sub = Some(sub_id);
                        }
                        _ => return Err(VmError::InvalidBytecode("expected FlatMap".into())),
                    }
                    state.stack.last_mut().unwrap().phase = IterFramePhase::FlatMapWaitSub;
                    state.stack.push(IterFrame {
                        iter_id: sub_id,
                        reverse,
                        phase: IterFramePhase::Start,
                    });
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::FromFnWaitClosure => {
                    let opt_ret = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode("FromFnWaitClosure missing return value".into())
                    })?;
                    let item = match peel_val_ref(&self.module, &self.heap, &self.frames, &opt_ret)? {
                        Value::Heap(hid) => match self.heap.get(hid)? {
                            HeapObj::Option(opt) => opt.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "from_fn closure must return Option, got {other:?}"
                                )));
                            }
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "from_fn closure must return Option, got {other:?}"
                            )));
                        }
                    };
                    state.pending_value = Some(item);
                    state.stack.pop();
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::SuccessorsWaitClosure => {
                    let opt_ret = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode(
                            "SuccessorsWaitClosure missing return value".into(),
                        )
                    })?;
                    let next_opt = match peel_val_ref(&self.module, &self.heap, &self.frames, &opt_ret)? {
                        Value::Heap(hid) => match self.heap.get(hid)? {
                            HeapObj::Option(opt) => opt.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "successors closure must return Option, got {other:?}"
                                )));
                            }
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "successors closure must return Option, got {other:?}"
                            )));
                        }
                    };
                    let yielded = if let HeapObj::Iter(IterNode::Successors {
                        next, cur_item, ..
                    }) = self.heap.get_mut(iter_id)?
                    {
                        *next = next_opt;
                        cur_item.take()
                    } else {
                        return Err(VmError::InvalidBytecode("expected Successors".into()));
                    };
                    state.pending_value = Some(yielded);
                    state.stack.pop();
                    self.frames[top_idx].active_iter = Some(state);
                }
                IterFramePhase::UserIterWait => {
                    let opt_ret = state.pending_value.take().flatten().ok_or_else(|| {
                        VmError::InvalidBytecode("UserIterWait missing return value".into())
                    })?;
                    let item = match peel_val_ref(&self.module, &self.heap, &self.frames, &opt_ret)? {
                        Value::Heap(hid) => match self.heap.get(hid)? {
                            HeapObj::Option(opt) => opt.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "Iterator::next must return Option, got {other:?}"
                                )));
                            }
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "Iterator::next must return Option, got {other:?}"
                            )));
                        }
                    };
                    state.pending_value = Some(item);
                    state.stack.pop();
                    self.frames[top_idx].active_iter = Some(state);
                }
            }
        }
    }

    /// Unwraps `Ref` / `Box` / `Rc` / `RefGuard` layers for `flatten` / `flat_map`,
    /// preserving whether an outer `Value::Ref` was traversed and its mutability.
    fn peel_into_iter_target(
        &self,
        val: &Value,
    ) -> Result<(Value, Option<bool>, bool), VmError> {
        let locals = ReadonlyLocals {
            frames: &self.frames,
        };
        let mut cur = val.clone();
        let mut ref_is_mut: Option<bool> = None;
        let mut passed_box = false;
        for _ in 0..16 {
            match &cur {
                Value::Ref(p) => {
                    if ref_is_mut.is_none()
                        && !(passed_box
                            && p.proj.is_empty()
                            && matches!(p.root, PlaceRoot::StaticBytes(_)))
                    {
                        ref_is_mut = Some(p.is_mut);
                    }
                    if p.proj
                        .iter()
                        .any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
                        || matches!(
                            p.root,
                            PlaceRoot::StaticStr(_)
                                | PlaceRoot::StaticBytes(_)
                                | PlaceRoot::StaticJsonNull
                        )
                    {
                        return Ok((cur, ref_is_mut, passed_box));
                    }
                    let next = read_place_value(&self.module, &self.heap, &locals, p)?;
                    if next == cur {
                        return Ok((cur, ref_is_mut, passed_box));
                    }
                    cur = next;
                }
                Value::Rc(hid) => {
                    if let HeapObj::RcBox {
                        val: Some(inner), ..
                    } = self.heap.get(*hid)?
                    {
                        cur = inner.clone();
                    } else {
                        return Ok((cur, ref_is_mut, passed_box));
                    }
                }
                Value::RefGuard(ghid) => {
                    if let HeapObj::RefGuard { cell_hid, .. } = self.heap.get(*ghid)?
                        && let HeapObj::RefCell { val: inner, .. } = self.heap.get(*cell_hid)?
                    {
                        cur = inner.clone();
                    } else {
                        return Ok((cur, ref_is_mut, passed_box));
                    }
                }
                Value::Heap(hid) => {
                    if let HeapObj::Box(inner) = self.heap.get(*hid)? {
                        passed_box = true;
                        cur = inner.clone();
                    } else {
                        return Ok((cur, ref_is_mut, passed_box));
                    }
                }
                _ => return Ok((cur, ref_is_mut, passed_box)),
            }
        }
        Err(VmError::Limit(LimitKind::RecursionDepth))
    }

    fn value_into_iter_hid(&mut self, val: &Value) -> Result<HeapId, VmError> {
        let (peeled, ref_is_mut, passed_box) = self.peel_into_iter_target(val)?;
        if let Value::Heap(hid) = peeled {
            let kind_opt = match self.heap.get(hid)? {
                HeapObj::Iter(_) => return Ok(hid),
                HeapObj::Vec(_) => Some(match ref_is_mut {
                    Some(true) => tine_check::hir::IterKind::SliceIterMut,
                    Some(false) => tine_check::hir::IterKind::SliceIter,
                    None => tine_check::hir::IterKind::VecIntoIter,
                }),
                HeapObj::Array(_) => Some(match ref_is_mut {
                    Some(true) => tine_check::hir::IterKind::SliceIterMut,
                    Some(false) => tine_check::hir::IterKind::SliceIter,
                    None => tine_check::hir::IterKind::ArrayIntoIter,
                }),
                HeapObj::Option(_) => Some(if ref_is_mut.is_some() {
                    tine_check::hir::IterKind::OptionIter
                } else {
                    tine_check::hir::IterKind::OptionIntoIter
                }),
                HeapObj::BTreeSet(_) | HeapObj::HashSet(_) => Some(if ref_is_mut.is_some() {
                    tine_check::hir::IterKind::SetIter
                } else {
                    tine_check::hir::IterKind::SetIntoIter
                }),
                HeapObj::BTreeMap(_) | HeapObj::HashMap(_) => Some(match ref_is_mut {
                    Some(true) => tine_check::hir::IterKind::MapIterMut,
                    Some(false) => tine_check::hir::IterKind::MapIter,
                    None => tine_check::hir::IterKind::MapIntoIter,
                }),
                HeapObj::Range { inclusive, .. } if ref_is_mut.is_none() => Some(if *inclusive {
                    tine_check::hir::IterKind::RangeInclusive
                } else {
                    tine_check::hir::IterKind::Range
                }),
                HeapObj::Struct { struct_id, .. }
                    if self
                        .module
                        .structs
                        .get(*struct_id as usize)
                        .and_then(|s| s.iter_next_fn)
                        .is_some() =>
                {
                    Some(tine_check::hir::IterKind::UserIter)
                }
                HeapObj::Enum { enum_id, .. }
                    if self
                        .module
                        .enums
                        .get(*enum_id as usize)
                        .and_then(|e| e.iter_next_fn)
                        .is_some() =>
                {
                    Some(tine_check::hir::IterKind::UserIter)
                }
                HeapObj::String(_) => None,
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "cannot convert {other:?} into iterator for flatten/flat_map"
                    )));
                }
            };
            if let Some(kind) = kind_opt {
                let locals = ReadonlyLocals {
                    frames: &self.frames,
                };
                let mut gc_heap = GcHeapMut::new(&mut self.heap, &mut self.gc);
                let (iv, _) =
                    make_source_iter_gc(&self.module, &mut gc_heap, &locals, &kind, val, None)?;
                let Value::Heap(ihid) = iv else {
                    unreachable!();
                };
                return Ok(ihid);
            }
        }
        if let Value::Ref(ref rp) = peeled {
            let kind = if ref_is_mut.is_none()
                && passed_box
                && rp.proj.is_empty()
                && matches!(rp.root, PlaceRoot::StaticBytes(_))
            {
                tine_check::hir::IterKind::ArrayIntoIter
            } else if ref_is_mut.unwrap_or(rp.is_mut)
                && rp.is_mut
                && !matches!(
                    rp.root,
                    PlaceRoot::StaticBytes(_) | PlaceRoot::StaticStr(_)
                )
                && !rp.proj.iter().any(|pr| matches!(pr, Projection::AsBytes))
            {
                tine_check::hir::IterKind::SliceIterMut
            } else {
                tine_check::hir::IterKind::SliceIter
            };
            let locals = ReadonlyLocals {
                frames: &self.frames,
            };
            let mut gc_heap = GcHeapMut::new(&mut self.heap, &mut self.gc);
            let (iv, _) =
                make_source_iter_gc(&self.module, &mut gc_heap, &locals, &kind, val, None)?;
            let Value::Heap(ihid) = iv else {
                unreachable!();
            };
            return Ok(ihid);
        }
        Err(VmError::InvalidBytecode(format!(
            "cannot convert {peeled:?} into iterator"
        )))
    }

    fn step_source_iter(
        &mut self,
        iter_id: HeapId,
        reverse: bool,
        iter_state: Option<&crate::iter::IterEvalState>,
    ) -> Result<Option<Value>, VmError> {
        let node = match self.heap.get(iter_id)? {
            HeapObj::Iter(n) => n.clone(),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected source Iter, got {other:?}"
                )));
            }
        };
        match node {
            IterNode::SliceIter {
                source,
                base_start: _,
                mut front,
                mut back,
                is_mut,
            } => {
                if front >= back {
                    return Ok(None);
                }
                let idx = if !reverse {
                    let cur = front;
                    front += 1;
                    cur
                } else {
                    back -= 1;
                    back
                };
                if let HeapObj::Iter(IterNode::SliceIter {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                Ok(Some(Value::Ref(source.elem_place(idx, is_mut))))
            }
            IterNode::SliceWindows {
                source,
                base_start,
                len: _,
                size,
                mut front,
                mut back,
            } => {
                if front >= back {
                    return Ok(None);
                }
                let w_idx = if !reverse {
                    let cur = front;
                    front += 1;
                    cur
                } else {
                    back -= 1;
                    back
                };
                if let HeapObj::Iter(IterNode::SliceWindows {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                let ws = base_start + w_idx;
                Ok(Some(Value::Ref(source.subslice_place(ws, ws + size, false))))
            }
            IterNode::SliceChunks {
                source,
                base_start,
                len,
                size,
                mut front,
                mut back,
            } => {
                if front >= back {
                    return Ok(None);
                }
                let c_idx = if !reverse {
                    let cur = front;
                    front += 1;
                    cur
                } else {
                    back -= 1;
                    back
                };
                if let HeapObj::Iter(IterNode::SliceChunks {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                let cs = base_start + c_idx * size;
                let ce = (cs + size).min(base_start + len);
                Ok(Some(Value::Ref(source.subslice_place(cs, ce, false))))
            }
            IterNode::VecIntoIter {
                mut front,
                mut back,
                ..
            } => {
                if front >= back {
                    return Ok(None);
                }
                let item = match self.heap.get_mut(iter_id)? {
                    HeapObj::Iter(IterNode::VecIntoIter {
                        items,
                        front: fs,
                        back: bs,
                    }) => {
                        let idx = if !reverse {
                            let c = front;
                            front += 1;
                            c
                        } else {
                            back -= 1;
                            back
                        };
                        *fs = front;
                        *bs = back;
                        std::mem::replace(&mut items[idx], Value::Unit)
                    }
                    _ => unreachable!(),
                };
                Ok(Some(item))
            }
            IterNode::StrChars {
                src,
                mut front,
                mut back,
            } => {
                if front >= back {
                    return Ok(None);
                }
                let ch = {
                    let s = borrow_str_slice_ref(&self.module, &self.heap, &src)?;
                    let sub = &s[front..back];
                    if !reverse {
                        let c = sub.chars().next().ok_or_else(|| {
                            VmError::InvalidBytecode("StrChars empty".into())
                        })?;
                        front += c.len_utf8();
                        c
                    } else {
                        let c = sub.chars().next_back().ok_or_else(|| {
                            VmError::InvalidBytecode("StrChars empty".into())
                        })?;
                        back -= c.len_utf8();
                        c
                    }
                };
                if let HeapObj::Iter(IterNode::StrChars {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                Ok(Some(Value::Char(ch)))
            }
            IterNode::StrBytes {
                src,
                mut front,
                mut back,
            } => {
                if front >= back {
                    return Ok(None);
                }
                let b = {
                    let s = borrow_str_slice_ref(&self.module, &self.heap, &src)?;
                    if !reverse {
                        let x = s.as_bytes()[front];
                        front += 1;
                        x
                    } else {
                        back -= 1;
                        s.as_bytes()[back]
                    }
                };
                if let HeapObj::Iter(IterNode::StrBytes {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                Ok(Some(Value::U8(b)))
            }
            IterNode::StrLines {
                src,
                mut front,
                mut back,
            } => {
                let step = {
                    let s = borrow_str_slice_ref(&self.module, &self.heap, &src)?;
                    if !reverse {
                        step_lines_front(s, front, back)
                    } else {
                        step_lines_back(s, front, back)
                    }
                };
                let Some((ls, le, next_pos)) = step else {
                    return Ok(None);
                };
                if !reverse {
                    front = next_pos;
                } else {
                    back = next_pos;
                }
                if let HeapObj::Iter(IterNode::StrLines {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                Ok(Some(src.make_subslice_place(ls, le)))
            }
            IterNode::StrSplit {
                src,
                pat,
                mut pos,
                mut finished,
                mut empty_stage,
            } => {
                if finished {
                    return Ok(None);
                }
                let (slice_start, slice_end) = {
                    let s = borrow_str_slice_ref(&self.module, &self.heap, &src)?;
                    match &pat {
                        StrPat::Str(p) if p.is_empty() => {
                            if empty_stage == 0 {
                                empty_stage = 1;
                                (pos, pos)
                            } else if pos < src.base_end {
                                let ch = s[pos..src.base_end].chars().next().unwrap();
                                let old = pos;
                                pos += ch.len_utf8();
                                (old, pos)
                            } else {
                                finished = true;
                                (pos, pos)
                            }
                        }
                        StrPat::Char(c) => {
                            let tail = &s[pos..src.base_end];
                            if let Some(rel) = tail.find(*c) {
                                let abs = pos + rel;
                                let out = (pos, abs);
                                pos = abs + c.len_utf8();
                                out
                            } else {
                                finished = true;
                                (pos, src.base_end)
                            }
                        }
                        StrPat::Str(p) => {
                            let tail = &s[pos..src.base_end];
                            if let Some(rel) = tail.find(p.as_str()) {
                                let abs = pos + rel;
                                let out = (pos, abs);
                                pos = abs + p.len();
                                out
                            } else {
                                finished = true;
                                (pos, src.base_end)
                            }
                        }
                    }
                };
                if let HeapObj::Iter(IterNode::StrSplit {
                    pos: ps,
                    finished: fs,
                    empty_stage: es,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *ps = pos;
                    *fs = finished;
                    *es = empty_stage;
                }
                Ok(Some(src.make_subslice_place(slice_start, slice_end)))
            }
            IterNode::StrRsplit {
                src,
                pat,
                mut end,
                mut finished,
                mut empty_stage,
            } => {
                if finished {
                    return Ok(None);
                }
                let (slice_start, slice_end) = {
                    let s = borrow_str_slice_ref(&self.module, &self.heap, &src)?;
                    match &pat {
                        StrPat::Str(p) if p.is_empty() => {
                            if empty_stage == 0 {
                                empty_stage = 1;
                                (end, end)
                            } else if end > src.base_start {
                                let ch = s[src.base_start..end].chars().next_back().unwrap();
                                let old = end;
                                end -= ch.len_utf8();
                                (end, old)
                            } else {
                                finished = true;
                                (end, end)
                            }
                        }
                        StrPat::Char(c) => {
                            let head = &s[src.base_start..end];
                            if let Some(rel) = head.rfind(*c) {
                                let abs = src.base_start + rel;
                                let out = (abs + c.len_utf8(), end);
                                end = abs;
                                out
                            } else {
                                finished = true;
                                (src.base_start, end)
                            }
                        }
                        StrPat::Str(p) => {
                            let head = &s[src.base_start..end];
                            if let Some(rel) = head.rfind(p.as_str()) {
                                let abs = src.base_start + rel;
                                let out = (abs + p.len(), end);
                                end = abs;
                                out
                            } else {
                                finished = true;
                                (src.base_start, end)
                            }
                        }
                    }
                };
                if let HeapObj::Iter(IterNode::StrRsplit {
                    end: es_end,
                    finished: fs,
                    empty_stage: es,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *es_end = end;
                    *fs = finished;
                    *es = empty_stage;
                }
                Ok(Some(src.make_subslice_place(slice_start, slice_end)))
            }
            IterNode::StrSplitWhitespace {
                src,
                mut front,
                mut back,
            } => {
                let tok = {
                    let s = borrow_str_slice_ref(&self.module, &self.heap, &src)?;
                    if !reverse {
                        let sub = &s[front..back];
                        let trimmed = sub.trim_start();
                        let skip = sub.len() - trimmed.len();
                        front += skip;
                        if front >= back {
                            None
                        } else {
                            let rem = &s[front..back];
                            let tok_len = rem
                                .find(char::is_whitespace)
                                .unwrap_or(rem.len());
                            let start = front;
                            let end = front + tok_len;
                            front = end;
                            Some((start, end))
                        }
                    } else {
                        let sub = &s[front..back];
                        let trimmed = sub.trim_end();
                        back = front + trimmed.len();
                        if front >= back {
                            None
                        } else {
                            let rem = &s[front..back];
                            let tok_start = rem
                                .rfind(char::is_whitespace)
                                .map_or(front, |rel| {
                                    let ch = rem[rel..].chars().next().unwrap();
                                    front + rel + ch.len_utf8()
                                });
                            let end = back;
                            back = tok_start;
                            Some((tok_start, end))
                        }
                    }
                };
                if let HeapObj::Iter(IterNode::StrSplitWhitespace {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                Ok(tok.map(|(a, b)| src.make_subslice_place(a, b)))
            }
            IterNode::MapIter {
                map_hid,
                keys,
                mut front,
                mut back,
                kind,
                ..
            } => {
                if front >= back {
                    return Ok(None);
                }
                if matches!(
                    kind,
                    crate::iter::MapIterKind::Iter | crate::iter::MapIterKind::IterMut
                ) {
                    self.ensure_memory_for_with(
                        BASE_OBJ_BYTES + 2 * SLOT_BYTES,
                        iter_state.map_or(
                            crate::gc::GcExtraRoots::None,
                            crate::gc::GcExtraRoots::Iter,
                        ),
                    )?;
                }
                let idx = if !reverse {
                    let c = front;
                    front += 1;
                    c
                } else {
                    back -= 1;
                    back
                };
                if let HeapObj::Iter(IterNode::MapIter {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                let vk = keys[idx].clone();
                let k_ref = Value::Ref(Place {
                    root: PlaceRoot::Heap(map_hid),
                    proj: vec![Projection::MapEntryKey(vk.clone())],
                    is_mut: false,
                });
                let v_ref = Value::Ref(Place {
                    root: PlaceRoot::Heap(map_hid),
                    proj: vec![Projection::MapKey(vk)],
                    is_mut: matches!(
                        kind,
                        crate::iter::MapIterKind::IterMut | crate::iter::MapIterKind::ValuesMut
                    ),
                });
                let item = match kind {
                    crate::iter::MapIterKind::Keys => k_ref,
                    crate::iter::MapIterKind::Values | crate::iter::MapIterKind::ValuesMut => v_ref,
                    crate::iter::MapIterKind::Iter | crate::iter::MapIterKind::IterMut => {
                        let thid = self.alloc_obj(HeapObj::Tuple(vec![k_ref, v_ref]))?;
                        Value::Heap(thid)
                    }
                };
                Ok(Some(item))
            }
            IterNode::MapIntoIter {
                mut front,
                mut back,
                kind,
                ..
            } => {
                if front >= back {
                    return Ok(None);
                }
                if matches!(kind, crate::iter::MapIntoKind::Entries) {
                    self.ensure_memory_for_with(
                        BASE_OBJ_BYTES + 2 * SLOT_BYTES,
                        iter_state.map_or(
                            crate::gc::GcExtraRoots::None,
                            crate::gc::GcExtraRoots::Iter,
                        ),
                    )?;
                }
                let (k, v) = match self.heap.get_mut(iter_id)? {
                    HeapObj::Iter(IterNode::MapIntoIter {
                        entries,
                        front: fs,
                        back: bs,
                        ..
                    }) => {
                        let idx = if !reverse {
                            let c = front;
                            front += 1;
                            c
                        } else {
                            back -= 1;
                            back
                        };
                        *fs = front;
                        *bs = back;
                        std::mem::replace(&mut entries[idx], (Value::Unit, Value::Unit))
                    }
                    _ => unreachable!(),
                };
                let item = match kind {
                    crate::iter::MapIntoKind::Keys => {
                        self.heap.drop_value(v)?;
                        k
                    }
                    crate::iter::MapIntoKind::Values => {
                        self.heap.drop_value(k)?;
                        v
                    }
                    crate::iter::MapIntoKind::Entries => {
                        Value::Heap(self.alloc_obj(HeapObj::Tuple(vec![k, v]))?)
                    }
                };
                Ok(Some(item))
            }
            IterNode::SetIter {
                set_hid,
                keys,
                mut front,
                mut back,
                ..
            } => {
                if front >= back {
                    return Ok(None);
                }
                let idx = if !reverse {
                    let c = front;
                    front += 1;
                    c
                } else {
                    back -= 1;
                    back
                };
                if let HeapObj::Iter(IterNode::SetIter {
                    front: fs,
                    back: bs,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *fs = front;
                    *bs = back;
                }
                Ok(Some(Value::Ref(Place {
                    root: PlaceRoot::Heap(set_hid),
                    proj: vec![Projection::MapKey(keys[idx].clone())],
                    is_mut: false,
                })))
            }
            IterNode::SetIntoIter {
                mut front,
                mut back,
                ..
            } => {
                if front >= back {
                    return Ok(None);
                }
                let item = match self.heap.get_mut(iter_id)? {
                    HeapObj::Iter(IterNode::SetIntoIter {
                        items,
                        front: fs,
                        back: bs,
                    }) => {
                        let idx = if !reverse {
                            let c = front;
                            front += 1;
                            c
                        } else {
                            back -= 1;
                            back
                        };
                        *fs = front;
                        *bs = back;
                        std::mem::replace(&mut items[idx], Value::Unit)
                    }
                    _ => unreachable!(),
                };
                Ok(Some(item))
            }
            IterNode::OptionIter {
                opt_hid,
                yielded,
                is_mut,
            } => {
                if yielded {
                    return Ok(None);
                }
                if let HeapObj::Iter(IterNode::OptionIter { yielded: ys, .. }) =
                    self.heap.get_mut(iter_id)?
                {
                    *ys = true;
                }
                match self.heap.get(opt_hid)? {
                    HeapObj::Option(Some(_)) => Ok(Some(Value::Ref(Place {
                        root: PlaceRoot::Heap(opt_hid),
                        proj: vec![Projection::Field(0)],
                        is_mut,
                    }))),
                    HeapObj::Option(None) => Ok(None),
                    other => Err(VmError::InvalidBytecode(format!(
                        "OptionIter target {other:?}"
                    ))),
                }
            }
            IterNode::OptionIntoIter { .. } => match self.heap.get_mut(iter_id)? {
                HeapObj::Iter(IterNode::OptionIntoIter { item }) => Ok(item.take()),
                _ => unreachable!(),
            },
            IterNode::Range {
                mut cur_front,
                mut cur_back,
                ty,
                mut empty,
            } => {
                if empty {
                    return Ok(None);
                }
                let val = if ty == ScalarTy::U128 {
                    let mut uf = cur_front as u128;
                    let mut ub = cur_back as u128;
                    if !reverse {
                        let out = Value::U128(uf);
                        if uf >= ub {
                            empty = true;
                        } else {
                            uf = uf.wrapping_add(1);
                            cur_front = uf as i128;
                        }
                        out
                    } else {
                        let out = Value::U128(ub);
                        if uf >= ub {
                            empty = true;
                        } else {
                            ub = ub.wrapping_sub(1);
                            cur_back = ub as i128;
                        }
                        out
                    }
                } else if !reverse {
                    let v = int_value_for_scalar(cur_front, ty)?;
                    if cur_front >= cur_back {
                        empty = true;
                    } else {
                        cur_front += 1;
                    }
                    v
                } else {
                    let v = int_value_for_scalar(cur_back, ty)?;
                    if cur_front >= cur_back {
                        empty = true;
                    } else {
                        cur_back -= 1;
                    }
                    v
                };
                if let HeapObj::Iter(IterNode::Range {
                    cur_front: cf,
                    cur_back: cb,
                    empty: em,
                    ..
                }) = self.heap.get_mut(iter_id)?
                {
                    *cf = cur_front;
                    *cb = cur_back;
                    *em = empty;
                }
                Ok(Some(val))
            }
            IterNode::Once { .. } => match self.heap.get_mut(iter_id)? {
                HeapObj::Iter(IterNode::Once { item }) => Ok(item.take()),
                _ => unreachable!(),
            },
            IterNode::Repeat { item } => {
                self.charge_fuel(1)?;
                if matches!(item, Value::Heap(_)) {
                    self.maybe_gc_with(iter_state.map_or(
                        crate::gc::GcExtraRoots::None,
                        crate::gc::GcExtraRoots::Iter,
                    ))?;
                }
                let cloned = self.clone_val_deep(&item)?;
                Ok(Some(cloned))
            }
            IterNode::Empty => Ok(None),
            other => Err(VmError::InvalidBytecode(format!(
                "step_source_iter called on adapter {other:?}"
            ))),
        }
    }

    // ── Non-Recursive `sort_by` & `sort_by_key` ──────────────────────────────

    fn init_sort_by(
        &mut self,
        dst: Reg,
        target: MutSliceTarget,
        closure: Value,
    ) -> Result<(), VmError> {
        let len = target.end.saturating_sub(target.start);
        if len <= 1 {
            return self.write_current_reg(dst, Value::Unit);
        }
        let needed = (len as u64)
            .saturating_mul(SLOT_BYTES)
            .saturating_add(BASE_OBJ_BYTES);
        self.ensure_memory_for_with(
            needed,
            crate::gc::GcExtraRoots::Values(std::slice::from_ref(&closure)),
        )?;
        let items = match self.heap.get(target.hid)? {
            HeapObj::Vec(v) | HeapObj::Array(v) => v[target.start..target.end].to_vec(),
            other => return Err(VmError::InvalidBytecode(format!("sort_by on {other:?}"))),
        };
        let items_hid = self.alloc_obj(HeapObj::Vec(items))?;
        let top_idx = self.frames.len() - 1;
        self.frames[top_idx].active_sort_by = Some(SortByState {
            dst,
            target,
            closure,
            items_hid,
            len,
            indices: (0..len).collect(),
            scratch: vec![0; len],
            width: 1,
            start: 0,
            mid: 0,
            end: 0,
            i: 0,
            j: 0,
            k: 0,
            phase: SortByPhase::InitRun,
            last_cmp: None,
        });
        Ok(())
    }

    fn drive_active_sort_by(&mut self) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        loop {
            self.charge_fuel(1)?;
            let Some(mut sb) = self.frames[top_idx].active_sort_by.take() else {
                return Ok(());
            };
            match sb.phase {
                SortByPhase::InitRun => {
                    if sb.width >= sb.len {
                        // Done sorting! Permute back into `sb.target`.
                        let orig_items = match self.heap.get(sb.items_hid)? {
                            HeapObj::Vec(v) => v.clone(),
                            _ => unreachable!(),
                        };
                        match self.heap.get_mut(sb.target.hid)? {
                            HeapObj::Vec(v) | HeapObj::Array(v) => {
                                for (out_i, &src_i) in sb.indices.iter().enumerate() {
                                    v[sb.target.start + out_i] = orig_items[src_i].clone();
                                }
                            }
                            _ => unreachable!(),
                        }
                        self.heap.sync_slot_cost(sb.target.hid)?;
                        return self.write_current_reg(sb.dst, Value::Unit);
                    }
                    if sb.start >= sb.len {
                        sb.indices = sb.scratch.clone();
                        sb.width *= 2;
                        sb.start = 0;
                        self.frames[top_idx].active_sort_by = Some(sb);
                        continue;
                    }
                    sb.mid = (sb.start + sb.width).min(sb.len);
                    sb.end = (sb.start + sb.width * 2).min(sb.len);
                    sb.i = sb.start;
                    sb.j = sb.mid;
                    sb.k = sb.start;
                    sb.phase = SortByPhase::WaitCmp;
                    sb.last_cmp = None;
                }
                SortByPhase::WaitCmp => {
                    if let Some(ord) = sb.last_cmp.take() {
                        if ord != OrderingVal::Greater {
                            sb.scratch[sb.k] = sb.indices[sb.i];
                            sb.i += 1;
                        } else {
                            sb.scratch[sb.k] = sb.indices[sb.j];
                            sb.j += 1;
                        }
                        sb.k += 1;
                    }
                }
            }

            if sb.i < sb.mid && sb.j < sb.end {
                let lhs_ref = Value::Ref(Place {
                    root: PlaceRoot::Heap(sb.items_hid),
                    proj: vec![Projection::Index(sb.indices[sb.i])],
                    is_mut: false,
                });
                let rhs_ref = Value::Ref(Place {
                    root: PlaceRoot::Heap(sb.items_hid),
                    proj: vec![Projection::Index(sb.indices[sb.j])],
                    is_mut: false,
                });
                let closure = sb.closure.clone();
                self.frames[top_idx].active_sort_by = Some(sb);
                return self.invoke_closure_val(
                    closure,
                    vec![lhs_ref, rhs_ref],
                    ReturnTarget::SortByCmp,
                );
            }

            while sb.i < sb.mid {
                sb.scratch[sb.k] = sb.indices[sb.i];
                sb.i += 1;
                sb.k += 1;
            }
            while sb.j < sb.end {
                sb.scratch[sb.k] = sb.indices[sb.j];
                sb.j += 1;
                sb.k += 1;
            }
            sb.start = sb.end;
            sb.phase = SortByPhase::InitRun;
            self.frames[top_idx].active_sort_by = Some(sb);
        }
    }

    fn init_sort_by_key(
        &mut self,
        dst: Reg,
        target: MutSliceTarget,
        closure: Value,
    ) -> Result<(), VmError> {
        let len = target.end.saturating_sub(target.start);
        if len <= 1 {
            return self.write_current_reg(dst, Value::Unit);
        }
        let needed = (len as u64)
            .saturating_mul(SLOT_BYTES)
            .saturating_add(BASE_OBJ_BYTES);
        self.ensure_memory_for_with(
            needed,
            crate::gc::GcExtraRoots::Values(std::slice::from_ref(&closure)),
        )?;
        let items = match self.heap.get(target.hid)? {
            HeapObj::Vec(v) | HeapObj::Array(v) => v[target.start..target.end].to_vec(),
            other => return Err(VmError::InvalidBytecode(format!("sort_by_key on {other:?}"))),
        };
        let items_hid = self.alloc_obj(HeapObj::Vec(items))?;
        let top_idx = self.frames.len() - 1;
        self.frames[top_idx].active_sort_key = Some(SortKeyState {
            dst,
            target,
            closure,
            items_hid,
            len,
            next_idx: 0,
            keys: Vec::with_capacity(len),
        });
        Ok(())
    }

    fn drive_active_sort_key(&mut self) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        let Some(mut sk) = self.frames[top_idx].active_sort_key.take() else {
            return Ok(());
        };
        if sk.next_idx < sk.len {
            let idx = sk.next_idx;
            sk.next_idx += 1;
            let elem_ref = Value::Ref(Place {
                root: PlaceRoot::Heap(sk.items_hid),
                proj: vec![Projection::Index(idx)],
                is_mut: false,
            });
            let closure = sk.closure.clone();
            self.frames[top_idx].active_sort_key = Some(sk);
            return self.invoke_closure_val(closure, vec![elem_ref], ReturnTarget::SortByKeyEval);
        }

        // All keys collected — charge sort fuel & precheck before sorting and writing back!
        let n = sk.len;
        let sort_fuel = ((n as u64) * ((n as u64).ilog2() as u64 + 1)) / 2;
        if let Err(err) = self.charge_fuel(sort_fuel) {
            if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                self.frames[top_idx].active_sort_key = Some(sk);
            }
            return Err(err);
        }
        let mut a: Vec<usize> = (0..n).collect();
        let mut b = vec![0usize; n];
        let mut width = 1usize;
        let mut from_a = true;
        {
            let locals = ReadonlyLocals {
                frames: &self.frames,
            };
            while width < n {
                let (src, dst_slice) = if from_a { (&a, &mut b) } else { (&b, &mut a) };
                let mut start = 0usize;
                while start < n {
                    let mid = (start + width).min(n);
                    let end = (start + width * 2).min(n);
                    let mut i = start;
                    let mut j = mid;
                    let mut k = start;
                    while i < mid && j < end {
                        let ord = crate::format_and_traits::val_cmp(
                            &self.module,
                            &self.heap,
                            &locals,
                            &sk.keys[src[i]],
                            &sk.keys[src[j]],
                        )?;
                        if ord != Ordering::Greater {
                            dst_slice[k] = src[i];
                            i += 1;
                        } else {
                            dst_slice[k] = src[j];
                            j += 1;
                        }
                        k += 1;
                    }
                    while i < mid {
                        dst_slice[k] = src[i];
                        i += 1;
                        k += 1;
                    }
                    while j < end {
                        dst_slice[k] = src[j];
                        j += 1;
                        k += 1;
                    }
                    start = end;
                }
                from_a = !from_a;
                width *= 2;
            }
        }
        let sorted_indices = if from_a { a } else { b };
        let orig_items = match self.heap.get(sk.items_hid)? {
            HeapObj::Vec(v) => v.clone(),
            _ => unreachable!(),
        };
        match self.heap.get_mut(sk.target.hid)? {
            HeapObj::Vec(v) | HeapObj::Array(v) => {
                for (out_i, &src_i) in sorted_indices.iter().enumerate() {
                    v[sk.target.start + out_i] = orig_items[src_i].clone();
                }
            }
            _ => unreachable!(),
        }
        self.heap.sync_slot_cost(sk.target.hid)?;
        self.write_current_reg(sk.dst, Value::Unit)
    }

    fn start_pending_fn_future(
        &mut self,
        fn_idx: FnIdx,
        captures: Vec<ClosureCapture>,
        args: Vec<Value>,
        return_target: ReturnTarget,
    ) -> Result<(), VmError> {
        if self.frames.len() >= self.limits.max_recursion_depth {
            return Err(VmError::Limit(LimitKind::RecursionDepth));
        }
        let fdesc = self.module.functions.get(fn_idx as usize).ok_or_else(|| {
            VmError::InvalidBytecode(format!("invalid fn_idx {fn_idx}"))
        })?;
        let mut regs = vec![Value::Unit; fdesc.reg_count as usize];
        let mut aliases = vec![None; fdesc.reg_count as usize];
        let cap_cnt = fdesc.capture_count as usize;
        for (i, cap) in captures.into_iter().enumerate() {
            if i < regs.len() {
                match cap {
                    ClosureCapture::Owned(v) => regs[i] = v,
                    ClosureCapture::Ref(p) => aliases[i] = Some(p),
                }
            }
        }
        for (i, arg) in args.into_iter().enumerate() {
            let reg_idx = if fdesc.is_closure { cap_cnt + i } else { i };
            if let Some(slot) = regs.get_mut(reg_idx) {
                *slot = arg;
            }
        }
        if let Some(stats) = self.fn_fuel_stats.get_mut(fn_idx as usize) {
            stats.calls += 1;
        }
        self.frames.push(CallFrame {
            fn_idx,
            pc: 0,
            regs,
            capture_aliases: aliases,
            return_target,
            fn_fuel: 0,
            active_iter: None,
            active_fmt: None,
            active_sort_by: None,
            active_sort_key: None,
            active_join: None,
        });
        Ok(())
    }

    fn join_any_needed_bytes(slots_len: usize) -> u64 {
        BASE_OBJ_BYTES
            .saturating_mul(3)
            .saturating_add((slots_len.saturating_add(4) as u64).saturating_mul(SLOT_BYTES))
    }

    fn finish_join_any_from_slot(
        &mut self,
        join: JoinEvalState,
        winner_idx: usize,
        winner_val: Value,
    ) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        let fid = *join.slots.get(winner_idx).ok_or_else(|| {
            VmError::InvalidBytecode("join_any winner index out of bounds".into())
        })?;
        let needed = Self::join_any_needed_bytes(join.slots.len());
        if let Err(err) = self.ensure_memory_for_with(
            needed,
            crate::gc::GcExtraRoots::Join(&join, Some(&winner_val)),
        ) {
            if let Ok(HeapObj::Future(st)) = self.heap.get_mut(fid) {
                *st = FutureState::Ready(winner_val);
            }
            if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                self.frames[top_idx].active_join = Some(join);
            }
            return Err(err);
        }
        if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
            *st = FutureState::Completed;
        }
        self.finish_join_any(join, winner_idx, winner_val)
    }

    fn finish_join_any(
        &mut self,
        mut join: JoinEvalState,
        winner_idx: usize,
        winner_val: Value,
    ) -> Result<(), VmError> {
        let top_idx = self.frames.len() - 1;
        if winner_idx >= join.slots.len() {
            return Err(VmError::InvalidBytecode("join_any winner index out of bounds".into()));
        }
        let needed = Self::join_any_needed_bytes(join.slots.len());
        if let Err(err) = self.ensure_memory_for_with(
            needed,
            crate::gc::GcExtraRoots::Join(&join, Some(&winner_val)),
        ) {
            if matches!(err, VmError::Limit(LimitKind::Fuel | LimitKind::Memory)) {
                self.frames[top_idx].active_join = Some(join);
            }
            return Err(err);
        }
        let _ = join.slots.remove(winner_idx);
        let remaining: Vec<Value> = join.slots.into_iter().map(Value::Heap).collect();
        let rem_hid = self.alloc_obj(HeapObj::Vec(remaining))?;
        let tup_hid = self.alloc_obj(HeapObj::Tuple(vec![
            Value::Usize(winner_idx as u64),
            winner_val,
            Value::Heap(rem_hid),
        ]))?;
        let res_val = alloc_result_ok_gc(&mut GcHeapMut::new(&mut self.heap, &mut self.gc), Value::Heap(tup_hid))?;
        self.write_current_reg(join.dst, res_val)
    }

    fn yield_join_slot_after_host_call(&mut self) -> Result<(), VmError> {
        for idx in (0..self.frames.len()).rev() {
            if let ReturnTarget::JoinSlot {
                join_frame_idx,
                slot_idx,
            } = self.frames[idx].return_target
            {
                let _ = idx;
                return self.yield_join_slice(join_frame_idx, slot_idx);
            }
        }
        Ok(())
    }

    fn yield_join_slice(&mut self, join_frame_idx: usize, slot_idx: usize) -> Result<(), VmError> {
        let fid = self
            .frames
            .get(join_frame_idx)
            .and_then(|f| f.active_join.as_ref())
            .and_then(|j| j.slots.get(slot_idx).copied())
            .ok_or_else(|| VmError::InvalidBytecode("JoinSlot out of bounds".into()))?;
        let slice = self.frames.split_off(join_frame_idx + 1);
        if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
            *st = FutureState::Suspended {
                base_frame_idx: join_frame_idx + 1,
                frames: slice,
            };
        }
        if let Some(ref mut j) = self.frames[join_frame_idx].active_join {
            j.cursor += 1;
        }
        Ok(())
    }

    fn drive_active_join(&mut self) -> Result<(), VmError> {
        self.charge_fuel(1)?;
        let top_idx = self.frames.len() - 1;
        let Some(mut join) = self.frames[top_idx].active_join.take() else {
            return Ok(());
        };
        loop {
            while join.cursor < join.slots.len() && join.results[join.cursor].is_some() {
                join.cursor += 1;
            }
            if join.cursor >= join.slots.len() {
                if !join.is_any && join.results.iter().all(Option::is_some) {
                    let needed = (join.results.len() as u64)
                        .saturating_mul(SLOT_BYTES)
                        .saturating_add(BASE_OBJ_BYTES);
                    if let Err(err) = self.ensure_memory_for_with(
                        needed,
                        crate::gc::GcExtraRoots::Join(&join, None),
                    ) {
                        self.frames[top_idx].active_join = Some(join);
                        return Err(err);
                    }
                    let vals: Vec<Value> = join
                        .results
                        .into_iter()
                        .map(|o| o.expect("completed slot"))
                        .collect();
                    let vhid = self.alloc_obj(HeapObj::Vec(vals))?;
                    return self.write_current_reg(join.dst, Value::Heap(vhid));
                }
                join.cursor = 0;
                if let ReturnTarget::JoinSlot {
                    join_frame_idx,
                    slot_idx,
                } = self.frames[top_idx].return_target
                {
                    self.frames[top_idx].active_join = Some(join);
                    return self.yield_join_slice(join_frame_idx, slot_idx);
                }
                continue;
            }

            let cur = join.cursor;
            let fid = join.slots[cur];
            let state = match self.heap.get(fid)? {
                HeapObj::Future(st) => st.clone(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "JoinFutures slot is not Future: {other:?}"
                    )));
                }
            };
            match state {
                FutureState::Ready(val) => {
                    if join.is_any {
                        let needed = Self::join_any_needed_bytes(join.slots.len());
                        if let Err(err) = self.ensure_memory_for_with(
                            needed,
                            crate::gc::GcExtraRoots::Join(&join, Some(&val)),
                        ) {
                            self.frames[top_idx].active_join = Some(join);
                            return Err(err);
                        }
                        if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                            *st = FutureState::Completed;
                        }
                        return self.finish_join_any(join, cur, val);
                    }
                    if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                        *st = FutureState::Completed;
                    }
                    join.results[cur] = Some(val);
                    join.cursor += 1;
                }
                FutureState::PendingFn {
                    fn_idx,
                    captures,
                    args,
                } => {
                    if self.frames.len() >= self.limits.max_recursion_depth {
                        self.frames[top_idx].active_join = Some(join);
                        return Err(VmError::Limit(LimitKind::RecursionDepth));
                    }
                    if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                        *st = FutureState::AwaitingCapReply;
                    }
                    self.frames[top_idx].active_join = Some(join);
                    return self.start_pending_fn_future(
                        fn_idx,
                        captures,
                        args,
                        ReturnTarget::JoinSlot {
                            join_frame_idx: top_idx,
                            slot_idx: cur,
                        },
                    );
                }
                FutureState::Suspended {
                    base_frame_idx,
                    mut frames,
                } => {
                    if self.frames.len() + frames.len() > self.limits.max_recursion_depth {
                        self.frames[top_idx].active_join = Some(join);
                        return Err(VmError::Limit(LimitKind::RecursionDepth));
                    }
                    let new_base = self.frames.len();
                    if let Err(err) =
                        self.rebase_suspended_frames(&mut frames, base_frame_idx, new_base)
                    {
                        self.frames[top_idx].active_join = Some(join);
                        return Err(err);
                    }
                    if let Some(first) = frames.first_mut() {
                        first.return_target = ReturnTarget::JoinSlot {
                            join_frame_idx: top_idx,
                            slot_idx: cur,
                        };
                    }
                    if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                        *st = FutureState::AwaitingCapReply;
                    }
                    self.frames[top_idx].active_join = Some(join);
                    self.frames.extend(frames);
                    return Ok(());
                }
                FutureState::PendingCapCall {
                    receiver,
                    cap_type,
                    method,
                    host_method,
                    args,
                } => {
                    self.frames[top_idx].active_join = Some(join);
                    let scratch_reg = self.frames[top_idx].regs.len() as Reg;
                    self.frames[top_idx].regs.push(Value::Unit);
                    let call_res = self.exec_cap_call(
                        scratch_reg,
                        receiver.as_ref(),
                        &cap_type,
                        &method,
                        host_method.as_deref(),
                        true,
                        &args,
                    );
                    let sync_val = self.frames[top_idx].regs.pop().unwrap_or(Value::Unit);
                    call_res?;
                    if let Some(mut p) = self.pending_host_call.take() {
                        if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                            *st = FutureState::AwaitingCapReply;
                        }
                        p.kind = PendingHostCallKind::JoinCapReply {
                            future_id: fid,
                            join_frame_idx: top_idx,
                            inner: Box::new(p.kind),
                        };
                        self.pending_host_call = Some(p);
                        return Ok(());
                    }
                    join = self.frames[top_idx].active_join.take().ok_or_else(|| {
                        VmError::InvalidBytecode("active_join vanished during PendingCapCall".into())
                    })?;
                    if join.is_any {
                        let needed = Self::join_any_needed_bytes(join.slots.len());
                        if let Err(err) = self.ensure_memory_for_with(
                            needed,
                            crate::gc::GcExtraRoots::Join(&join, Some(&sync_val)),
                        ) {
                            if let Ok(HeapObj::Future(st)) = self.heap.get_mut(fid) {
                                *st = FutureState::Ready(sync_val);
                            }
                            self.frames[top_idx].active_join = Some(join);
                            return Err(err);
                        }
                        if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                            *st = FutureState::Completed;
                        }
                        return self.finish_join_any(join, cur, sync_val);
                    }
                    if let HeapObj::Future(st) = self.heap.get_mut(fid)? {
                        *st = FutureState::Completed;
                    }
                    join.results[cur] = Some(sync_val);
                    join.cursor += 1;
                }
                FutureState::AwaitingCapReply | FutureState::Completed => {
                    return Err(vm_panic("`async fn` resumed after completion"));
                }
            }
        }
    }

    fn rebase_suspended_frames(
        &mut self,
        frames: &mut [CallFrame],
        old_base: usize,
        new_base: usize,
    ) -> Result<(), VmError> {
        crate::gc::rebase_suspended_frames(&mut self.heap, frames, old_base, new_base)
    }
}

// ── Free VM Semantics Helpers ─────────────────────────────────────────────

fn map_schema_decode<T>(res: Result<T, ReplyDecodeError>) -> Result<Result<T, TineError>, VmError> {
    match res {
        Ok(v) => Ok(Ok(v)),
        Err(ReplyDecodeError::BadReply(msg)) => Err(VmError::BadReply(msg)),
        Err(e @ ReplyDecodeError::GuestError { .. }) => Ok(Err(e.into_tine_error())),
    }
}

fn parse_bound_u64(v: &JsonValue) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        Some(u)
    } else if let Some(s) = v.as_str() {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

fn extract_rand_range_bounds(args: &JsonValue) -> Option<(u64, u64)> {
    let low = parse_bound_u64(&args["low"])?;
    let high = parse_bound_u64(&args["high"])?;
    Some((low, high))
}

fn is_sync_iter_node(node: &IterNode) -> bool {
    matches!(
        node,
        IterNode::SliceIter { .. }
            | IterNode::SliceWindows { .. }
            | IterNode::SliceChunks { .. }
            | IterNode::VecIntoIter { .. }
            | IterNode::StrChars { .. }
            | IterNode::StrBytes { .. }
            | IterNode::StrLines { .. }
            | IterNode::StrSplit { .. }
            | IterNode::StrRsplit { .. }
            | IterNode::StrSplitWhitespace { .. }
            | IterNode::MapIter { .. }
            | IterNode::MapIntoIter { .. }
            | IterNode::SetIter { .. }
            | IterNode::SetIntoIter { .. }
            | IterNode::OptionIter { .. }
            | IterNode::OptionIntoIter { .. }
            | IterNode::Range { .. }
            | IterNode::Once { .. }
            | IterNode::Repeat { .. }
            | IterNode::Empty
    )
}

fn estimate_builtin_alloc_bytes(path: &str, args: &[Value]) -> Option<u64> {
    match path {
        "String::with_capacity" => args
            .first()
            .and_then(Value::as_usize)
            .map(|c| (c as u64).saturating_add(BASE_OBJ_BYTES)),
        "Vec::with_capacity" => args
            .first()
            .and_then(Value::as_usize)
            .map(|c| (c as u64).saturating_mul(SLOT_BYTES).saturating_add(BASE_OBJ_BYTES)),
        "HashMap::with_capacity" => args
            .first()
            .and_then(Value::as_usize)
            .map(|c| (c as u64).saturating_mul(56).saturating_add(32)),
        "HashSet::with_capacity" => args
            .first()
            .and_then(Value::as_usize)
            .map(|c| (c as u64).saturating_mul(40).saturating_add(32)),
        _ => None,
    }
}

fn estimate_method_alloc_bytes(owner: &str, method: &str, args: &[Value]) -> Option<u64> {
    match (owner, method) {
        ("String" | "str", "repeat") => args
            .first()
            .and_then(Value::as_usize)
            .map(|c| (c as u64).saturating_add(BASE_OBJ_BYTES)),
        ("Vec", "resize") => args
            .first()
            .and_then(Value::as_usize)
            .map(|c| (c as u64).saturating_mul(SLOT_BYTES).saturating_add(BASE_OBJ_BYTES)),
        (_, "clone") | ("Slice", "to_vec" | "join") | ("ToOwned", "to_owned") => {
            Some(BASE_OBJ_BYTES)
        }
        _ => None,
    }
}

fn as_usize_vm(val: &Value, what: &str) -> Result<usize, VmError> {
    match val {
        Value::Usize(u) => Ok(*u as usize),
        Value::U64(u) => Ok(*u as usize),
        Value::U32(u) => Ok(*u as usize),
        Value::U8(u) => Ok(*u as usize),
        other => Err(VmError::InvalidBytecode(format!(
            "expected usize for {what}, got {other:?}"
        ))),
    }
}

fn as_u64_vm(val: &Value, what: &str) -> Result<u64, VmError> {
    match val {
        Value::U64(u) | Value::Usize(u) => Ok(*u),
        Value::U32(u) => Ok(*u as u64),
        Value::U8(u) => Ok(*u as u64),
        other => Err(VmError::InvalidBytecode(format!(
            "expected u64 for {what}, got {other:?}"
        ))),
    }
}

fn peel_val_ref(
    module: &BcModule,
    heap: &MeteredHeap,
    frames: &[CallFrame],
    val: &Value,
) -> Result<Value, VmError> {
    let locals = ReadonlyLocals { frames };
    let mut cur = val.clone();
    for _ in 0..16 {
        match &cur {
            Value::Ref(p) => {
                if p.proj
                    .iter()
                    .any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
                    || matches!(
                        p.root,
                        PlaceRoot::StaticStr(_)
                            | PlaceRoot::StaticBytes(_)
                            | PlaceRoot::StaticJsonNull
                    )
                {
                    return Ok(cur);
                }
                let next = read_place_value(module, heap, &locals, p)?;
                if next == cur {
                    return Ok(cur);
                }
                cur = next;
            }
            Value::Rc(hid) => {
                if let HeapObj::RcBox {
                    val: Some(inner), ..
                } = heap.get(*hid)?
                {
                    cur = inner.clone();
                } else {
                    return Ok(cur);
                }
            }
            Value::RefGuard(ghid) => {
                if let HeapObj::RefGuard { cell_hid, .. } = heap.get(*ghid)?
                    && let HeapObj::RefCell { val, .. } = heap.get(*cell_hid)?
                {
                    cur = val.clone();
                } else {
                    return Ok(cur);
                }
            }
            Value::Heap(hid) => {
                if let HeapObj::Box(inner) = heap.get(*hid)? {
                    cur = inner.clone();
                } else {
                    return Ok(cur);
                }
            }
            _ => return Ok(cur),
        }
    }
    Err(VmError::Limit(LimitKind::RecursionDepth))
}

fn borrow_str_slice_ref<'a>(
    module: &'a BcModule,
    heap: &'a MeteredHeap,
    src: &StrSliceRef,
) -> Result<&'a str, VmError> {
    match &src.root {
        PlaceRoot::StaticStr(idx) => module
            .strings
            .get(*idx as usize)
            .map(String::as_str)
            .ok_or_else(|| VmError::InvalidBytecode("invalid string pool idx".into())),
        PlaceRoot::Heap(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(s.as_str()),
            _ => Err(VmError::InvalidBytecode("StrSliceRef not String".into())),
        },
        other => Err(VmError::InvalidBytecode(format!(
            "invalid StrSliceRef root {other:?}"
        ))),
    }
}

fn resolve_concrete_range_bounds(
    start: Option<usize>,
    end: Option<usize>,
    inclusive: bool,
    len: usize,
) -> Result<(usize, usize), VmError> {
    let s = start.unwrap_or(0);
    let e = match end {
        Some(raw_e) => {
            if inclusive {
                raw_e
                    .checked_add(1)
                    .ok_or_else(|| vm_panic("attempt to add with overflow"))?
            } else {
                raw_e
            }
        }
        None => len,
    };
    if s > len {
        return Err(vm_panic(format!(
            "range start index {s} out of range for slice of length {len}"
        )));
    }
    if e > len {
        return Err(vm_panic(format!(
            "range end index {e} out of range for slice of length {len}"
        )));
    }
    if s > e {
        return Err(vm_panic(format!(
            "slice index starts at {s} but ends at {e}"
        )));
    }
    Ok((s, e))
}

fn extract_cap_id(
    module: &BcModule,
    heap: &MeteredHeap,
    frames: &[CallFrame],
    val: Option<&Value>,
) -> Result<CapId, VmError> {
    let Some(v) = val else {
        return Err(VmError::InvalidBytecode("missing capability receiver".into()));
    };
    let peeled = peel_val_ref(module, heap, frames, v)?;
    match peeled {
        Value::Cap(cid) => Ok(cid),
        other => Err(VmError::InvalidBytecode(format!(
            "expected capability handle, got {other:?}"
        ))),
    }
}

fn extract_agent_handle_id(
    module: &BcModule,
    heap: &MeteredHeap,
    frames: &[CallFrame],
    caps: &CapTable,
    val: &Value,
) -> Result<String, VmError> {
    let peeled = peel_val_ref(module, heap, frames, val)?;
    let Value::Cap(cid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "expected AgentHandle, got {peeled:?}"
        )));
    };
    match caps.get(cid)? {
        CapEntry::AgentHandle { id } => Ok(id.clone()),
        other => Err(VmError::InvalidBytecode(format!(
            "expected AgentHandle, got {other:?}"
        ))),
    }
}

fn extract_agent_handles_vec(
    module: &BcModule,
    heap: &MeteredHeap,
    frames: &[CallFrame],
    val: &Value,
) -> Result<Vec<CapId>, VmError> {
    let peeled = peel_val_ref(module, heap, frames, val)?;
    let Value::Heap(vhid) = peeled else {
        return Err(VmError::InvalidBytecode("expected Vec<AgentHandle>".into()));
    };
    let HeapObj::Vec(items) = heap.get(vhid)? else {
        return Err(VmError::InvalidBytecode("expected Vec<AgentHandle>".into()));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(extract_cap_id(module, heap, frames, Some(item))?);
    }
    Ok(out)
}

fn extract_futures_vec(
    module: &BcModule,
    heap: &MeteredHeap,
    frames: &[CallFrame],
    val: &Value,
) -> Result<Vec<HeapId>, VmError> {
    let peeled = peel_val_ref(module, heap, frames, val)?;
    let Value::Heap(vhid) = peeled else {
        return Err(VmError::InvalidBytecode("expected Vec<Future>".into()));
    };
    let HeapObj::Vec(items) = heap.get(vhid)? else {
        return Err(VmError::InvalidBytecode("expected Vec<Future>".into()));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let p = peel_val_ref(module, heap, frames, item)?;
        let Value::Heap(fid) = p else {
            return Err(VmError::InvalidBytecode(format!("expected Future in Vec, got {p:?}")));
        };
        if !matches!(heap.get(fid)?, HeapObj::Future(_)) {
            return Err(VmError::InvalidBytecode("expected HeapObj::Future".into()));
        }
        out.push(fid);
    }
    Ok(out)
}

fn task_val_to_json(
    module: &BcModule,
    heap: &MeteredHeap,
    frames: &[CallFrame],
    task_val: &Value,
) -> Result<JsonValue, VmError> {
    let Value::Heap(thid) = task_val else {
        return Err(VmError::InvalidBytecode("expected Task heap obj".into()));
    };
    let HeapObj::CapStruct { fields, .. } = heap.get(*thid)? else {
        return Err(VmError::InvalidBytecode("expected Task CapStruct".into()));
    };
    let locals = ReadonlyLocals { frames };
    let mut obj = BTreeMap::new();
    let prompt_val = fields.get("prompt").cloned().unwrap_or(Value::Unit);
    let prompt = read_str(module, heap, &locals, &prompt_val)?.to_string();
    obj.insert("prompt".to_string(), JsonValue::String(prompt));

    if let Some(Value::Heap(ohid)) = fields.get("budget_microusd")
        && let HeapObj::Option(Some(Value::U64(b))) = heap.get(*ohid)?
    {
        obj.insert(
            "budget_microusd".to_string(),
            crate::json_conv::u64_to_wire_json(*b),
        );
    }
    if let Some(Value::Heap(ohid)) = fields.get("profile")
        && let HeapObj::Option(Some(pv)) = heap.get(*ohid)?
    {
        let p = read_str(module, heap, &locals, pv)?.to_string();
        obj.insert("profile".to_string(), JsonValue::String(p));
    }

    let mut grants_json = Vec::new();
    if let Some(Value::Heap(ghid)) = fields.get("grants")
        && let HeapObj::Vec(gs) = heap.get(*ghid)?
    {
        for gv in gs {
            if let Value::Heap(item_h) = gv
                && let HeapObj::Grant(g) = heap.get(*item_h)?
            {
                let mut m = BTreeMap::new();
                match g {
                    GrantVal::Dir {
                        capability,
                        root,
                        writable,
                    } => {
                        m.insert("kind".to_string(), JsonValue::String("dir".to_string()));
                        m.insert(
                            "capability".to_string(),
                            JsonValue::String(capability.clone()),
                        );
                        m.insert("root".to_string(), JsonValue::String(root.clone()));
                        m.insert("writable".to_string(), JsonValue::Bool(*writable));
                    }
                    GrantVal::File {
                        capability,
                        path,
                        writable,
                    } => {
                        m.insert("kind".to_string(), JsonValue::String("file".to_string()));
                        m.insert(
                            "capability".to_string(),
                            JsonValue::String(capability.clone()),
                        );
                        m.insert("path".to_string(), JsonValue::String(path.clone()));
                        m.insert("writable".to_string(), JsonValue::Bool(*writable));
                    }
                    GrantVal::Vc {
                        repo,
                        rev,
                        root,
                        writable,
                    } => {
                        m.insert("kind".to_string(), JsonValue::String("vc".to_string()));
                        m.insert("repo".to_string(), JsonValue::String(repo.clone()));
                        m.insert(
                            "rev".to_string(),
                            match rev {
                                Some(r) => JsonValue::String(r.clone()),
                                None => JsonValue::Null,
                            },
                        );
                        m.insert("root".to_string(), JsonValue::String(root.clone()));
                        m.insert("writable".to_string(), JsonValue::Bool(*writable));
                    }
                }
                grants_json.push(JsonValue::Object(m));
            }
        }
    }
    obj.insert("grants".to_string(), JsonValue::Array(grants_json));
    Ok(JsonValue::Object(obj))
}

fn eval_unary_op(op: UnaryOp, ty: ScalarTy, sv: &Value) -> Result<Value, VmError> {
    match op {
        UnaryOp::Not => match (ty, sv) {
            (ScalarTy::Bool, Value::Bool(b)) => Ok(Value::Bool(!b)),
            (ScalarTy::I8, Value::I8(x)) => Ok(Value::I8(!x)),
            (ScalarTy::I16, Value::I16(x)) => Ok(Value::I16(!x)),
            (ScalarTy::I32, Value::I32(x)) => Ok(Value::I32(!x)),
            (ScalarTy::I64, Value::I64(x)) => Ok(Value::I64(!x)),
            (ScalarTy::I128, Value::I128(x)) => Ok(Value::I128(!x)),
            (ScalarTy::Isize, Value::Isize(x)) => Ok(Value::Isize(!x)),
            (ScalarTy::U8, Value::U8(x)) => Ok(Value::U8(!x)),
            (ScalarTy::U16, Value::U16(x)) => Ok(Value::U16(!x)),
            (ScalarTy::U32, Value::U32(x)) => Ok(Value::U32(!x)),
            (ScalarTy::U64, Value::U64(x)) => Ok(Value::U64(!x)),
            (ScalarTy::U128, Value::U128(x)) => Ok(Value::U128(!x)),
            (ScalarTy::Usize, Value::Usize(x)) => Ok(Value::Usize(!x)),
            other => Err(VmError::InvalidBytecode(format!("Unary::Not invalid {other:?}"))),
        },
        UnaryOp::Neg => match sv {
            Value::I8(x) => x
                .checked_neg()
                .map(Value::I8)
                .ok_or_else(|| vm_panic("attempt to negate with overflow")),
            Value::I16(x) => x
                .checked_neg()
                .map(Value::I16)
                .ok_or_else(|| vm_panic("attempt to negate with overflow")),
            Value::I32(x) => x
                .checked_neg()
                .map(Value::I32)
                .ok_or_else(|| vm_panic("attempt to negate with overflow")),
            Value::I64(x) => x
                .checked_neg()
                .map(Value::I64)
                .ok_or_else(|| vm_panic("attempt to negate with overflow")),
            Value::I128(x) => x
                .checked_neg()
                .map(Value::I128)
                .ok_or_else(|| vm_panic("attempt to negate with overflow")),
            Value::Isize(x) => x
                .checked_neg()
                .map(Value::Isize)
                .ok_or_else(|| vm_panic("attempt to negate with overflow")),
            Value::F32(f) => Ok(Value::F32(-f)),
            Value::F64(f) => Ok(Value::F64(-f)),
            other => Err(VmError::InvalidBytecode(format!("Unary::Neg invalid {other:?}"))),
        },
        UnaryOp::Deref => Err(VmError::InvalidBytecode(
            "UnaryOp::Deref not supported in Op::Unary".into(),
        )),
    }
}

fn eval_cmp_op(
    op: BinOp,
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    lv: &Value,
    rv: &Value,
) -> Result<bool, VmError> {
    match op {
        BinOp::Eq => val_eq(module, heap, locals, lv, rv, 0),
        BinOp::Ne => Ok(!val_eq(module, heap, locals, lv, rv, 0)?),
        BinOp::Lt => Ok(val_partial_cmp(module, heap, locals, lv, rv, 0)? == Some(Ordering::Less)),
        BinOp::Le => Ok(matches!(
            val_partial_cmp(module, heap, locals, lv, rv, 0)?,
            Some(Ordering::Less | Ordering::Equal)
        )),
        BinOp::Gt => {
            Ok(val_partial_cmp(module, heap, locals, lv, rv, 0)? == Some(Ordering::Greater))
        }
        BinOp::Ge => Ok(matches!(
            val_partial_cmp(module, heap, locals, lv, rv, 0)?,
            Some(Ordering::Greater | Ordering::Equal)
        )),
        other => Err(VmError::InvalidBytecode(format!(
            "CmpVal invalid op {other:?}"
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseWrap {
    Result,
    Option,
    Direct,
}

fn scalar_to_checked_ty(st: ScalarTy) -> Option<CheckedTy> {
    match st {
        ScalarTy::I8 => Some(CheckedTy::I8),
        ScalarTy::I16 => Some(CheckedTy::I16),
        ScalarTy::I32 => Some(CheckedTy::I32),
        ScalarTy::I64 => Some(CheckedTy::I64),
        ScalarTy::I128 => Some(CheckedTy::I128),
        ScalarTy::Isize => Some(CheckedTy::Isize),
        ScalarTy::U8 => Some(CheckedTy::U8),
        ScalarTy::U16 => Some(CheckedTy::U16),
        ScalarTy::U32 => Some(CheckedTy::U32),
        ScalarTy::U64 => Some(CheckedTy::U64),
        ScalarTy::U128 => Some(CheckedTy::U128),
        ScalarTy::Usize => Some(CheckedTy::Usize),
        ScalarTy::F32 => Some(CheckedTy::F32),
        ScalarTy::F64 => Some(CheckedTy::F64),
        ScalarTy::Bool => Some(CheckedTy::Bool),
        ScalarTy::Char => Some(CheckedTy::Char),
        ScalarTy::String => Some(CheckedTy::String),
        ScalarTy::Str => None,
    }
}

fn unwrap_ty_for_parse(ty: &CheckedTy, wrap: ParseWrap) -> Option<CheckedTy> {
    let inner = match (wrap, ty) {
        (ParseWrap::Result, CheckedTy::Result { ok, .. }) => ok.as_ref().clone(),
        (ParseWrap::Option, CheckedTy::Option(inner)) => inner.as_ref().clone(),
        (ParseWrap::Direct, t) => t.clone(),
        _ => return None,
    };
    match inner {
        CheckedTy::I8
        | CheckedTy::I16
        | CheckedTy::I32
        | CheckedTy::I64
        | CheckedTy::I128
        | CheckedTy::Isize
        | CheckedTy::U8
        | CheckedTy::U16
        | CheckedTy::U32
        | CheckedTy::U64
        | CheckedTy::U128
        | CheckedTy::Usize
        | CheckedTy::F32
        | CheckedTy::F64
        | CheckedTy::Bool
        | CheckedTy::Char
        | CheckedTy::String
        | CheckedTy::JsonValue => Some(inner),
        _ => None,
    }
}

fn def_reg_scalar_ty(code: &[Op], target_reg: Reg) -> Option<CheckedTy> {
    for op in code.iter().rev() {
        match op {
            Op::LoadBool { dst, .. } if *dst == target_reg => return Some(CheckedTy::Bool),
            Op::LoadChar { dst, .. } if *dst == target_reg => return Some(CheckedTy::Char),
            Op::LoadInt { dst, ty, .. } if *dst == target_reg => return scalar_to_checked_ty(*ty),
            Op::LoadU128 { dst, .. } if *dst == target_reg => return Some(CheckedTy::U128),
            Op::LoadFloat { dst, .. } if *dst == target_reg => return Some(CheckedTy::F64),
            Op::LoadF32 { dst, .. } if *dst == target_reg => return Some(CheckedTy::F32),
            Op::LoadStr { dst, .. } if *dst == target_reg => return Some(CheckedTy::String),
            _ => {}
        }
    }
    None
}

/// Recovers the inferred target type of `str::parse()` when `tine_check` omitted `type_args`
/// (e.g. `s.parse().ok().unwrap_or(0)` or `let x: i64 = s.parse()?;`).
fn infer_str_parse_target(
    module: &BcModule,
    fn_idx: FnIdx,
    pc_after_call: usize,
    dst_reg: Reg,
) -> Option<CheckedTy> {
    let fdesc = module.functions.get(fn_idx as usize)?;
    let mut tracked: BTreeMap<Reg, ParseWrap> = BTreeMap::new();
    tracked.insert(dst_reg, ParseWrap::Result);

    // Track whether `TestBuiltinVariant` just checked `ResultErr` so `?` Err-arm `GetBuiltinField` is ignored.
    let mut last_test_err_reg: Option<Reg> = None;

    for (idx, op) in fdesc.code.iter().enumerate().skip(pc_after_call) {
        match op {
            Op::Move { dst, src }
            | Op::Copy { dst, src }
            | Op::CloneVal { dst, src }
            | Op::Assign { dst, src } => {
                if let Some(&w) = tracked.get(src) {
                    tracked.insert(*dst, w);
                }
            }
            Op::TestBuiltinVariant { src, kind, .. } => {
                if *kind == BuiltinVariantKind::ResultErr && tracked.contains_key(src) {
                    last_test_err_reg = Some(*src);
                } else {
                    last_test_err_reg = None;
                }
            }
            Op::GetBuiltinField { dst, src, .. } => {
                if let Some(&w) = tracked.get(src) {
                    match w {
                        ParseWrap::Option => {
                            tracked.insert(*dst, ParseWrap::Direct);
                        }
                        ParseWrap::Result if last_test_err_reg != Some(*src) => {
                            tracked.insert(*dst, ParseWrap::Direct);
                        }
                        _ => {}
                    }
                }
                last_test_err_reg = None;
            }
            Op::MakeBuiltinVariant { dst, kind, fields } => {
                if let Some((_, f_reg)) = fields.first()
                    && tracked.get(f_reg) == Some(&ParseWrap::Direct)
                {
                    match kind {
                        BuiltinVariantKind::OptionSome => {
                            tracked.insert(*dst, ParseWrap::Option);
                        }
                        BuiltinVariantKind::ResultOk => {
                            tracked.insert(*dst, ParseWrap::Result);
                        }
                        _ => {}
                    }
                }
            }
            Op::CallMethod {
                dst,
                receiver,
                method,
                args,
                ..
            } => {
                if let Some(&w) = tracked.get(receiver) {
                    match (w, method.as_str()) {
                        (ParseWrap::Result, "ok") => {
                            tracked.insert(*dst, ParseWrap::Option);
                        }
                        (ParseWrap::Result | ParseWrap::Option, "unwrap" | "expect") => {
                            tracked.insert(*dst, ParseWrap::Direct);
                        }
                        (ParseWrap::Result | ParseWrap::Option, "unwrap_or") => {
                            if let Some(&arg0) = args.first()
                                && let Some(t) = def_reg_scalar_ty(&fdesc.code[..idx], arg0)
                            {
                                return Some(t);
                            }
                            tracked.insert(*dst, ParseWrap::Direct);
                        }
                        _ => {}
                    }
                }
            }
            Op::Unary { src, ty, .. } => {
                if tracked.get(src) == Some(&ParseWrap::Direct)
                    && let Some(t) = scalar_to_checked_ty(*ty)
                {
                    return Some(t);
                }
            }
            Op::Binary { lhs, rhs, ty, .. } => {
                if (tracked.get(lhs) == Some(&ParseWrap::Direct)
                    || tracked.get(rhs) == Some(&ParseWrap::Direct))
                    && let Some(t) = scalar_to_checked_ty(*ty)
                {
                    return Some(t);
                }
            }
            Op::Cast { src, from, .. } => {
                if tracked.get(src) == Some(&ParseWrap::Direct)
                    && let Some(t) = scalar_to_checked_ty(*from)
                {
                    return Some(t);
                }
            }
            Op::Call { fn_idx: cid, args, .. } => {
                if let Some(callee) = module.functions.get(*cid as usize) {
                    for (pos, arg_reg) in args.iter().enumerate() {
                        if let Some(&w) = tracked.get(arg_reg)
                            && let Some(pty) = callee.param_tys.get(pos)
                            && let Some(t) = unwrap_ty_for_parse(pty, w)
                        {
                            return Some(t);
                        }
                    }
                }
            }
            Op::MakeStruct {
                struct_id, fields, ..
            } => {
                if let Some(sdesc) = module.structs.get(*struct_id as usize) {
                    for (pos, freg) in fields.iter().enumerate() {
                        if let Some(&w) = tracked.get(freg)
                            && let Some(fty) = sdesc.field_tys.get(pos)
                            && let Some(t) = unwrap_ty_for_parse(fty, w)
                        {
                            return Some(t);
                        }
                    }
                }
            }
            Op::Return(ret_reg) => {
                if let Some(&w) = tracked.get(ret_reg)
                    && let Some(t) = unwrap_ty_for_parse(&fdesc.ret_ty, w)
                {
                    return Some(t);
                }
            }
            _ => {}
        }
    }
    None
}

fn eval_binary_op(op: BinOp, ty: ScalarTy, lv: &Value, rv: &Value) -> Result<Value, VmError> {
    if ty == ScalarTy::F32 {
        let (Value::F32(a), Value::F32(b)) = (lv, rv) else {
            return Err(VmError::InvalidBytecode("Binary F32 type mismatch".into()));
        };
        return Ok(match op {
            BinOp::Add => Value::F32(a + b),
            BinOp::Sub => Value::F32(a - b),
            BinOp::Mul => Value::F32(a * b),
            BinOp::Div => Value::F32(a / b),
            BinOp::Rem => Value::F32(a % b),
            BinOp::Eq => Value::Bool(a == b),
            BinOp::Ne => Value::Bool(a != b),
            BinOp::Lt => Value::Bool(a < b),
            BinOp::Le => Value::Bool(a <= b),
            BinOp::Gt => Value::Bool(a > b),
            BinOp::Ge => Value::Bool(a >= b),
            other => return Err(VmError::InvalidBytecode(format!("F32 invalid op {other:?}"))),
        });
    }
    if ty == ScalarTy::F64 {
        let (Value::F64(a), Value::F64(b)) = (lv, rv) else {
            return Err(VmError::InvalidBytecode("Binary F64 type mismatch".into()));
        };
        return Ok(match op {
            BinOp::Add => Value::F64(a + b),
            BinOp::Sub => Value::F64(a - b),
            BinOp::Mul => Value::F64(a * b),
            BinOp::Div => Value::F64(a / b),
            BinOp::Rem => Value::F64(a % b),
            BinOp::Eq => Value::Bool(a == b),
            BinOp::Ne => Value::Bool(a != b),
            BinOp::Lt => Value::Bool(a < b),
            BinOp::Le => Value::Bool(a <= b),
            BinOp::Gt => Value::Bool(a > b),
            BinOp::Ge => Value::Bool(a >= b),
            other => return Err(VmError::InvalidBytecode(format!("F64 invalid op {other:?}"))),
        });
    }
    if ty == ScalarTy::Bool {
        let (Value::Bool(a), Value::Bool(b)) = (lv, rv) else {
            return Err(VmError::InvalidBytecode("Binary Bool type mismatch".into()));
        };
        return Ok(match op {
            BinOp::Eq => Value::Bool(a == b),
            BinOp::Ne => Value::Bool(a != b),
            BinOp::Lt => Value::Bool(a < b),
            BinOp::Le => Value::Bool(a <= b),
            BinOp::Gt => Value::Bool(a > b),
            BinOp::Ge => Value::Bool(a >= b),
            BinOp::BitAnd => Value::Bool(a & b),
            BinOp::BitOr => Value::Bool(a | b),
            BinOp::BitXor => Value::Bool(a ^ b),
            BinOp::And => Value::Bool(*a && *b),
            BinOp::Or => Value::Bool(*a || *b),
            other => return Err(VmError::InvalidBytecode(format!("Bool invalid op {other:?}"))),
        });
    }
    if ty == ScalarTy::Char {
        let (Value::Char(a), Value::Char(b)) = (lv, rv) else {
            return Err(VmError::InvalidBytecode("Binary Char type mismatch".into()));
        };
        return Ok(match op {
            BinOp::Eq => Value::Bool(a == b),
            BinOp::Ne => Value::Bool(a != b),
            BinOp::Lt => Value::Bool(a < b),
            BinOp::Le => Value::Bool(a <= b),
            BinOp::Gt => Value::Bool(a > b),
            BinOp::Ge => Value::Bool(a >= b),
            other => return Err(VmError::InvalidBytecode(format!("Char invalid op {other:?}"))),
        });
    }

    let shift_amt = || -> Result<u32, VmError> {
        let width: u32 = match ty {
            ScalarTy::I8 | ScalarTy::U8 => 8,
            ScalarTy::I16 | ScalarTy::U16 => 16,
            ScalarTy::I32 | ScalarTy::U32 => 32,
            ScalarTy::I64 | ScalarTy::Isize | ScalarTy::U64 | ScalarTy::Usize => 64,
            ScalarTy::I128 | ScalarTy::U128 => 128,
            _ => 64,
        };
        let raw: u128 = match rv {
            Value::I8(x) => if *x < 0 { width as u128 } else { *x as u128 },
            Value::I16(x) => if *x < 0 { width as u128 } else { *x as u128 },
            Value::I32(x) => if *x < 0 { width as u128 } else { *x as u128 },
            Value::I64(x) | Value::Isize(x) => if *x < 0 { width as u128 } else { *x as u128 },
            Value::I128(x) => if *x < 0 { width as u128 } else { *x as u128 },
            Value::U8(x) => *x as u128,
            Value::U16(x) => *x as u128,
            Value::U32(x) => *x as u128,
            Value::U64(x) | Value::Usize(x) => *x as u128,
            Value::U128(x) => *x,
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "shift rhs must be integer, got {other:?}"
                )));
            }
        };
        if raw >= width as u128 {
            let dir = if op == BinOp::Shl { "left" } else { "right" };
            return Err(vm_panic(format!("attempt to shift {dir} with overflow")));
        }
        Ok(raw as u32)
    };

    macro_rules! signed_ops {
        ($t:ty, $a:expr, $b:expr, $wrap:path) => {{
            let a: $t = $a;
            let b: $t = $b;
            match op {
                BinOp::Add => a
                    .checked_add(b)
                    .map($wrap)
                    .ok_or_else(|| vm_panic("attempt to add with overflow")),
                BinOp::Sub => a
                    .checked_sub(b)
                    .map($wrap)
                    .ok_or_else(|| vm_panic("attempt to subtract with overflow")),
                BinOp::Mul => a
                    .checked_mul(b)
                    .map($wrap)
                    .ok_or_else(|| vm_panic("attempt to multiply with overflow")),
                BinOp::Div => {
                    if b == 0 {
                        Err(vm_panic("attempt to divide by zero"))
                    } else {
                        a.checked_div(b)
                            .map($wrap)
                            .ok_or_else(|| vm_panic("attempt to divide with overflow"))
                    }
                }
                BinOp::Rem => {
                    if b == 0 {
                        Err(vm_panic("attempt to calculate the remainder with a divisor of zero"))
                    } else {
                        a.checked_rem(b)
                            .map($wrap)
                            .ok_or_else(|| vm_panic("attempt to calculate the remainder with overflow"))
                    }
                }
                BinOp::BitAnd => Ok($wrap(a & b)),
                BinOp::BitOr => Ok($wrap(a | b)),
                BinOp::BitXor => Ok($wrap(a ^ b)),
                BinOp::Eq => Ok(Value::Bool(a == b)),
                BinOp::Ne => Ok(Value::Bool(a != b)),
                BinOp::Lt => Ok(Value::Bool(a < b)),
                BinOp::Le => Ok(Value::Bool(a <= b)),
                BinOp::Gt => Ok(Value::Bool(a > b)),
                BinOp::Ge => Ok(Value::Bool(a >= b)),
                _ => Err(VmError::InvalidBytecode(format!("invalid signed op {op:?}"))),
            }
        }};
    }

    macro_rules! unsigned_ops {
        ($t:ty, $a:expr, $b:expr, $wrap:path) => {{
            let a: $t = $a;
            let b: $t = $b;
            match op {
                BinOp::Add => a
                    .checked_add(b)
                    .map($wrap)
                    .ok_or_else(|| vm_panic("attempt to add with overflow")),
                BinOp::Sub => a
                    .checked_sub(b)
                    .map($wrap)
                    .ok_or_else(|| vm_panic("attempt to subtract with overflow")),
                BinOp::Mul => a
                    .checked_mul(b)
                    .map($wrap)
                    .ok_or_else(|| vm_panic("attempt to multiply with overflow")),
                BinOp::Div => {
                    if b == 0 {
                        Err(vm_panic("attempt to divide by zero"))
                    } else {
                        Ok($wrap(a / b))
                    }
                }
                BinOp::Rem => {
                    if b == 0 {
                        Err(vm_panic("attempt to calculate the remainder with a divisor of zero"))
                    } else {
                        Ok($wrap(a % b))
                    }
                }
                BinOp::BitAnd => Ok($wrap(a & b)),
                BinOp::BitOr => Ok($wrap(a | b)),
                BinOp::BitXor => Ok($wrap(a ^ b)),
                BinOp::Eq => Ok(Value::Bool(a == b)),
                BinOp::Ne => Ok(Value::Bool(a != b)),
                BinOp::Lt => Ok(Value::Bool(a < b)),
                BinOp::Le => Ok(Value::Bool(a <= b)),
                BinOp::Gt => Ok(Value::Bool(a > b)),
                BinOp::Ge => Ok(Value::Bool(a >= b)),
                _ => Err(VmError::InvalidBytecode(format!("invalid unsigned op {op:?}"))),
            }
        }};
    }

    if matches!(op, BinOp::Shl | BinOp::Shr) {
        let s = shift_amt()?;
        return match (ty, lv) {
            (ScalarTy::I8, Value::I8(a)) => Ok(Value::I8(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::I16, Value::I16(a)) => Ok(Value::I16(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::I32, Value::I32(a)) => Ok(Value::I32(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::I64, Value::I64(a)) => Ok(Value::I64(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::I128, Value::I128(a)) => Ok(Value::I128(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::Isize, Value::Isize(a)) => Ok(Value::Isize(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::U8, Value::U8(a)) => Ok(Value::U8(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::U16, Value::U16(a)) => Ok(Value::U16(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::U32, Value::U32(a)) => Ok(Value::U32(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::U64, Value::U64(a)) => Ok(Value::U64(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::U128, Value::U128(a)) => Ok(Value::U128(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            (ScalarTy::Usize, Value::Usize(a)) => Ok(Value::Usize(if op == BinOp::Shl { a.wrapping_shl(s) } else { a.wrapping_shr(s) })),
            other => Err(VmError::InvalidBytecode(format!(
                "shift lhs type mismatch {other:?}"
            ))),
        };
    }

    match (ty, lv, rv) {
        (ScalarTy::I8, Value::I8(a), Value::I8(b)) => signed_ops!(i8, *a, *b, Value::I8),
        (ScalarTy::I16, Value::I16(a), Value::I16(b)) => signed_ops!(i16, *a, *b, Value::I16),
        (ScalarTy::I32, Value::I32(a), Value::I32(b)) => signed_ops!(i32, *a, *b, Value::I32),
        (ScalarTy::I64, Value::I64(a), Value::I64(b)) => signed_ops!(i64, *a, *b, Value::I64),
        (ScalarTy::I128, Value::I128(a), Value::I128(b)) => signed_ops!(i128, *a, *b, Value::I128),
        (ScalarTy::Isize, Value::Isize(a), Value::Isize(b)) => signed_ops!(i64, *a, *b, Value::Isize),
        (ScalarTy::U8, Value::U8(a), Value::U8(b)) => unsigned_ops!(u8, *a, *b, Value::U8),
        (ScalarTy::U16, Value::U16(a), Value::U16(b)) => unsigned_ops!(u16, *a, *b, Value::U16),
        (ScalarTy::U32, Value::U32(a), Value::U32(b)) => unsigned_ops!(u32, *a, *b, Value::U32),
        (ScalarTy::U64, Value::U64(a), Value::U64(b)) => unsigned_ops!(u64, *a, *b, Value::U64),
        (ScalarTy::U128, Value::U128(a), Value::U128(b)) => unsigned_ops!(u128, *a, *b, Value::U128),
        (ScalarTy::Usize, Value::Usize(a), Value::Usize(b)) => unsigned_ops!(u64, *a, *b, Value::Usize),
        other => Err(VmError::InvalidBytecode(format!(
            "Binary type mismatch for {ty:?}: {other:?}"
        ))),
    }
}

fn eval_cast(_from: ScalarTy, to: ScalarTy, sv: &Value) -> Result<Value, VmError> {
    macro_rules! cast_num {
        ($x:expr, $allow_u8_char:expr) => {{
            let x = $x;
            match to {
                ScalarTy::I8 => Ok(Value::I8(x as i8)),
                ScalarTy::I16 => Ok(Value::I16(x as i16)),
                ScalarTy::I32 => Ok(Value::I32(x as i32)),
                ScalarTy::I64 => Ok(Value::I64(x as i64)),
                ScalarTy::I128 => Ok(Value::I128(x as i128)),
                ScalarTy::Isize => Ok(Value::Isize(x as i64)),
                ScalarTy::U8 => Ok(Value::U8(x as u8)),
                ScalarTy::U16 => Ok(Value::U16(x as u16)),
                ScalarTy::U32 => Ok(Value::U32(x as u32)),
                ScalarTy::U64 => Ok(Value::U64(x as u64)),
                ScalarTy::U128 => Ok(Value::U128(x as u128)),
                ScalarTy::Usize => Ok(Value::Usize(x as usize as u64)),
                ScalarTy::F32 => Ok(Value::F32(x as f32)),
                ScalarTy::F64 => Ok(Value::F64(x as f64)),
                ScalarTy::Char if $allow_u8_char => Ok(Value::Char((x as u8) as char)),
                other => Err(VmError::InvalidBytecode(format!("unsupported cast to {other:?}"))),
            }
        }};
    }
    macro_rules! cast_int_only {
        ($x:expr, $self_ty:ident) => {{
            let x = $x;
            match to {
                ScalarTy::$self_ty => Ok(sv.clone()),
                ScalarTy::I8 => Ok(Value::I8(x as i8)),
                ScalarTy::I16 => Ok(Value::I16(x as i16)),
                ScalarTy::I32 => Ok(Value::I32(x as i32)),
                ScalarTy::I64 => Ok(Value::I64(x as i64)),
                ScalarTy::I128 => Ok(Value::I128(x as i128)),
                ScalarTy::Isize => Ok(Value::Isize(x as i64)),
                ScalarTy::U8 => Ok(Value::U8(x as u8)),
                ScalarTy::U16 => Ok(Value::U16(x as u16)),
                ScalarTy::U32 => Ok(Value::U32(x as u32)),
                ScalarTy::U64 => Ok(Value::U64(x as u64)),
                ScalarTy::U128 => Ok(Value::U128(x as u128)),
                ScalarTy::Usize => Ok(Value::Usize(x as usize as u64)),
                other => Err(VmError::InvalidBytecode(format!("unsupported cast to {other:?}"))),
            }
        }};
    }
    match sv {
        Value::Bool(b) => cast_int_only!(u8::from(*b), Bool),
        Value::Char(c) => cast_int_only!(*c as u32, Char),
        Value::I8(x) => cast_num!(*x, false),
        Value::I16(x) => cast_num!(*x, false),
        Value::I32(x) => cast_num!(*x, false),
        Value::I64(x) | Value::Isize(x) => cast_num!(*x, false),
        Value::I128(x) => cast_num!(*x, false),
        Value::U8(x) => cast_num!(*x, true),
        Value::U16(x) => cast_num!(*x, false),
        Value::U32(x) => cast_num!(*x, false),
        Value::U64(x) | Value::Usize(x) => cast_num!(*x, false),
        Value::U128(x) => cast_num!(*x, false),
        Value::F32(f) => cast_num!(*f, false),
        Value::F64(f) => cast_num!(*f, false),
        other => Err(VmError::InvalidBytecode(format!(
            "cannot Cast non-scalar {other:?}"
        ))),
    }
}

fn fmt_debug_spec(alternate: bool) -> FormatSpec {
    if alternate {
        FormatSpec {
            mode: FormatMode::DebugPretty,
            raw_spec: "#?".to_string(),
        }
    } else {
        FormatSpec {
            mode: FormatMode::Debug,
            raw_spec: "?".to_string(),
        }
    }
}

fn render_container_debug(
    kind: &FmtContainerKind,
    rendered: &[String],
    alternate: bool,
) -> String {
    match kind {
        FmtContainerKind::Tuple => {
            if rendered.is_empty() {
                return "()".to_string();
            }
            if rendered.len() == 1 {
                if alternate {
                    let indented = rendered[0]
                        .split('\n')
                        .map(|l| format!("    {l}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    return format!("(\n{indented},\n)");
                }
                return format!("({},)", rendered[0]);
            }
            let entries: Vec<(Option<String>, String)> =
                rendered.iter().map(|s| (None, s.clone())).collect();
            render_debug_builder(DebugBuilderKind::Tuple, "", &entries, false, alternate)
        }
        FmtContainerKind::List => {
            let entries: Vec<(Option<String>, String)> =
                rendered.iter().map(|s| (None, s.clone())).collect();
            render_debug_builder(DebugBuilderKind::List, "", &entries, false, alternate)
        }
        FmtContainerKind::Set => {
            let entries: Vec<(Option<String>, String)> =
                rendered.iter().map(|s| (None, s.clone())).collect();
            render_debug_builder(DebugBuilderKind::Set, "", &entries, false, alternate)
        }
        FmtContainerKind::Map => {
            let (pairs, _) = rendered.as_chunks::<2>();
            let entries: Vec<(Option<String>, String)> = pairs
                .iter()
                .map(|[k, v]| (Some(k.clone()), v.clone()))
                .collect();
            render_debug_builder(DebugBuilderKind::Map, "", &entries, false, alternate)
        }
        FmtContainerKind::Struct { name, field_names } => {
            let entries: Vec<(Option<String>, String)> = field_names
                .iter()
                .zip(rendered.iter())
                .map(|(n, v)| (Some(n.clone()), v.clone()))
                .collect();
            render_debug_builder(DebugBuilderKind::Struct, name, &entries, false, alternate)
        }
        FmtContainerKind::TupleStruct { name } => {
            let entries: Vec<(Option<String>, String)> =
                rendered.iter().map(|s| (None, s.clone())).collect();
            render_debug_builder(DebugBuilderKind::Tuple, name, &entries, false, alternate)
        }
        FmtContainerKind::OptionSome => {
            let entries: Vec<(Option<String>, String)> =
                rendered.iter().map(|s| (None, s.clone())).collect();
            render_debug_builder(DebugBuilderKind::Tuple, "Some", &entries, false, alternate)
        }
        FmtContainerKind::ResultVariant(is_ok) => {
            let entries: Vec<(Option<String>, String)> =
                rendered.iter().map(|s| (None, s.clone())).collect();
            let vname = if *is_ok { "Ok" } else { "Err" };
            render_debug_builder(DebugBuilderKind::Tuple, vname, &entries, false, alternate)
        }
    }
}
