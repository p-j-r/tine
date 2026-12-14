use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tine_bc::BcModule;
use tine_std::collections::HASHER_ID;

use crate::caps::{CapTable, PendingHostCall};
use crate::error::{FnFuelStats, VmError, VmLimits};
use crate::heap::{HeapGcState, MeteredHeap, compute_next_gc_bytes};
use crate::value::Value;
use crate::vm::{CallFrame, PREEMPT_CHECK_INTERVAL, Vm};

/// Execution mode configured per function in [`PathTable`].
///
/// Kept for binary compatibility with Snapshot V2/V3 `PathTable` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FnExecMode {
    Vm,
    Compiled,
}

/// Per-function execution routing table stored inside V2/V3 snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathTable {
    pub modes: Vec<FnExecMode>,
}

impl PathTable {
    pub fn all_vm(fn_count: usize) -> Self {
        Self {
            modes: vec![FnExecMode::Vm; fn_count],
        }
    }
}

/// Complete deterministic VM execution state for serialization and cross-step resumption (V2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmSnapshotData {
    pub bytecode_hash: String,
    pub hasher_id: String,
    pub path_table: PathTable,
    pub limits: VmLimits,
    pub allow_exec: bool,
    pub fuel_used: u64,
    pub host_calls_used: u64,
    pub output_bytes_used: usize,
    pub caps: CapTable,
    pub heap: MeteredHeap,
    pub frames: Vec<CallFrame>,
    pub const_vals: Vec<Option<Value>>,
    pub pending_host_call: Option<PendingHostCall>,
    pub stdout: String,
    pub stderr: String,
    pub fn_fuel_stats: Vec<FnFuelStats>,
    pub finished: bool,
}

impl VmSnapshotData {
    /// Captures the complete deterministic state of a [`Vm`] (at any suspension point or finish).
    pub fn from_vm(vm: &Vm) -> Self {
        let mut heap = vm.heap.clone();
        let mut frames = vm.frames.clone();
        let mut const_vals = vm.const_vals.clone();
        let mut pending_host_call = vm.pending_host_call.clone();
        if !vm.gc.free_list.is_empty() {
            crate::gc::compact_heap(
                &mut heap,
                &vm.gc.freed_mask,
                &mut frames,
                &mut const_vals,
                pending_host_call.as_mut(),
            );
        }
        Self {
            bytecode_hash: vm.module.blake3_hash(),
            hasher_id: HASHER_ID.to_string(),
            path_table: vm.path_table.clone(),
            limits: vm.limits.clone(),
            allow_exec: vm.allow_exec,
            fuel_used: vm.fuel_used,
            host_calls_used: vm.host_calls_used,
            output_bytes_used: vm.output_bytes_used,
            caps: vm.caps.clone(),
            heap,
            frames,
            const_vals,
            pending_host_call,
            stdout: vm.stdout.clone(),
            stderr: vm.stderr.clone(),
            fn_fuel_stats: vm.fn_fuel_stats.clone(),
            finished: vm.finished,
        }
    }

    /// Validates snapshot invariants (`bytecode_hash`, `HASHER_ID`, `PathTable`, limits) and restores a runnable [`Vm`].
    pub fn into_vm(self, module: impl Into<Arc<BcModule>>) -> Result<Vm, VmError> {
        let module = module.into();
        let actual_hash = module.blake3_hash();
        if self.bytecode_hash != actual_hash {
            return Err(VmError::SnapshotMismatch(format!(
                "bytecode hash mismatch: snapshot has `{}`, module has `{}`",
                self.bytecode_hash, actual_hash
            )));
        }
        if self.hasher_id != HASHER_ID {
            return Err(VmError::SnapshotMismatch(format!(
                "hasher ID mismatch: snapshot has `{}`, runtime requires `{}`",
                self.hasher_id, HASHER_ID
            )));
        }
        if self.path_table.modes.len() != module.functions.len() {
            return Err(VmError::SnapshotMismatch(format!(
                "PathTable length {} does not match module function count {}",
                self.path_table.modes.len(),
                module.functions.len()
            )));
        }
        if self.const_vals.len() != module.consts.len() {
            return Err(VmError::SnapshotMismatch(format!(
                "const_vals length {} does not match module const count {}",
                self.const_vals.len(),
                module.consts.len()
            )));
        }
        if self.heap.used_bytes > self.limits.max_memory_bytes {
            return Err(VmError::SnapshotMismatch(format!(
                "snapshot heap used_bytes {} exceeds limit {}",
                self.heap.used_bytes, self.limits.max_memory_bytes
            )));
        }
        if self.frames.len() > self.limits.max_recursion_depth {
            return Err(VmError::SnapshotMismatch(format!(
                "snapshot frame depth {} exceeds limit {}",
                self.frames.len(),
                self.limits.max_recursion_depth
            )));
        }
        let mut gc = HeapGcState::with_initial_limit(self.limits.max_memory_bytes);
        gc.next_gc_bytes = compute_next_gc_bytes(self.heap.used_bytes, self.limits.max_memory_bytes);
        gc.freed_mask.resize(self.heap.slots.len(), false);
        Ok(Vm {
            module,
            path_table: self.path_table,
            limits: self.limits,
            allow_exec: self.allow_exec,
            fuel_used: self.fuel_used,
            host_calls_used: self.host_calls_used,
            output_bytes_used: self.output_bytes_used,
            caps: self.caps,
            heap: self.heap,
            gc,
            frames: self.frames,
            const_vals: self.const_vals,
            pending_host_call: self.pending_host_call,
            stdout: self.stdout,
            stderr: self.stderr,
            fn_fuel_stats: self.fn_fuel_stats,
            finished: self.finished,
            binary_vc_payload: false,
            cancel_flag: None,
            deadline: None,
            wall_time_limit_ms: None,
            last_limit_cap: None,
            preempt_check_countdown: PREEMPT_CHECK_INTERVAL,
        })
    }
}
