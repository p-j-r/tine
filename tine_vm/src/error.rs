use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use tine_bc::FnIdx;
use tine_std::TineError;
use tine_std::host::HostRequest;
use tine_std::json::Value as JsonValue;

use crate::value::Value;

/// Deterministic resource limit categories enforced by [`crate::vm::Vm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LimitKind {
    Fuel,
    Memory,
    RecursionDepth,
    Output,
    HostCalls,
    Time,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fuel => write!(f, "fuel limit exceeded"),
            Self::Memory => write!(f, "memory limit exceeded"),
            Self::RecursionDepth => write!(f, "recursion depth limit exceeded"),
            Self::Output => write!(f, "output byte limit exceeded"),
            Self::HostCalls => write!(f, "host call limit exceeded"),
            Self::Time => write!(f, "wall-clock time limit exceeded"),
        }
    }
}

/// Guest panic details with optional source function and span information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmPanic {
    pub message: String,
    pub fn_idx: Option<FnIdx>,
    pub pc: Option<u32>,
}

impl fmt::Display for VmPanic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "panicked at '{}'", self.message)
    }
}

/// Internal or API error returned by the VM (distinct from guest `TineError` values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmError {
    InvalidBytecode(String),
    SnapshotMismatch(String),
    NotSuspended,
    AlreadyFinished,
    Limit(LimitKind),
    Panic(VmPanic),
    FastPath(String),
    Cancelled,
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBytecode(m) => write!(f, "invalid bytecode: {m}"),
            Self::SnapshotMismatch(m) => write!(f, "snapshot mismatch: {m}"),
            Self::NotSuspended => write!(f, "VM is not suspended on a host call"),
            Self::AlreadyFinished => write!(f, "VM execution has already finished"),
            Self::Limit(k) => write!(f, "{k}"),
            Self::Panic(p) => write!(f, "{p}"),
            Self::FastPath(m) => write!(f, "fast-path error: {m}"),
            Self::Cancelled => write!(f, "execution cancelled"),
        }
    }
}

impl std::error::Error for VmError {}

/// Hard deterministic execution limits configured on a [`crate::vm::Vm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
    pub max_fuel: u64,
    pub max_memory_bytes: u64,
    pub max_recursion_depth: usize,
    pub max_output_bytes: usize,
    pub default_max_host_calls: u64,
    pub max_host_calls_per_cap: BTreeMap<String, u64>,
}

impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_recursion_depth: 512,
            max_output_bytes: 4 * 1024 * 1024,
            default_max_host_calls: 10_000,
            max_host_calls_per_cap: BTreeMap::new(),
        }
    }
}

/// Host call request emitted when the VM suspends on an effectful `cx` operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostCallRequest {
    pub capability: String,
    pub method: String,
    pub args: JsonValue,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
}

impl HostCallRequest {
    /// Converts this request into a [`tine_std::host::HostRequest`].
    pub fn to_host_request(&self) -> HostRequest {
        HostRequest {
            capability: self.capability.clone(),
            method: self.method.clone(),
            args: self.args.clone(),
        }
    }
}

impl From<HostRequest> for HostCallRequest {
    fn from(req: HostRequest) -> Self {
        Self {
            capability: req.capability,
            method: req.method,
            args: req.args,
            payload: Vec::new(),
        }
    }
}

/// Reply passed back to [`crate::vm::Vm::resume`] for a suspended host call.
pub type HostCallReply = std::result::Result<JsonValue, TineError>;

/// Outcome of running or stepping the VM.
#[derive(Debug, Clone, PartialEq)]
pub enum VmOutcome {
    Finished(Value),
    HostCall(HostCallRequest),
    Panic(VmPanic),
    LimitExceeded(LimitKind),
    Error(VmError),
    Cancelled,
}

/// Per-function deterministic fuel profile collected during VM execution (T7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnFuelStats {
    pub fn_idx: FnIdx,
    pub name: String,
    pub calls: u64,
    pub total_fuel: u64,
    pub max_single_call_fuel: u64,
    pub is_pure_fastpath_eligible: bool,
}

impl FnFuelStats {
    pub fn new(fn_idx: FnIdx, name: String, is_pure_fastpath_eligible: bool) -> Self {
        Self {
            fn_idx,
            name,
            calls: 0,
            total_fuel: 0,
            max_single_call_fuel: 0,
            is_pure_fastpath_eligible,
        }
    }
}
