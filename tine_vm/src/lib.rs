#![forbid(unsafe_code)]

pub mod builtins;
pub mod caps;
pub mod error;
pub mod fastpath;
pub mod format_and_traits;
pub(crate) mod gc;
pub mod heap;
pub mod iter;
pub mod snapshot;
pub mod value;
pub mod vm;

pub use caps::{CapEntry, CapTable, PendingHostCall, PendingHostCallKind};
pub use error::{
    FnFuelStats, HostCallReply, HostCallRequest, LimitKind, VmError, VmLimits, VmOutcome, VmPanic,
};
pub use fastpath::{
    FastPathError, FastPathHandler, FnExecMode, PathTable, json_to_typed_value, value_to_json,
    value_to_key,
};
pub use format_and_traits::{
    alloc_result_err, alloc_result_ok, alloc_tine_error, FmtContainerKind, FmtFrame,
    FmtValuePhase, FormatEvalState, FormatFinishTarget,
};
pub use heap::{
    ClosureCapture, DebugBuilderKind, DebugBuilderState, FmtState, GrantVal, HeapObj, HeapSlot,
    JsonRepr, MeteredHeap,
};
pub use iter::{IterEvalState, IterFinishTarget, IterFrame, IterFramePhase, IterNode};
pub use snapshot::VmSnapshotData;
pub use value::{CapId, DiffTagVal, HeapId, OrderingVal, Place, PlaceRoot, Projection, Value, ValueKey};
pub use vm::{CallFrame, ReturnTarget, SortByPhase, SortByState, SortKeyState, Vm};
