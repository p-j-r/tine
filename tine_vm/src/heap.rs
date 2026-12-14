use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tine_bc::{BcModule, FnIdx};
use tine_check::hir::CapTyKind;
use tine_std::collections::HashMap as DetHashMap;

use crate::error::{LimitKind, VmError, VmPanic};
use crate::iter::{IterNode, MapIntoKind};
use crate::value::{DiffTagVal, HeapId, Place, Value, ValueKey};
use crate::vm::CallFrame;

/// Deterministic byte weight charged per slot in `Vec`/`Tuple`/`Array`/`Struct`/`Enum`.
pub const SLOT_BYTES: u64 = 24;
/// Deterministic byte weight charged per map/set entry.
pub const MAP_ENTRY_BYTES: u64 = 48;
/// Base byte weight for any heap allocation.
pub const BASE_OBJ_BYTES: u64 = 24;

/// State of a lazy or suspended asynchronous computation stored as `HeapObj::Future`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FutureState {
    PendingFn {
        fn_idx: FnIdx,
        captures: Vec<ClosureCapture>,
        args: Vec<Value>,
    },
    PendingCapCall {
        receiver: Option<Value>,
        cap_type: String,
        method: String,
        host_method: Option<String>,
        args: Vec<Value>,
    },
    Suspended {
        base_frame_idx: usize,
        frames: Vec<CallFrame>,
    },
    AwaitingCapReply,
    Ready(Value),
    Completed,
}

/// Captured variable binding stored inside a heap-allocated closure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ClosureCapture {
    Owned(Value),
    Ref(Place),
}

/// Attenuated filesystem or VC grant stored on the heap (`Grant::Dir` / `Grant::File` / `Grant::Vc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantVal {
    Dir {
        capability: String,
        root: String,
        writable: bool,
    },
    File {
        capability: String,
        path: String,
        writable: bool,
    },
    Vc {
        repo: String,
        rev: Option<String>,
        root: String,
        writable: bool,
    },
}

/// Heap-backed JSON value representation mirroring `tine_std::json::Value`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JsonRepr {
    Null,
    Bool(bool),
    Int(i64),
    Float(#[serde(with = "f64_bits")] f64),
    String(HeapId),
    Array(HeapId),
    Object(HeapId),
}

mod f64_bits {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &f64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(val.to_bits())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        let bits = u64::deserialize(d)?;
        Ok(f64::from_bits(bits))
    }
}

/// Compiled regular expression wrapper supporting deterministic snapshot serialization.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    pub pattern: String,
    pub inner: regex::Regex,
}

impl PartialEq for CompiledRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Serialize for CompiledRegex {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.pattern.serialize(s)
    }
}

impl<'de> Deserialize<'de> for CompiledRegex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let pattern = String::deserialize(d)?;
        let inner = regex::Regex::new(&pattern).map_err(serde::de::Error::custom)?;
        Ok(Self { pattern, inner })
    }
}

/// Mutable state backing `&mut std::fmt::Formatter` during `Display`/`Debug` calls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FmtState {
    pub buf: String,
    pub width: Option<usize>,
    pub precision: Option<usize>,
    pub fill: char,
    pub align: Option<u8>,
    pub alternate: bool,
    pub sign_plus: bool,
    pub sign_zero: bool,
}

/// Kind of `std::fmt::Debug*` builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebugBuilderKind {
    Struct,
    Tuple,
    List,
    Set,
    Map,
}

/// Accumulated builder state for `DebugStruct`/`DebugTuple`/`DebugList`/`DebugSet`/`DebugMap`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugBuilderState {
    pub kind: DebugBuilderKind,
    pub fmt_hid: HeapId,
    pub name: String,
    pub entries: Vec<(Option<String>, String)>,
    pub pending_key: Option<String>,
    pub non_exhaustive: bool,
    pub alternate: bool,
}

/// All heap-allocated runtime objects managed by [`MeteredHeap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HeapObj {
    String(String),
    Tuple(Vec<Value>),
    Array(Vec<Value>),
    Vec(Vec<Value>),
    Struct {
        struct_id: u32,
        fields: Vec<Value>,
    },
    Enum {
        enum_id: u32,
        variant_idx: usize,
        fields: Vec<Value>,
    },
    CapStruct {
        kind: CapTyKind,
        fields: BTreeMap<String, Value>,
    },
    Grant(GrantVal),
    Box(Value),
    DynTrait {
        vtable_id: u32,
        box_hid: HeapId,
    },
    Option(Option<Value>),
    Result(std::result::Result<Value, Value>),
    Range {
        start: Option<Value>,
        end: Option<Value>,
        inclusive: bool,
    },
    BTreeMap(BTreeMap<ValueKey, (Value, Value)>),
    BTreeSet(BTreeMap<ValueKey, Value>),
    HashMap(DetHashMap<ValueKey, (Value, Value)>),
    HashSet(DetHashMap<ValueKey, Value>),
    MapEntry {
        map_hid: HeapId,
        key_val: Value,
        key: ValueKey,
        is_btree: bool,
    },
    Json(JsonRepr),
    Regex(CompiledRegex),
    RegexMatch {
        start: u64,
        end: u64,
        text: HeapId,
    },
    Captures {
        groups: Vec<Option<HeapId>>,
    },
    DiffLine {
        tag: DiffTagVal,
        value: HeapId,
    },
    TineError {
        variant: String,
        message: HeapId,
    },
    Closure {
        fn_idx: FnIdx,
        captures: Vec<ClosureCapture>,
    },
    Formatter(FmtState),
    DebugBuilder(DebugBuilderState),
    DynError(Value),
    Iter(IterNode),
    RcBox {
        val: Option<Value>,
        strong: usize,
        weak: usize,
    },
    RefCell {
        val: Value,
        borrow_state: i64,
    },
    RefGuard {
        cell_hid: HeapId,
        is_mut: bool,
        active: bool,
    },
    Cell(Value),
    BorrowError,
    BorrowMutError,
    Future(FutureState),
}

impl HeapObj {
    /// Deterministic byte cost estimate for memory metering.
    pub fn estimated_bytes(&self) -> u64 {
        match self {
            Self::String(s) => BASE_OBJ_BYTES + s.len() as u64,
            Self::Tuple(v) | Self::Array(v) | Self::Vec(v) => {
                BASE_OBJ_BYTES + (v.len() as u64).saturating_mul(SLOT_BYTES)
            }
            Self::Struct { fields, .. } | Self::Enum { fields, .. } => {
                BASE_OBJ_BYTES + (fields.len() as u64).saturating_mul(SLOT_BYTES)
            }
            Self::CapStruct { fields, .. } => {
                32 + (fields.len() as u64).saturating_mul(MAP_ENTRY_BYTES)
            }
            Self::Grant(_) => 48,
            Self::Box(_) | Self::DynTrait { .. } | Self::Option(_) | Self::Result(_) => 32,
            Self::Range { .. } | Self::MapEntry { .. } | Self::Json(_) => 32,
            Self::BTreeMap(m) => 32 + (m.len() as u64).saturating_mul(MAP_ENTRY_BYTES),
            Self::BTreeSet(s) => 32 + (s.len() as u64).saturating_mul(32),
            Self::HashMap(m) => 32 + (m.len() as u64).saturating_mul(56),
            Self::HashSet(s) => 32 + (s.len() as u64).saturating_mul(40),
            Self::Regex(r) => 128 + r.pattern.len() as u64,
            Self::RegexMatch { .. } | Self::DiffLine { .. } => 32,
            Self::Captures { groups } => BASE_OBJ_BYTES + (groups.len() as u64) * 16,
            Self::TineError { variant, .. } => 32 + variant.len() as u64,
            Self::Closure { captures, .. } => {
                BASE_OBJ_BYTES + (captures.len() as u64).saturating_mul(SLOT_BYTES)
            }
            Self::Formatter(f) => BASE_OBJ_BYTES + f.buf.len() as u64,
            Self::DebugBuilder(b) => {
                BASE_OBJ_BYTES
                    + b.name.len() as u64
                    + (b.entries.len() as u64).saturating_mul(32)
            }
            Self::DynError(_) => BASE_OBJ_BYTES + SLOT_BYTES,
            Self::Iter(node) => estimate_iter_bytes(node),
            Self::RcBox { .. } | Self::RefCell { .. } => 48,
            Self::RefGuard { .. } | Self::Cell(_) => 32,
            Self::BorrowError | Self::BorrowMutError => 16,
            Self::Future(f) => estimate_future_bytes(f),
        }
    }
}

fn estimate_future_bytes(state: &FutureState) -> u64 {
    match state {
        FutureState::PendingFn { captures, args, .. } => {
            BASE_OBJ_BYTES
                + ((captures.len() + args.len()) as u64).saturating_mul(SLOT_BYTES)
        }
        FutureState::PendingCapCall {
            method, args, ..
        } => {
            BASE_OBJ_BYTES
                + method.len() as u64
                + (args.len() as u64).saturating_mul(SLOT_BYTES)
        }
        FutureState::Suspended { frames, .. } => {
            let regs_bytes: u64 = frames
                .iter()
                .map(|f| BASE_OBJ_BYTES + (f.regs.len() as u64).saturating_mul(SLOT_BYTES))
                .sum();
            BASE_OBJ_BYTES + regs_bytes
        }
        FutureState::AwaitingCapReply | FutureState::Ready(_) | FutureState::Completed => {
            BASE_OBJ_BYTES
        }
    }
}

fn estimate_iter_bytes(node: &IterNode) -> u64 {
    match node {
        IterNode::VecIntoIter { items, .. } | IterNode::SetIntoIter { items, .. } => {
            32 + (items.len() as u64).saturating_mul(SLOT_BYTES)
        }
        IterNode::MapIter { keys, .. } | IterNode::SetIter { keys, .. } => {
            32 + (keys.len() as u64).saturating_mul(32)
        }
        IterNode::MapIntoIter { entries, .. } => {
            32 + (entries.len() as u64).saturating_mul(MAP_ENTRY_BYTES)
        }
        _ => 48,
    }
}

/// Single metered slot in [`MeteredHeap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeapSlot {
    pub obj: HeapObj,
    pub byte_cost: u64,
}

/// Fallible, memory-metered VM heap.
///
/// Checks `used_bytes.checked_add(delta) <= max_memory_bytes` BEFORE every allocation
/// or capacity reservation so hostile huge allocations never abort the host allocator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeteredHeap {
    pub slots: Vec<HeapSlot>,
    pub used_bytes: u64,
    pub peak_bytes: u64,
    pub max_memory_bytes: u64,
}

impl MeteredHeap {
    pub fn new(max_memory_bytes: u64) -> Self {
        Self {
            slots: Vec::new(),
            used_bytes: 0,
            peak_bytes: 0,
            max_memory_bytes,
        }
    }

    /// Pre-checks whether `extra_bytes` fits inside `max_memory_bytes` without modifying `used_bytes`.
    pub fn precheck_bytes(&self, extra_bytes: u64) -> Result<(), VmError> {
        let Some(total) = self.used_bytes.checked_add(extra_bytes) else {
            return Err(VmError::Limit(LimitKind::Memory));
        };
        if total > self.max_memory_bytes {
            return Err(VmError::Limit(LimitKind::Memory));
        }
        Ok(())
    }

    /// Pre-checks `count * unit_bytes` safely against integer overflow and `max_memory_bytes`.
    pub fn precheck_array_bytes(&self, count: usize, unit_bytes: u64) -> Result<u64, VmError> {
        let bytes = (count as u64)
            .checked_mul(unit_bytes)
            .ok_or(VmError::Limit(LimitKind::Memory))?;
        let total = bytes
            .checked_add(BASE_OBJ_BYTES)
            .ok_or(VmError::Limit(LimitKind::Memory))?;
        self.precheck_bytes(total)?;
        Ok(total)
    }

    fn charge_bytes(&mut self, delta: u64) -> Result<(), VmError> {
        let next = self
            .used_bytes
            .checked_add(delta)
            .ok_or(VmError::Limit(LimitKind::Memory))?;
        if next > self.max_memory_bytes {
            return Err(VmError::Limit(LimitKind::Memory));
        }
        self.used_bytes = next;
        if self.used_bytes > self.peak_bytes {
            self.peak_bytes = self.used_bytes;
        }
        Ok(())
    }

    /// Allocates a [`HeapObj`] after checking memory limits.
    pub fn alloc(&mut self, obj: HeapObj) -> Result<HeapId, VmError> {
        self.alloc_with_gc(obj, None)
    }

    /// Allocates a [`HeapObj`] after checking memory limits, reusing freed slots if `gc` is provided.
    pub fn alloc_with_gc(
        &mut self,
        obj: HeapObj,
        gc: Option<&mut HeapGcState>,
    ) -> Result<HeapId, VmError> {
        let cost = obj.estimated_bytes();
        self.alloc_with_cost_gc(obj, cost, gc)
    }

    /// Allocates a [`HeapObj`] with an explicit pre-reserved byte cost (e.g. `with_capacity`).
    pub fn alloc_with_cost(&mut self, obj: HeapObj, byte_cost: u64) -> Result<HeapId, VmError> {
        self.alloc_with_cost_gc(obj, byte_cost, None)
    }

    /// Allocates a [`HeapObj`] with an explicit pre-reserved byte cost, reusing freed slots if `gc` is provided.
    pub fn alloc_with_cost_gc(
        &mut self,
        obj: HeapObj,
        byte_cost: u64,
        mut gc: Option<&mut HeapGcState>,
    ) -> Result<HeapId, VmError> {
        self.charge_bytes(byte_cost)?;
        if let Some(gc_state) = gc.as_deref_mut()
            && let Some(free_idx) = gc_state.free_list.pop()
        {
            let idx = free_idx as usize;
            if idx < gc_state.freed_mask.len() {
                gc_state.freed_mask[idx] = false;
            }
            self.slots[idx] = HeapSlot { obj, byte_cost };
            return Ok(HeapId(free_idx));
        }
        let id = u32::try_from(self.slots.len()).map_err(|_| VmError::Limit(LimitKind::Memory))?;
        self.slots.push(HeapSlot { obj, byte_cost });
        if let Some(gc_state) = gc {
            gc_state.freed_mask.resize(self.slots.len(), false);
        }
        Ok(HeapId(id))
    }

    /// Allocates a metered string after checking its byte length against `max_memory_bytes`.
    pub fn alloc_string(&mut self, s: String) -> Result<HeapId, VmError> {
        self.alloc_string_gc(s, None)
    }

    /// Allocates a metered string, reusing freed slots if `gc` is provided.
    pub fn alloc_string_gc(
        &mut self,
        s: String,
        gc: Option<&mut HeapGcState>,
    ) -> Result<HeapId, VmError> {
        self.alloc_with_gc(HeapObj::String(s), gc)
    }

    pub fn get(&self, id: HeapId) -> Result<&HeapObj, VmError> {
        self.slots
            .get(id.0 as usize)
            .map(|s| &s.obj)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid HeapId({})", id.0)))
    }

    pub fn get_mut(&mut self, id: HeapId) -> Result<&mut HeapObj, VmError> {
        self.slots
            .get_mut(id.0 as usize)
            .map(|s| &mut s.obj)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid HeapId({})", id.0)))
    }

    /// Checks and applies growth delta for `slot[id]` before mutating a container.
    pub fn ensure_growth(&mut self, id: HeapId, extra_bytes: u64) -> Result<(), VmError> {
        let slot = self
            .slots
            .get(id.0 as usize)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid HeapId({})", id.0)))?;
        let new_cost = slot
            .obj
            .estimated_bytes()
            .checked_add(extra_bytes)
            .ok_or(VmError::Limit(LimitKind::Memory))?;
        if new_cost > slot.byte_cost {
            let delta = new_cost - slot.byte_cost;
            self.charge_bytes(delta)?;
            self.slots[id.0 as usize].byte_cost = new_cost;
        }
        Ok(())
    }

    /// Updates `slot[id].byte_cost` upward when an object grows beyond reserved capacity.
    /// Does not discard reserved capacity from `with_capacity` or `ensure_growth`.
    pub fn sync_slot_cost(&mut self, id: HeapId) -> Result<(), VmError> {
        let idx = id.0 as usize;
        let Some(slot) = self.slots.get(idx) else {
            return Err(VmError::InvalidBytecode(format!("invalid HeapId({})", id.0)));
        };
        let actual = slot.obj.estimated_bytes();
        let old = slot.byte_cost;
        if actual > old {
            let delta = actual - old;
            self.charge_bytes(delta)?;
            self.slots[idx].byte_cost = actual;
        }
        Ok(())
    }

    /// Recomputes `slot[id].byte_cost` after shrinking or clearing a container.
    pub fn shrink_slot_cost(&mut self, id: HeapId) -> Result<(), VmError> {
        let idx = id.0 as usize;
        let Some(slot) = self.slots.get(idx) else {
            return Err(VmError::InvalidBytecode(format!("invalid HeapId({})", id.0)));
        };
        let actual = slot.obj.estimated_bytes();
        let old = slot.byte_cost;
        if actual > old {
            let delta = actual - old;
            self.charge_bytes(delta)?;
            self.slots[idx].byte_cost = actual;
        } else if actual < old {
            let freed = old - actual;
            self.used_bytes = self.used_bytes.saturating_sub(freed);
            self.slots[idx].byte_cost = actual;
        }
        Ok(())
    }

    /// Returns `true` if `val` is a `Copy`-only value (all nested structs/enums/aggregates are `Copy`).
    pub fn is_copy_value(&self, module: &BcModule, val: &Value) -> Result<bool, VmError> {
        let mut work = vec![val.clone()];
        let mut steps = 0usize;
        while let Some(cur) = work.pop() {
            steps += 1;
            if steps > 1_000_000 {
                return Err(VmError::Limit(LimitKind::Memory));
            }
            match cur {
                Value::Unit
                | Value::Bool(_)
                | Value::Char(_)
                | Value::I8(_)
                | Value::I16(_)
                | Value::I32(_)
                | Value::I64(_)
                | Value::I128(_)
                | Value::Isize(_)
                | Value::U8(_)
                | Value::U16(_)
                | Value::U32(_)
                | Value::U64(_)
                | Value::U128(_)
                | Value::Usize(_)
                | Value::F32(_)
                | Value::F64(_)
                | Value::Ordering(_)
                | Value::DiffTag(_)
                | Value::FmtAlignment(_)
                | Value::FmtError
                | Value::FnPtr(_) => {}
                Value::Ref(p) => {
                    if p.is_mut {
                        return Ok(false);
                    }
                }
                Value::Cap(_) | Value::Rc(_) | Value::Weak(_) | Value::RefGuard(_) => return Ok(false),
                Value::Heap(hid) => match self.get(hid)? {
                    HeapObj::Array(elems) | HeapObj::Tuple(elems) => {
                        work.extend(elems.iter().cloned());
                    }
                    HeapObj::Struct { struct_id, fields } => {
                        let Some(desc) = module.structs.get(*struct_id as usize) else {
                            return Err(VmError::InvalidBytecode(format!(
                                "invalid struct_id {struct_id}"
                            )));
                        };
                        if !desc.is_copy {
                            return Ok(false);
                        }
                        work.extend(fields.iter().cloned());
                    }
                    HeapObj::Enum { enum_id, fields, .. } => {
                        let Some(desc) = module.enums.get(*enum_id as usize) else {
                            return Err(VmError::InvalidBytecode(format!(
                                "invalid enum_id {enum_id}"
                            )));
                        };
                        if !desc.is_copy {
                            return Ok(false);
                        }
                        work.extend(fields.iter().cloned());
                    }
                    HeapObj::Option(opt) => {
                        if let Some(inner) = opt {
                            work.push(inner.clone());
                        }
                    }
                    HeapObj::Result(res) => match res {
                        Ok(v) | Err(v) => work.push(v.clone()),
                    },
                    HeapObj::Range { start, end, .. } => {
                        if let Some(s) = start {
                            work.push(s.clone());
                        }
                        if let Some(e) = end {
                            work.push(e.clone());
                        }
                    }
                    _ => return Ok(false),
                },
            }
        }
        Ok(true)
    }

    /// Deep-clones a [`Value`] (used by `Clone::clone`, `MakeVecRepeat`, `MakeArrayRepeat`, `Vec::resize`, `Option::cloned`, etc.).
    pub fn deep_clone_value(&mut self, val: &Value) -> Result<Value, VmError> {
        self.deep_clone_value_gc(val, None)
    }

    /// Deep-clones a [`Value`], reusing freed heap slots if `gc` is provided.
    pub fn deep_clone_value_gc(
        &mut self,
        val: &Value,
        mut gc: Option<&mut HeapGcState>,
    ) -> Result<Value, VmError> {
        enum IterClonePlan {
            VecIntoIter { count: usize },
            MapIntoIter { count: usize, kind: MapIntoKind },
            SetIntoIter { count: usize },
            OptionIntoIter,
            Once,
            Repeat,
            FromFn,
            Successors { has_next: bool, has_cur: bool },
            UserIter { next_fn: FnIdx, next_back_fn: Option<FnIdx>, len_fn: Option<FnIdx> },
            Map,
            FilterMap,
            Filter { has_pending: bool },
            Inspect { has_pending: bool },
            FlatMap { has_sub: bool },
            Flatten { has_sub: bool },
            Enumerate { count: usize },
            Take { remaining: usize },
            Skip { remaining: usize },
            Rev,
            Copied,
            Cloned,
            Zip,
            Chain { first_done: bool, second_done: bool },
            Peekable { has_peeked: bool, peeked_some: bool },
        }

        // Explicit iterative post-order cloning so deep heap graphs cannot overflow host stack.
        enum Task {
            Visit(Value),
            BuildTuple(usize),
            BuildArray(usize),
            BuildVec(usize),
            BuildStruct { struct_id: u32, count: usize },
            BuildEnum { enum_id: u32, variant_idx: usize, count: usize },
            BuildCapStruct { kind: CapTyKind, keys: Vec<String> },
            BuildBox,
            BuildDynTrait { vtable_id: u32 },
            BuildDynError,
            BuildClosure { fn_idx: FnIdx, cap_is_owned: Vec<bool>, ref_places: Vec<Place> },
            BuildIter { plan: IterClonePlan, pop_count: usize },
            BuildOptionSome,
            BuildResultOk,
            BuildResultErr,
            BuildRange { has_start: bool, has_end: bool, inclusive: bool },
            BuildBTreeMap { keys: Vec<(ValueKey, Value)>, count: usize },
            BuildHashMap { keys: Vec<(ValueKey, Value)>, count: usize },
            BuildBTreeSet { keys: Vec<ValueKey>, count: usize },
            BuildHashSet { keys: Vec<ValueKey>, count: usize },
            BuildJsonString,
            BuildJsonArray,
            BuildJsonObject,
            BuildRegexMatch { start: u64, end: u64 },
            BuildCaptures { mask: Vec<bool> },
            BuildDiffLine { tag: DiffTagVal },
            BuildTineError { variant: String },
            BuildRefCell,
            BuildCell,
        }

        let mut tasks = vec![Task::Visit(val.clone())];
        let mut results: Vec<Value> = Vec::new();
        let mut total_ops = 0usize;

        let clone_res: Result<(), VmError> = (|| {
            while let Some(task) = tasks.pop() {
                total_ops += 1;
                if total_ops > 10_000_000 {
                    return Err(VmError::Limit(LimitKind::Memory));
                }
                match task {
                    Task::Visit(v) => match v {
                        Value::Unit
                        | Value::Bool(_)
                        | Value::Char(_)
                        | Value::I8(_)
                        | Value::I16(_)
                        | Value::I32(_)
                        | Value::I64(_)
                        | Value::I128(_)
                        | Value::Isize(_)
                        | Value::U8(_)
                        | Value::U16(_)
                        | Value::U32(_)
                        | Value::U64(_)
                        | Value::U128(_)
                        | Value::Usize(_)
                        | Value::F32(_)
                        | Value::F64(_)
                        | Value::Ordering(_)
                        | Value::DiffTag(_)
                        | Value::FmtAlignment(_)
                        | Value::FmtError
                        | Value::FnPtr(_)
                        | Value::Cap(_)
                        | Value::Ref(_) => {
                            results.push(v);
                        }
                        Value::Rc(hid) => {
                            let HeapObj::RcBox { strong, .. } = self.get_mut(hid)? else {
                                return Err(VmError::InvalidBytecode("Value::Rc not pointing to RcBox".into()));
                            };
                            *strong = strong.saturating_add(1);
                            results.push(Value::Rc(hid));
                        }
                        Value::Weak(opt_hid) => {
                            if let Some(hid) = opt_hid {
                                let HeapObj::RcBox { weak, .. } = self.get_mut(hid)? else {
                                    return Err(VmError::InvalidBytecode("Value::Weak not pointing to RcBox".into()));
                                };
                                *weak = weak.saturating_add(1);
                            }
                            results.push(Value::Weak(opt_hid));
                        }
                        Value::RefGuard(ghid) => {
                            let HeapObj::RefGuard {
                                cell_hid,
                                is_mut,
                                active,
                            } = *self.get(ghid)?
                            else {
                                return Err(VmError::InvalidBytecode(
                                    "Value::RefGuard not pointing to RefGuard".into(),
                                ));
                            };
                            if is_mut {
                                return Err(VmError::InvalidBytecode(
                                    "cannot clone RefMut guard".into(),
                                ));
                            }
                            if active {
                                match self.get(cell_hid)? {
                                    HeapObj::RefCell { borrow_state, .. } if *borrow_state >= 0 => {}
                                    _ => {
                                        return Err(VmError::InvalidBytecode(
                                            "active shared RefGuard target is invalid".into(),
                                        ));
                                    }
                                }
                            }
                            let new_id = self.alloc_with_gc(
                                HeapObj::RefGuard {
                                    cell_hid,
                                    is_mut: false,
                                    active,
                                },
                                gc.as_deref_mut(),
                            )?;
                            if active
                                && let HeapObj::RefCell { borrow_state, .. } = self.get_mut(cell_hid)?
                            {
                                *borrow_state = borrow_state.saturating_add(1);
                            }
                            results.push(Value::RefGuard(new_id));
                        }
                    Value::Heap(hid) => {
                        let obj = self.get(hid)?.clone();
                        match obj {
                            HeapObj::String(s) => {
                                let new_id = self.alloc_string_gc(s, gc.as_deref_mut())?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Tuple(elems) => {
                                let n = elems.len();
                                tasks.push(Task::BuildTuple(n));
                                for e in elems.into_iter().rev() {
                                    tasks.push(Task::Visit(e));
                                }
                            }
                            HeapObj::Array(elems) => {
                                let n = elems.len();
                                tasks.push(Task::BuildArray(n));
                                for e in elems.into_iter().rev() {
                                    tasks.push(Task::Visit(e));
                                }
                            }
                            HeapObj::Vec(elems) => {
                                let n = elems.len();
                                tasks.push(Task::BuildVec(n));
                                for e in elems.into_iter().rev() {
                                    tasks.push(Task::Visit(e));
                                }
                            }
                            HeapObj::Struct { struct_id, fields } => {
                                let n = fields.len();
                                tasks.push(Task::BuildStruct { struct_id, count: n });
                                for f in fields.into_iter().rev() {
                                    tasks.push(Task::Visit(f));
                                }
                            }
                            HeapObj::Enum {
                                enum_id,
                                variant_idx,
                                fields,
                            } => {
                                let n = fields.len();
                                tasks.push(Task::BuildEnum {
                                    enum_id,
                                    variant_idx,
                                    count: n,
                                });
                                for f in fields.into_iter().rev() {
                                    tasks.push(Task::Visit(f));
                                }
                            }
                            HeapObj::CapStruct { kind, fields } => {
                                let mut keys = Vec::with_capacity(fields.len());
                                let mut vals = Vec::with_capacity(fields.len());
                                for (k, val) in fields {
                                    keys.push(k);
                                    vals.push(val);
                                }
                                tasks.push(Task::BuildCapStruct { kind, keys });
                                for val in vals.into_iter().rev() {
                                    tasks.push(Task::Visit(val));
                                }
                            }
                            HeapObj::Grant(g) => {
                                let new_id = self.alloc_with_gc(HeapObj::Grant(g), gc.as_deref_mut())?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Box(inner) => {
                                tasks.push(Task::BuildBox);
                                tasks.push(Task::Visit(inner));
                            }
                            HeapObj::DynTrait { vtable_id, box_hid } => {
                                tasks.push(Task::BuildDynTrait { vtable_id });
                                tasks.push(Task::Visit(Value::Heap(box_hid)));
                            }
                            HeapObj::Option(None) => {
                                let new_id = self.alloc_with_gc(HeapObj::Option(None), gc.as_deref_mut())?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Option(Some(inner)) => {
                                tasks.push(Task::BuildOptionSome);
                                tasks.push(Task::Visit(inner));
                            }
                            HeapObj::Result(Ok(inner)) => {
                                tasks.push(Task::BuildResultOk);
                                tasks.push(Task::Visit(inner));
                            }
                            HeapObj::Result(Err(inner)) => {
                                tasks.push(Task::BuildResultErr);
                                tasks.push(Task::Visit(inner));
                            }
                            HeapObj::Range {
                                start,
                                end,
                                inclusive,
                            } => {
                                let has_start = start.is_some();
                                let has_end = end.is_some();
                                tasks.push(Task::BuildRange {
                                    has_start,
                                    has_end,
                                    inclusive,
                                });
                                if let Some(e) = end {
                                    tasks.push(Task::Visit(e));
                                }
                                if let Some(s) = start {
                                    tasks.push(Task::Visit(s));
                                }
                            }
                            HeapObj::BTreeMap(m) => {
                                let n = m.len();
                                let mut keys = Vec::with_capacity(n);
                                let mut vals = Vec::with_capacity(n);
                                for (vk, (kv, vv)) in m {
                                    keys.push((vk, kv));
                                    vals.push(vv);
                                }
                                tasks.push(Task::BuildBTreeMap { keys, count: n });
                                for vv in vals.into_iter().rev() {
                                    tasks.push(Task::Visit(vv));
                                }
                            }
                            HeapObj::HashMap(m) => {
                                let n = m.len();
                                let mut keys = Vec::with_capacity(n);
                                let mut vals = Vec::with_capacity(n);
                                for (vk, (kv, vv)) in m {
                                    keys.push((vk, kv));
                                    vals.push(vv);
                                }
                                tasks.push(Task::BuildHashMap { keys, count: n });
                                for vv in vals.into_iter().rev() {
                                    tasks.push(Task::Visit(vv));
                                }
                            }
                            HeapObj::BTreeSet(s) => {
                                let n = s.len();
                                let mut keys = Vec::with_capacity(n);
                                let mut vals = Vec::with_capacity(n);
                                for (vk, kv) in s {
                                    keys.push(vk);
                                    vals.push(kv);
                                }
                                tasks.push(Task::BuildBTreeSet { keys, count: n });
                                for kv in vals.into_iter().rev() {
                                    tasks.push(Task::Visit(kv));
                                }
                            }
                            HeapObj::HashSet(s) => {
                                let n = s.len();
                                let mut keys = Vec::with_capacity(n);
                                let mut vals = Vec::with_capacity(n);
                                for (vk, kv) in s {
                                    keys.push(vk);
                                    vals.push(kv);
                                }
                                tasks.push(Task::BuildHashSet { keys, count: n });
                                for kv in vals.into_iter().rev() {
                                    tasks.push(Task::Visit(kv));
                                }
                            }
                            HeapObj::Json(jr) => match jr {
                                JsonRepr::Null | JsonRepr::Bool(_) | JsonRepr::Int(_) | JsonRepr::Float(_) => {
                                    let new_id = self.alloc_with_gc(HeapObj::Json(jr), gc.as_deref_mut())?;
                                    results.push(Value::Heap(new_id));
                                }
                                JsonRepr::String(shid) => {
                                    tasks.push(Task::BuildJsonString);
                                    tasks.push(Task::Visit(Value::Heap(shid)));
                                }
                                JsonRepr::Array(ahid) => {
                                    tasks.push(Task::BuildJsonArray);
                                    tasks.push(Task::Visit(Value::Heap(ahid)));
                                }
                                JsonRepr::Object(ohid) => {
                                    tasks.push(Task::BuildJsonObject);
                                    tasks.push(Task::Visit(Value::Heap(ohid)));
                                }
                            },
                            HeapObj::Regex(r) => {
                                let new_id = self.alloc_with_gc(HeapObj::Regex(r), gc.as_deref_mut())?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::RegexMatch { start, end, text } => {
                                tasks.push(Task::BuildRegexMatch { start, end });
                                tasks.push(Task::Visit(Value::Heap(text)));
                            }
                            HeapObj::Captures { groups } => {
                                let mask: Vec<bool> = groups.iter().map(Option::is_some).collect();
                                tasks.push(Task::BuildCaptures { mask });
                                for g in groups.into_iter().flatten().rev() {
                                    tasks.push(Task::Visit(Value::Heap(g)));
                                }
                            }
                            HeapObj::DiffLine { tag, value } => {
                                tasks.push(Task::BuildDiffLine { tag });
                                tasks.push(Task::Visit(Value::Heap(value)));
                            }
                            HeapObj::TineError { variant, message } => {
                                tasks.push(Task::BuildTineError { variant });
                                tasks.push(Task::Visit(Value::Heap(message)));
                            }
                            HeapObj::RefCell { val, borrow_state } => {
                                if borrow_state < 0 {
                                    return Err(VmError::Panic(VmPanic {
                                        message: "RefCell already mutably borrowed".to_owned(),
                                        fn_idx: None,
                                        pc: None,
                                    }));
                                }
                                tasks.push(Task::BuildRefCell);
                                tasks.push(Task::Visit(val));
                            }
                            HeapObj::Cell(val) => {
                                tasks.push(Task::BuildCell);
                                tasks.push(Task::Visit(val));
                            }
                            HeapObj::BorrowError => {
                                let new_id = self.alloc_with_gc(HeapObj::BorrowError, gc.as_deref_mut())?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::BorrowMutError => {
                                let new_id = self.alloc_with_gc(HeapObj::BorrowMutError, gc.as_deref_mut())?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Future(_) => {
                                return Err(VmError::InvalidBytecode(
                                    "cannot deep-clone Future heap object".into(),
                                ));
                            }
                            HeapObj::Formatter(_) => {
                                return Err(VmError::InvalidBytecode(
                                    "cannot deep-clone Formatter heap object".into(),
                                ));
                            }
                            HeapObj::DebugBuilder(_) => {
                                return Err(VmError::InvalidBytecode(
                                    "cannot deep-clone DebugBuilder heap object".into(),
                                ));
                            }
                            HeapObj::MapEntry { .. } => {
                                return Err(VmError::InvalidBytecode(
                                    "cannot deep-clone MapEntry heap object".into(),
                                ));
                            }
                            HeapObj::RcBox { val, strong, .. } => {
                                if val.is_none() || strong == 0 {
                                    return Err(VmError::InvalidBytecode(
                                        "cannot clone dropped RcBox".into(),
                                    ));
                                }
                                if let HeapObj::RcBox { strong: s, .. } = self.get_mut(hid)? {
                                    *s = s.saturating_add(1);
                                }
                                results.push(Value::Heap(hid));
                            }
                            HeapObj::RefGuard {
                                cell_hid,
                                is_mut,
                                active,
                            } => {
                                if is_mut {
                                    return Err(VmError::InvalidBytecode(
                                        "cannot clone RefMut guard".into(),
                                    ));
                                }
                                if active {
                                    match self.get(cell_hid)? {
                                        HeapObj::RefCell { borrow_state, .. } if *borrow_state >= 0 => {}
                                        _ => {
                                            return Err(VmError::InvalidBytecode(
                                                "active shared RefGuard target is invalid".into(),
                                            ));
                                        }
                                    }
                                }
                                let new_id = self.alloc_with_gc(
                                    HeapObj::RefGuard {
                                        cell_hid,
                                        is_mut: false,
                                        active,
                                    },
                                    gc.as_deref_mut(),
                                )?;
                                if active
                                    && let HeapObj::RefCell { borrow_state, .. } = self.get_mut(cell_hid)?
                                {
                                    *borrow_state = borrow_state.saturating_add(1);
                                }
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Closure { fn_idx, captures } => {
                                let mut cap_is_owned = Vec::with_capacity(captures.len());
                                let mut ref_places = Vec::new();
                                let mut owned_vals = Vec::new();
                                for cap in captures {
                                    match cap {
                                        ClosureCapture::Owned(v) => {
                                            cap_is_owned.push(true);
                                            owned_vals.push(v);
                                        }
                                        ClosureCapture::Ref(p) => {
                                            cap_is_owned.push(false);
                                            ref_places.push(p);
                                        }
                                    }
                                }
                                tasks.push(Task::BuildClosure {
                                    fn_idx,
                                    cap_is_owned,
                                    ref_places,
                                });
                                for ov in owned_vals.into_iter().rev() {
                                    tasks.push(Task::Visit(ov));
                                }
                            }
                            HeapObj::DynError(inner) => {
                                tasks.push(Task::BuildDynError);
                                tasks.push(Task::Visit(inner));
                            }
                            HeapObj::Iter(node) => match node {
                                IterNode::SliceIter { .. }
                                | IterNode::SliceWindows { .. }
                                | IterNode::SliceChunks { .. }
                                | IterNode::StrChars { .. }
                                | IterNode::StrBytes { .. }
                                | IterNode::StrLines { .. }
                                | IterNode::StrSplit { .. }
                                | IterNode::StrRsplit { .. }
                                | IterNode::StrSplitWhitespace { .. }
                                | IterNode::MapIter { .. }
                                | IterNode::SetIter { .. }
                                | IterNode::OptionIter { .. }
                                | IterNode::Range { .. }
                                | IterNode::Empty
                                | IterNode::OptionIntoIter { item: None }
                                | IterNode::Once { item: None } => {
                                    let new_id = self.alloc_with_gc(
                                        HeapObj::Iter(node),
                                        gc.as_deref_mut(),
                                    )?;
                                    results.push(Value::Heap(new_id));
                                }
                                IterNode::VecIntoIter { items, front, back } => {
                                    let slice = &items[front..back];
                                    let count = slice.len();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::VecIntoIter { count },
                                        pop_count: count,
                                    });
                                    for item in slice.iter().rev() {
                                        tasks.push(Task::Visit(item.clone()));
                                    }
                                }
                                IterNode::MapIntoIter {
                                    entries,
                                    front,
                                    back,
                                    kind,
                                } => {
                                    let slice = &entries[front..back];
                                    let count = slice.len();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::MapIntoIter { count, kind },
                                        pop_count: count * 2,
                                    });
                                    for (k, v) in slice.iter().rev() {
                                        tasks.push(Task::Visit(v.clone()));
                                        tasks.push(Task::Visit(k.clone()));
                                    }
                                }
                                IterNode::SetIntoIter { items, front, back } => {
                                    let slice = &items[front..back];
                                    let count = slice.len();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::SetIntoIter { count },
                                        pop_count: count,
                                    });
                                    for item in slice.iter().rev() {
                                        tasks.push(Task::Visit(item.clone()));
                                    }
                                }
                                IterNode::OptionIntoIter { item: Some(v) } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::OptionIntoIter,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(v));
                                }
                                IterNode::Once { item: Some(v) } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Once,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(v));
                                }
                                IterNode::Repeat { item } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Repeat,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(item));
                                }
                                IterNode::FromFn { closure } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::FromFn,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(closure));
                                }
                                IterNode::Successors {
                                    next,
                                    cur_item,
                                    func,
                                } => {
                                    let has_next = next.is_some();
                                    let has_cur = cur_item.is_some();
                                    let pop_count =
                                        1 + usize::from(has_next) + usize::from(has_cur);
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Successors { has_next, has_cur },
                                        pop_count,
                                    });
                                    tasks.push(Task::Visit(func));
                                    if let Some(c) = cur_item {
                                        tasks.push(Task::Visit(c));
                                    }
                                    if let Some(n) = next {
                                        tasks.push(Task::Visit(n));
                                    }
                                }
                                IterNode::UserIter {
                                    state,
                                    next_fn,
                                    next_back_fn,
                                    len_fn,
                                } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::UserIter {
                                            next_fn,
                                            next_back_fn,
                                            len_fn,
                                        },
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(state));
                                }
                                IterNode::Map { inner, func } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Map,
                                        pop_count: 2,
                                    });
                                    tasks.push(Task::Visit(func));
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::FilterMap { inner, func } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::FilterMap,
                                        pop_count: 2,
                                    });
                                    tasks.push(Task::Visit(func));
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Filter {
                                    inner,
                                    pred,
                                    pending_item,
                                } => {
                                    let has_pending = pending_item.is_some();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Filter { has_pending },
                                        pop_count: 2 + usize::from(has_pending),
                                    });
                                    if let Some(p) = pending_item {
                                        tasks.push(Task::Visit(p));
                                    }
                                    tasks.push(Task::Visit(pred));
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Inspect {
                                    inner,
                                    func,
                                    pending_item,
                                } => {
                                    let has_pending = pending_item.is_some();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Inspect { has_pending },
                                        pop_count: 2 + usize::from(has_pending),
                                    });
                                    if let Some(p) = pending_item {
                                        tasks.push(Task::Visit(p));
                                    }
                                    tasks.push(Task::Visit(func));
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::FlatMap {
                                    inner,
                                    func,
                                    current_sub,
                                } => {
                                    let has_sub = current_sub.is_some();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::FlatMap { has_sub },
                                        pop_count: 2 + usize::from(has_sub),
                                    });
                                    if let Some(sub) = current_sub {
                                        tasks.push(Task::Visit(Value::Heap(sub)));
                                    }
                                    tasks.push(Task::Visit(func));
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Flatten { inner, current_sub } => {
                                    let has_sub = current_sub.is_some();
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Flatten { has_sub },
                                        pop_count: 1 + usize::from(has_sub),
                                    });
                                    if let Some(sub) = current_sub {
                                        tasks.push(Task::Visit(Value::Heap(sub)));
                                    }
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Enumerate { inner, count } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Enumerate { count },
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Take { inner, remaining } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Take { remaining },
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Skip { inner, remaining } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Skip { remaining },
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Rev { inner } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Rev,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Copied { inner } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Copied,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Cloned { inner } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Cloned,
                                        pop_count: 1,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                                IterNode::Zip { left, right } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Zip,
                                        pop_count: 2,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(right)));
                                    tasks.push(Task::Visit(Value::Heap(left)));
                                }
                                IterNode::Chain {
                                    first,
                                    second,
                                    first_done,
                                    second_done,
                                } => {
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Chain {
                                            first_done,
                                            second_done,
                                        },
                                        pop_count: 2,
                                    });
                                    tasks.push(Task::Visit(Value::Heap(second)));
                                    tasks.push(Task::Visit(Value::Heap(first)));
                                }
                                IterNode::Peekable { inner, peeked } => {
                                    let (has_peeked, peeked_some, inner_v) = match peeked {
                                        None => (false, false, None),
                                        Some(None) => (true, false, None),
                                        Some(Some(v)) => (true, true, Some(v)),
                                    };
                                    tasks.push(Task::BuildIter {
                                        plan: IterClonePlan::Peekable {
                                            has_peeked,
                                            peeked_some,
                                        },
                                        pop_count: 1 + usize::from(peeked_some),
                                    });
                                    if let Some(v) = inner_v {
                                        tasks.push(Task::Visit(v));
                                    }
                                    tasks.push(Task::Visit(Value::Heap(inner)));
                                }
                            },
                        }
                    }
                },
                Task::BuildTuple(n) => {
                    let start = results.len() - n;
                    let elems = results.drain(start..).collect();
                    let id = self.alloc_with_gc(HeapObj::Tuple(elems), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildArray(n) => {
                    let start = results.len() - n;
                    let elems = results.drain(start..).collect();
                    let id = self.alloc_with_gc(HeapObj::Array(elems), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildVec(n) => {
                    let start = results.len() - n;
                    let elems = results.drain(start..).collect();
                    let id = self.alloc_with_gc(HeapObj::Vec(elems), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildStruct { struct_id, count } => {
                    let start = results.len() - count;
                    let fields = results.drain(start..).collect();
                    let id = self.alloc_with_gc(HeapObj::Struct { struct_id, fields }, gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildEnum {
                    enum_id,
                    variant_idx,
                    count,
                } => {
                    let start = results.len() - count;
                    let fields = results.drain(start..).collect();
                    let id = self.alloc_with_gc(
                        HeapObj::Enum {
                            enum_id,
                            variant_idx,
                            fields,
                        },
                        gc.as_deref_mut(),
                    )?;
                    results.push(Value::Heap(id));
                }
                Task::BuildCapStruct { kind, keys } => {
                    let start = results.len() - keys.len();
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut map = BTreeMap::new();
                    for (k, v) in keys.into_iter().zip(vals) {
                        map.insert(k, v);
                    }
                    let id = self.alloc_with_gc(HeapObj::CapStruct { kind, fields: map }, gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildBox => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(HeapObj::Box(inner), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildDynTrait { vtable_id } => {
                    let Value::Heap(new_box_hid) = results.pop().unwrap() else {
                        unreachable!("cloning DynTrait box_hid always yields Value::Heap");
                    };
                    let id = self.alloc_with_gc(
                        HeapObj::DynTrait {
                            vtable_id,
                            box_hid: new_box_hid,
                        },
                        gc.as_deref_mut(),
                    )?;
                    results.push(Value::Heap(id));
                }
                Task::BuildOptionSome => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(HeapObj::Option(Some(inner)), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildResultOk => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(HeapObj::Result(Ok(inner)), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildResultErr => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(HeapObj::Result(Err(inner)), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildRange {
                    has_start,
                    has_end,
                    inclusive,
                } => {
                    let end = if has_end { Some(results.pop().unwrap()) } else { None };
                    let start = if has_start { Some(results.pop().unwrap()) } else { None };
                    let id = self.alloc_with_gc(
                        HeapObj::Range {
                            start,
                            end,
                            inclusive,
                        },
                        gc.as_deref_mut(),
                    )?;
                    results.push(Value::Heap(id));
                }
                Task::BuildBTreeMap { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut m = BTreeMap::new();
                    for ((vk, kv), vv) in keys.into_iter().zip(vals) {
                        let kv_cloned = self.deep_clone_simple_key_val_gc(&kv, gc.as_deref_mut())?;
                        m.insert(vk, (kv_cloned, vv));
                    }
                    let id = self.alloc_with_gc(HeapObj::BTreeMap(m), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildHashMap { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut m = DetHashMap::with_capacity(count);
                    for ((vk, kv), vv) in keys.into_iter().zip(vals) {
                        let kv_cloned = self.deep_clone_simple_key_val_gc(&kv, gc.as_deref_mut())?;
                        m.insert(vk, (kv_cloned, vv));
                    }
                    let id = self.alloc_with_gc(HeapObj::HashMap(m), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildBTreeSet { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut s = BTreeMap::new();
                    for (vk, kv) in keys.into_iter().zip(vals) {
                        s.insert(vk, kv);
                    }
                    let id = self.alloc_with_gc(HeapObj::BTreeSet(s), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildHashSet { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut s = DetHashMap::with_capacity(count);
                    for (vk, kv) in keys.into_iter().zip(vals) {
                        s.insert(vk, kv);
                    }
                    let id = self.alloc_with_gc(HeapObj::HashSet(s), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildJsonString => {
                    let Value::Heap(shid) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc_with_gc(HeapObj::Json(JsonRepr::String(shid)), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildJsonArray => {
                    let Value::Heap(ahid) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc_with_gc(HeapObj::Json(JsonRepr::Array(ahid)), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildJsonObject => {
                    let Value::Heap(ohid) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc_with_gc(HeapObj::Json(JsonRepr::Object(ohid)), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildRegexMatch { start, end } => {
                    let Value::Heap(text) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc_with_gc(
                        HeapObj::RegexMatch { start, end, text },
                        gc.as_deref_mut(),
                    )?;
                    results.push(Value::Heap(id));
                }
                Task::BuildCaptures { mask } => {
                    let n = mask.iter().filter(|b| **b).count();
                    let start = results.len() - n;
                    let cloned_matches: Vec<Value> = results.drain(start..).collect();
                    let mut it = cloned_matches.into_iter();
                    let mut groups = Vec::with_capacity(mask.len());
                    for present in mask {
                        if present {
                            let Value::Heap(mh) = it.next().unwrap() else {
                                unreachable!();
                            };
                            groups.push(Some(mh));
                        } else {
                            groups.push(None);
                        }
                    }
                    let id = self.alloc_with_gc(HeapObj::Captures { groups }, gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildDiffLine { tag } => {
                    let Value::Heap(value) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc_with_gc(HeapObj::DiffLine { tag, value }, gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildTineError { variant } => {
                    let Value::Heap(message) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc_with_gc(HeapObj::TineError { variant, message }, gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildRefCell => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(
                        HeapObj::RefCell {
                            val: inner,
                            borrow_state: 0,
                        },
                        gc.as_deref_mut(),
                    )?;
                    results.push(Value::Heap(id));
                }
                Task::BuildCell => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(HeapObj::Cell(inner), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildDynError => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc_with_gc(HeapObj::DynError(inner), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
                Task::BuildClosure {
                    fn_idx,
                    cap_is_owned,
                    ref_places,
                } => {
                    let owned_cnt = cap_is_owned.iter().filter(|&&b| b).count();
                    let start = results.len() - owned_cnt;
                    let drained: Vec<Value> = results.drain(start..).collect();
                    let mut owned_it = drained.into_iter();
                    let mut ref_it = ref_places.into_iter();
                    let mut captures = Vec::with_capacity(cap_is_owned.len());
                    for is_owned in cap_is_owned {
                        if is_owned {
                            captures.push(ClosureCapture::Owned(owned_it.next().unwrap()));
                        } else {
                            captures.push(ClosureCapture::Ref(ref_it.next().unwrap()));
                        }
                    }
                    let id = self.alloc_with_gc(
                        HeapObj::Closure { fn_idx, captures },
                        gc.as_deref_mut(),
                    )?;
                    results.push(Value::Heap(id));
                }
                Task::BuildIter { plan, pop_count } => {
                    let start = results.len() - pop_count;
                    let drained: Vec<Value> = results.drain(start..).collect();
                    let mut it = drained.into_iter();
                    let pop_hid = |val: Value| -> Result<HeapId, VmError> {
                        match val {
                            Value::Heap(h) => Ok(h),
                            other => Err(VmError::InvalidBytecode(format!(
                                "cloned Iter child expected Heap, got {other:?}"
                            ))),
                        }
                    };
                    let node = match plan {
                        IterClonePlan::VecIntoIter { count } => IterNode::VecIntoIter {
                            items: it.collect(),
                            front: 0,
                            back: count,
                        },
                        IterClonePlan::MapIntoIter { count, kind } => {
                            let mut entries = Vec::with_capacity(count);
                            for _ in 0..count {
                                let k = it.next().unwrap();
                                let v = it.next().unwrap();
                                entries.push((k, v));
                            }
                            IterNode::MapIntoIter {
                                entries,
                                front: 0,
                                back: count,
                                kind,
                            }
                        }
                        IterClonePlan::SetIntoIter { count } => IterNode::SetIntoIter {
                            items: it.collect(),
                            front: 0,
                            back: count,
                        },
                        IterClonePlan::OptionIntoIter => IterNode::OptionIntoIter {
                            item: Some(it.next().unwrap()),
                        },
                        IterClonePlan::Once => IterNode::Once {
                            item: Some(it.next().unwrap()),
                        },
                        IterClonePlan::Repeat => IterNode::Repeat {
                            item: it.next().unwrap(),
                        },
                        IterClonePlan::FromFn => IterNode::FromFn {
                            closure: it.next().unwrap(),
                        },
                        IterClonePlan::Successors { has_next, has_cur } => {
                            let next = if has_next { Some(it.next().unwrap()) } else { None };
                            let cur_item = if has_cur { Some(it.next().unwrap()) } else { None };
                            let func = it.next().unwrap();
                            IterNode::Successors {
                                next,
                                cur_item,
                                func,
                            }
                        }
                        IterClonePlan::UserIter {
                            next_fn,
                            next_back_fn,
                            len_fn,
                        } => IterNode::UserIter {
                            state: it.next().unwrap(),
                            next_fn,
                            next_back_fn,
                            len_fn,
                        },
                        IterClonePlan::Map => IterNode::Map {
                            inner: pop_hid(it.next().unwrap())?,
                            func: it.next().unwrap(),
                        },
                        IterClonePlan::FilterMap => IterNode::FilterMap {
                            inner: pop_hid(it.next().unwrap())?,
                            func: it.next().unwrap(),
                        },
                        IterClonePlan::Filter { has_pending } => IterNode::Filter {
                            inner: pop_hid(it.next().unwrap())?,
                            pred: it.next().unwrap(),
                            pending_item: if has_pending {
                                Some(it.next().unwrap())
                            } else {
                                None
                            },
                        },
                        IterClonePlan::Inspect { has_pending } => IterNode::Inspect {
                            inner: pop_hid(it.next().unwrap())?,
                            func: it.next().unwrap(),
                            pending_item: if has_pending {
                                Some(it.next().unwrap())
                            } else {
                                None
                            },
                        },
                        IterClonePlan::FlatMap { has_sub } => IterNode::FlatMap {
                            inner: pop_hid(it.next().unwrap())?,
                            func: it.next().unwrap(),
                            current_sub: if has_sub {
                                Some(pop_hid(it.next().unwrap())?)
                            } else {
                                None
                            },
                        },
                        IterClonePlan::Flatten { has_sub } => IterNode::Flatten {
                            inner: pop_hid(it.next().unwrap())?,
                            current_sub: if has_sub {
                                Some(pop_hid(it.next().unwrap())?)
                            } else {
                                None
                            },
                        },
                        IterClonePlan::Enumerate { count } => IterNode::Enumerate {
                            inner: pop_hid(it.next().unwrap())?,
                            count,
                        },
                        IterClonePlan::Take { remaining } => IterNode::Take {
                            inner: pop_hid(it.next().unwrap())?,
                            remaining,
                        },
                        IterClonePlan::Skip { remaining } => IterNode::Skip {
                            inner: pop_hid(it.next().unwrap())?,
                            remaining,
                        },
                        IterClonePlan::Rev => IterNode::Rev {
                            inner: pop_hid(it.next().unwrap())?,
                        },
                        IterClonePlan::Copied => IterNode::Copied {
                            inner: pop_hid(it.next().unwrap())?,
                        },
                        IterClonePlan::Cloned => IterNode::Cloned {
                            inner: pop_hid(it.next().unwrap())?,
                        },
                        IterClonePlan::Zip => IterNode::Zip {
                            left: pop_hid(it.next().unwrap())?,
                            right: pop_hid(it.next().unwrap())?,
                        },
                        IterClonePlan::Chain {
                            first_done,
                            second_done,
                        } => IterNode::Chain {
                            first: pop_hid(it.next().unwrap())?,
                            second: pop_hid(it.next().unwrap())?,
                            first_done,
                            second_done,
                        },
                        IterClonePlan::Peekable {
                            has_peeked,
                            peeked_some,
                        } => {
                            let inner = pop_hid(it.next().unwrap())?;
                            let peeked = if !has_peeked {
                                None
                            } else if !peeked_some {
                                Some(None)
                            } else {
                                Some(Some(it.next().unwrap()))
                            };
                            IterNode::Peekable { inner, peeked }
                        }
                    };
                    let id = self.alloc_with_gc(HeapObj::Iter(node), gc.as_deref_mut())?;
                    results.push(Value::Heap(id));
                }
            }
        }
        Ok(())
        })();
        if let Err(err) = clone_res {
            for item in results {
                let _ = self.drop_value(item);
            }
            return Err(err);
        }
        Ok(results.pop().unwrap_or(Value::Unit))
    }

    fn deep_clone_simple_key_val_gc(
        &mut self,
        kv: &Value,
        mut gc: Option<&mut HeapGcState>,
    ) -> Result<Value, VmError> {
        match kv {
            Value::Heap(hid) => {
                if let HeapObj::String(s) = self.get(*hid)? {
                    let s = s.clone();
                    let new_id = self.alloc_string_gc(s, gc.as_deref_mut())?;
                    return Ok(Value::Heap(new_id));
                }
                self.deep_clone_value_gc(kv, gc)
            }
            other => Ok(other.clone()),
        }
    }

    /// Clones `val` if it is a `Copy` heap aggregate (such as `[i32; N]` or a `#[derive(Copy)]` struct);
    /// otherwise returns `val.clone()` in O(1).
    pub fn copy_if_copy_aggregate(
        &mut self,
        module: &BcModule,
        val: &Value,
    ) -> Result<Value, VmError> {
        self.copy_if_copy_aggregate_gc(module, val, None)
    }

    /// Clones `val` if it is a `Copy` heap aggregate, reusing freed heap slots if `gc` is provided.
    pub fn copy_if_copy_aggregate_gc(
        &mut self,
        module: &BcModule,
        val: &Value,
        gc: Option<&mut HeapGcState>,
    ) -> Result<Value, VmError> {
        if matches!(val, Value::Heap(_)) && self.is_copy_value(module, val)? {
            self.deep_clone_value_gc(val, gc)
        } else {
            Ok(val.clone())
        }
    }

    /// Deterministically runs drop side-effects (`RefGuard` release, `Rc` / `Weak` refcount
    /// decrements, container traversal) using an explicit worklist so `Rc` cycles cannot
    /// overflow the host stack. Dropped owned container slots are replaced with `Unit` / emptied
    /// so subsequent drops are idempotent, while leaked `Rc` cycles remain allocated against memory limits.
    pub fn drop_value(&mut self, root: Value) -> Result<(), VmError> {
        if root.is_scalar_copy()
            || matches!(
                root,
                Value::Ref(_) | Value::Cap(_) | Value::FmtAlignment(_) | Value::FmtError
            )
        {
            return Ok(());
        }
        let mut work = vec![root];
        let mut visited_containers = std::collections::BTreeSet::<HeapId>::new();
        let mut steps = 0usize;
        while let Some(cur) = work.pop() {
            steps += 1;
            if steps > 10_000_000 {
                return Err(VmError::Limit(LimitKind::Memory));
            }
            match cur {
                Value::RefGuard(ghid) => {
                    let info = match self.get_mut(ghid)? {
                        HeapObj::RefGuard {
                            cell_hid,
                            is_mut,
                            active,
                        } => {
                            if *active {
                                *active = false;
                                Some((*cell_hid, *is_mut))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some((cell_hid, is_mut)) = info
                        && let HeapObj::RefCell { borrow_state, .. } = self.get_mut(cell_hid)?
                    {
                        if is_mut {
                            *borrow_state = 0;
                        } else if *borrow_state > 0 {
                            *borrow_state -= 1;
                        }
                    }
                }
                Value::Rc(hid) => {
                    let dropped_inner = match self.get_mut(hid)? {
                        HeapObj::RcBox { val, strong, .. } => {
                            if *strong > 0 {
                                *strong -= 1;
                                if *strong == 0 {
                                    val.take()
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(inner) = dropped_inner {
                        work.push(inner);
                    }
                }
                Value::Weak(Some(hid)) => {
                    if let HeapObj::RcBox { weak, .. } = self.get_mut(hid)? {
                        *weak = weak.saturating_sub(1);
                    }
                }
                Value::Weak(None) => {}
                Value::Heap(hid) => {
                    if !visited_containers.insert(hid) {
                        continue;
                    }
                    match self.get_mut(hid)? {
                        HeapObj::Box(inner) => {
                            if needs_drop_traverse(inner) {
                                let taken = std::mem::replace(inner, Value::Unit);
                                work.push(taken);
                            }
                        }
                        HeapObj::Cell(inner)
                        | HeapObj::DynError(inner)
                        | HeapObj::RefCell { val: inner, .. } => {
                            if needs_drop_traverse(inner) {
                                work.push(inner.clone());
                            }
                        }
                        HeapObj::Option(opt) => {
                            if let Some(v) = opt.as_ref()
                                && needs_drop_traverse(v)
                            {
                                work.push(v.clone());
                            }
                        }
                        HeapObj::Result(res) => match res {
                            Ok(v) | Err(v) if needs_drop_traverse(v) => work.push(v.clone()),
                            _ => {}
                        },
                        HeapObj::Tuple(elems)
                        | HeapObj::Array(elems)
                        | HeapObj::Vec(elems)
                        | HeapObj::Struct { fields: elems, .. }
                        | HeapObj::Enum { fields: elems, .. } => {
                            for v in elems.iter().rev() {
                                if needs_drop_traverse(v) {
                                    work.push(v.clone());
                                }
                            }
                        }
                        HeapObj::BTreeMap(m) => {
                            for (_, (k, v)) in m.iter().rev() {
                                if needs_drop_traverse(v) {
                                    work.push(v.clone());
                                }
                                if needs_drop_traverse(k) {
                                    work.push(k.clone());
                                }
                            }
                        }
                        HeapObj::HashMap(m) => {
                            let pairs: Vec<(Value, Value)> = m.values().cloned().collect();
                            for (k, v) in pairs.into_iter().rev() {
                                if needs_drop_traverse(&v) {
                                    work.push(v);
                                }
                                if needs_drop_traverse(&k) {
                                    work.push(k);
                                }
                            }
                        }
                        HeapObj::BTreeSet(s) => {
                            for (_, v) in s.iter().rev() {
                                if needs_drop_traverse(v) {
                                    work.push(v.clone());
                                }
                            }
                        }
                        HeapObj::HashSet(s) => {
                            let vals: Vec<Value> = s.values().cloned().collect();
                            for v in vals.into_iter().rev() {
                                if needs_drop_traverse(&v) {
                                    work.push(v);
                                }
                            }
                        }
                        HeapObj::DynTrait { box_hid, .. } => {
                            let bh = *box_hid;
                            work.push(Value::Heap(bh));
                        }
                        HeapObj::Closure { captures, .. } => {
                            let mut owned_vals = Vec::new();
                            for cap in captures.iter_mut() {
                                if let ClosureCapture::Owned(v) = cap
                                    && needs_drop_traverse(v)
                                {
                                    owned_vals.push(std::mem::replace(v, Value::Unit));
                                }
                            }
                            for v in owned_vals.into_iter().rev() {
                                work.push(v);
                            }
                        }
                    HeapObj::Future(state) => {
                        let taken = std::mem::replace(state, FutureState::Completed);
                        match taken {
                            FutureState::PendingFn { captures, args, .. } => {
                                for a in args.into_iter().rev() {
                                    work.push(a);
                                }
                                for cap in captures.into_iter().rev() {
                                    if let ClosureCapture::Owned(v) = cap {
                                        work.push(v);
                                    }
                                }
                            }
                            FutureState::PendingCapCall { receiver, args, .. } => {
                                for a in args.into_iter().rev() {
                                    work.push(a);
                                }
                                if let Some(r) = receiver {
                                    work.push(r);
                                }
                            }
                            FutureState::Suspended { frames, .. } => {
                                for frame in frames.into_iter().rev() {
                                    if let Some(j) = frame.active_join {
                                        for r in j.results.into_iter().flatten().rev() {
                                            work.push(r);
                                        }
                                    }
                                    for v in frame.regs.into_iter().rev() {
                                        work.push(v);
                                    }
                                }
                            }
                            FutureState::Ready(v) => work.push(v),
                            FutureState::AwaitingCapReply | FutureState::Completed => {}
                        }
                    }
                    HeapObj::Iter(node) => {
                        let mut extra = Vec::new();
                        match node {
                            IterNode::VecIntoIter { items, front, back }
                            | IterNode::SetIntoIter { items, front, back } => {
                                let taken = std::mem::take(items);
                                let f = *front;
                                let b = *back;
                                *front = 0;
                                *back = 0;
                                for item in taken
                                    .into_iter()
                                    .skip(f)
                                    .take(b.saturating_sub(f))
                                    .rev()
                                {
                                    extra.push(item);
                                }
                            }
                            IterNode::MapIntoIter {
                                entries,
                                front,
                                back,
                                kind,
                            } => {
                                let taken = std::mem::take(entries);
                                let f = *front;
                                let b = *back;
                                let k = *kind;
                                *front = 0;
                                *back = 0;
                                for (idx, (key_v, val_v)) in taken.into_iter().enumerate().rev() {
                                    if idx >= f && idx < b {
                                        extra.push(val_v);
                                        extra.push(key_v);
                                    } else {
                                        match k {
                                            MapIntoKind::Keys => extra.push(val_v),
                                            MapIntoKind::Values => extra.push(key_v),
                                            MapIntoKind::Entries => {}
                                        }
                                    }
                                }
                            }
                            IterNode::OptionIntoIter { item } => {
                                if let Some(v) = item.take() {
                                    extra.push(v);
                                }
                            }
                            IterNode::Map { inner, func }
                            | IterNode::FilterMap { inner, func } => {
                                let f = std::mem::replace(func, Value::Unit);
                                extra.push(Value::Heap(*inner));
                                extra.push(f);
                            }
                            IterNode::Filter {
                                inner,
                                pred,
                                pending_item,
                            } => {
                                let p = std::mem::replace(pred, Value::Unit);
                                if let Some(pi) = pending_item.take() {
                                    extra.push(pi);
                                }
                                extra.push(Value::Heap(*inner));
                                extra.push(p);
                            }
                            IterNode::FlatMap {
                                inner,
                                func,
                                current_sub,
                            } => {
                                let f = std::mem::replace(func, Value::Unit);
                                if let Some(sub) = current_sub.take() {
                                    extra.push(Value::Heap(sub));
                                }
                                extra.push(Value::Heap(*inner));
                                extra.push(f);
                            }
                            IterNode::Flatten { inner, current_sub } => {
                                if let Some(sub) = current_sub.take() {
                                    extra.push(Value::Heap(sub));
                                }
                                extra.push(Value::Heap(*inner));
                            }
                            IterNode::Enumerate { inner, .. }
                            | IterNode::Take { inner, .. }
                            | IterNode::Skip { inner, .. }
                            | IterNode::Rev { inner }
                            | IterNode::Copied { inner }
                            | IterNode::Cloned { inner } => {
                                extra.push(Value::Heap(*inner));
                            }
                            IterNode::Zip { left, right } => {
                                extra.push(Value::Heap(*right));
                                extra.push(Value::Heap(*left));
                            }
                            IterNode::Chain { first, second, .. } => {
                                extra.push(Value::Heap(*second));
                                extra.push(Value::Heap(*first));
                            }
                            IterNode::Peekable { inner, peeked } => {
                                if let Some(Some(pv)) = peeked.take() {
                                    extra.push(pv);
                                }
                                extra.push(Value::Heap(*inner));
                            }
                            IterNode::Inspect {
                                inner,
                                func,
                                pending_item,
                            } => {
                                let f = std::mem::replace(func, Value::Unit);
                                if let Some(pi) = pending_item.take() {
                                    extra.push(pi);
                                }
                                extra.push(Value::Heap(*inner));
                                extra.push(f);
                            }
                            IterNode::Once { item } => {
                                if let Some(v) = item.take() {
                                    extra.push(v);
                                }
                            }
                            IterNode::Repeat { item } => {
                                let v = std::mem::replace(item, Value::Unit);
                                extra.push(v);
                            }
                            IterNode::FromFn { closure } => {
                                let c = std::mem::replace(closure, Value::Unit);
                                extra.push(c);
                            }
                            IterNode::Successors {
                                next,
                                cur_item,
                                func,
                            } => {
                                let f = std::mem::replace(func, Value::Unit);
                                if let Some(nv) = next.take() {
                                    extra.push(nv);
                                }
                                if let Some(cv) = cur_item.take() {
                                    extra.push(cv);
                                }
                                extra.push(f);
                            }
                            IterNode::UserIter { state, .. } => {
                                let s = std::mem::replace(state, Value::Unit);
                                extra.push(s);
                            }
                            IterNode::SliceIter { .. }
                            | IterNode::SliceWindows { .. }
                            | IterNode::SliceChunks { .. }
                            | IterNode::StrChars { .. }
                            | IterNode::StrBytes { .. }
                            | IterNode::StrLines { .. }
                            | IterNode::StrSplit { .. }
                            | IterNode::StrRsplit { .. }
                            | IterNode::StrSplitWhitespace { .. }
                            | IterNode::MapIter { .. }
                            | IterNode::SetIter { .. }
                            | IterNode::OptionIter { .. }
                            | IterNode::Range { .. }
                            | IterNode::Empty => {}
                        }
                        work.extend(extra);
                    }
                    _ => {}
                }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Replaces a moved-out field/slot inside an owned heap container with `Value::Unit` without
    /// running `drop_value` on the old slot value.
    pub fn clear_moved_slot(&mut self, hid: HeapId, idx: usize) -> Result<(), VmError> {
        match self.get_mut(hid)? {
            HeapObj::Tuple(elems) | HeapObj::Array(elems) | HeapObj::Vec(elems) => {
                if let Some(slot) = elems.get_mut(idx) {
                    *slot = Value::Unit;
                }
            }
            HeapObj::Struct { fields, .. } | HeapObj::Enum { fields, .. } => {
                if let Some(slot) = fields.get_mut(idx) {
                    *slot = Value::Unit;
                }
            }
            HeapObj::Option(Some(inner)) if idx == 0 => {
                *inner = Value::Unit;
            }
            HeapObj::Result(Ok(inner) | Err(inner)) if idx == 0 => {
                *inner = Value::Unit;
            }
            HeapObj::Box(inner) if idx == 0 => {
                *inner = Value::Unit;
            }
            HeapObj::DynTrait { box_hid, .. } if idx == 0 => {
                let bh = *box_hid;
                if let HeapObj::Box(inner) = self.get_mut(bh)? {
                    *inner = Value::Unit;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[inline]
fn needs_drop_traverse(v: &Value) -> bool {
    !v.is_scalar_copy()
        && !matches!(
            v,
            Value::Ref(_) | Value::Cap(_) | Value::FmtAlignment(_) | Value::FmtError
        )
}

/// Runtime-only mark-and-sweep GC metadata owned by [`crate::vm::Vm`] (not serialized in snapshots).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeapGcState {
    pub free_list: Vec<u32>,
    pub freed_mask: Vec<bool>,
    pub next_gc_bytes: u64,
    pub gc_cycles: u64,
    pub low_reclaim_streak: u32,
}

impl HeapGcState {
    pub fn with_initial_limit(max_memory_bytes: u64) -> Self {
        Self {
            free_list: Vec::new(),
            freed_mask: Vec::new(),
            next_gc_bytes: compute_next_gc_bytes(0, max_memory_bytes),
            gc_cycles: 0,
            low_reclaim_streak: 0,
        }
    }
}

/// Computes deterministic next GC byte watermark from current `live_bytes` and `max_memory_bytes`.
pub fn compute_next_gc_bytes(live_bytes: u64, max_memory_bytes: u64) -> u64 {
    let soft_headroom = (max_memory_bytes / 16).min(64 * 1024);
    if max_memory_bytes > soft_headroom && live_bytes < max_memory_bytes - soft_headroom {
        live_bytes
            .saturating_mul(2)
            .max(64 * 1024)
            .min(max_memory_bytes - soft_headroom)
    } else {
        let rem = max_memory_bytes.saturating_sub(live_bytes);
        live_bytes
            .saturating_add((rem / 2).max(256))
            .min(max_memory_bytes)
    }
}

/// Mutable borrow of [`MeteredHeap`] paired with optional runtime [`HeapGcState`] for free-list reuse.
pub struct GcHeapMut<'a> {
    pub heap: &'a mut MeteredHeap,
    pub gc: Option<&'a mut HeapGcState>,
}

impl<'a> GcHeapMut<'a> {
    pub fn new(heap: &'a mut MeteredHeap, gc: &'a mut HeapGcState) -> Self {
        Self { heap, gc: Some(gc) }
    }

    pub fn uncollected(heap: &'a mut MeteredHeap) -> Self {
        Self { heap, gc: None }
    }

    #[inline]
    pub fn alloc(&mut self, obj: HeapObj) -> Result<HeapId, VmError> {
        self.heap.alloc_with_gc(obj, self.gc.as_deref_mut())
    }

    #[inline]
    pub fn alloc_with_cost(&mut self, obj: HeapObj, byte_cost: u64) -> Result<HeapId, VmError> {
        self.heap
            .alloc_with_cost_gc(obj, byte_cost, self.gc.as_deref_mut())
    }

    #[inline]
    pub fn alloc_string(&mut self, s: String) -> Result<HeapId, VmError> {
        self.heap.alloc_string_gc(s, self.gc.as_deref_mut())
    }

    #[inline]
    pub fn deep_clone_value(&mut self, val: &Value) -> Result<Value, VmError> {
        self.heap.deep_clone_value_gc(val, self.gc.as_deref_mut())
    }

    #[inline]
    pub fn copy_if_copy_aggregate(
        &mut self,
        module: &BcModule,
        val: &Value,
    ) -> Result<Value, VmError> {
        self.heap
            .copy_if_copy_aggregate_gc(module, val, self.gc.as_deref_mut())
    }
}

impl std::ops::Deref for GcHeapMut<'_> {
    type Target = MeteredHeap;

    fn deref(&self) -> &Self::Target {
        self.heap
    }
}

impl std::ops::DerefMut for GcHeapMut<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.heap
    }
}
