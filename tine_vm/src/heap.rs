use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tine_bc::{BcModule, FnIdx};
use tine_check::hir::CapTyKind;
use tine_std::collections::HashMap as DetHashMap;

use crate::error::{LimitKind, VmError};
use crate::iter::IterNode;
use crate::value::{DiffTagVal, HeapId, Place, Value, ValueKey};

/// Deterministic byte weight charged per slot in `Vec`/`Tuple`/`Array`/`Struct`/`Enum`.
pub const SLOT_BYTES: u64 = 24;
/// Deterministic byte weight charged per map/set entry.
pub const MAP_ENTRY_BYTES: u64 = 48;
/// Base byte weight for any heap allocation.
pub const BASE_OBJ_BYTES: u64 = 24;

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
        let cost = obj.estimated_bytes();
        self.alloc_with_cost(obj, cost)
    }

    /// Allocates a [`HeapObj`] with an explicit pre-reserved byte cost (e.g. `with_capacity`).
    pub fn alloc_with_cost(&mut self, obj: HeapObj, byte_cost: u64) -> Result<HeapId, VmError> {
        self.charge_bytes(byte_cost)?;
        let id = u32::try_from(self.slots.len()).map_err(|_| VmError::Limit(LimitKind::Memory))?;
        self.slots.push(HeapSlot { obj, byte_cost });
        Ok(HeapId(id))
    }

    /// Allocates a metered string after checking its byte length against `max_memory_bytes`.
    pub fn alloc_string(&mut self, s: String) -> Result<HeapId, VmError> {
        self.alloc(HeapObj::String(s))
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

    /// Recomputes `slot[id].byte_cost` after shrinking or updating an object.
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
                Value::Cap(_) => return Ok(false),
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
        }

        let mut tasks = vec![Task::Visit(val.clone())];
        let mut results: Vec<Value> = Vec::new();
        let mut total_ops = 0usize;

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
                    Value::Heap(hid) => {
                        let obj = self.get(hid)?.clone();
                        match obj {
                            HeapObj::String(s) => {
                                let new_id = self.alloc_string(s)?;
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
                                let new_id = self.alloc(HeapObj::Grant(g))?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Box(inner) => {
                                tasks.push(Task::BuildBox);
                                tasks.push(Task::Visit(inner));
                            }
                            HeapObj::DynTrait { vtable_id, box_hid } => {
                                let new_id = self.alloc(HeapObj::DynTrait { vtable_id, box_hid })?;
                                results.push(Value::Heap(new_id));
                            }
                            HeapObj::Option(None) => {
                                let new_id = self.alloc(HeapObj::Option(None))?;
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
                                    let new_id = self.alloc(HeapObj::Json(jr))?;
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
                                let new_id = self.alloc(HeapObj::Regex(r))?;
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
                            other => {
                                let new_id = self.alloc(other)?;
                                results.push(Value::Heap(new_id));
                            }
                        }
                    }
                },
                Task::BuildTuple(n) => {
                    let start = results.len() - n;
                    let elems = results.drain(start..).collect();
                    let id = self.alloc(HeapObj::Tuple(elems))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildArray(n) => {
                    let start = results.len() - n;
                    let elems = results.drain(start..).collect();
                    let id = self.alloc(HeapObj::Array(elems))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildVec(n) => {
                    let start = results.len() - n;
                    let elems = results.drain(start..).collect();
                    let id = self.alloc(HeapObj::Vec(elems))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildStruct { struct_id, count } => {
                    let start = results.len() - count;
                    let fields = results.drain(start..).collect();
                    let id = self.alloc(HeapObj::Struct { struct_id, fields })?;
                    results.push(Value::Heap(id));
                }
                Task::BuildEnum {
                    enum_id,
                    variant_idx,
                    count,
                } => {
                    let start = results.len() - count;
                    let fields = results.drain(start..).collect();
                    let id = self.alloc(HeapObj::Enum {
                        enum_id,
                        variant_idx,
                        fields,
                    })?;
                    results.push(Value::Heap(id));
                }
                Task::BuildCapStruct { kind, keys } => {
                    let start = results.len() - keys.len();
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut map = BTreeMap::new();
                    for (k, v) in keys.into_iter().zip(vals) {
                        map.insert(k, v);
                    }
                    let id = self.alloc(HeapObj::CapStruct { kind, fields: map })?;
                    results.push(Value::Heap(id));
                }
                Task::BuildBox => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc(HeapObj::Box(inner))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildOptionSome => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc(HeapObj::Option(Some(inner)))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildResultOk => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc(HeapObj::Result(Ok(inner)))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildResultErr => {
                    let inner = results.pop().unwrap();
                    let id = self.alloc(HeapObj::Result(Err(inner)))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildRange {
                    has_start,
                    has_end,
                    inclusive,
                } => {
                    let end = if has_end { Some(results.pop().unwrap()) } else { None };
                    let start = if has_start { Some(results.pop().unwrap()) } else { None };
                    let id = self.alloc(HeapObj::Range {
                        start,
                        end,
                        inclusive,
                    })?;
                    results.push(Value::Heap(id));
                }
                Task::BuildBTreeMap { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut m = BTreeMap::new();
                    for ((vk, kv), vv) in keys.into_iter().zip(vals) {
                        let kv_cloned = self.deep_clone_simple_key_val(&kv)?;
                        m.insert(vk, (kv_cloned, vv));
                    }
                    let id = self.alloc(HeapObj::BTreeMap(m))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildHashMap { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut m = DetHashMap::with_capacity(count);
                    for ((vk, kv), vv) in keys.into_iter().zip(vals) {
                        let kv_cloned = self.deep_clone_simple_key_val(&kv)?;
                        m.insert(vk, (kv_cloned, vv));
                    }
                    let id = self.alloc(HeapObj::HashMap(m))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildBTreeSet { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut s = BTreeMap::new();
                    for (vk, kv) in keys.into_iter().zip(vals) {
                        s.insert(vk, kv);
                    }
                    let id = self.alloc(HeapObj::BTreeSet(s))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildHashSet { keys, count } => {
                    let start = results.len() - count;
                    let vals: Vec<Value> = results.drain(start..).collect();
                    let mut s = DetHashMap::with_capacity(count);
                    for (vk, kv) in keys.into_iter().zip(vals) {
                        s.insert(vk, kv);
                    }
                    let id = self.alloc(HeapObj::HashSet(s))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildJsonString => {
                    let Value::Heap(shid) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc(HeapObj::Json(JsonRepr::String(shid)))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildJsonArray => {
                    let Value::Heap(ahid) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc(HeapObj::Json(JsonRepr::Array(ahid)))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildJsonObject => {
                    let Value::Heap(ohid) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc(HeapObj::Json(JsonRepr::Object(ohid)))?;
                    results.push(Value::Heap(id));
                }
                Task::BuildRegexMatch { start, end } => {
                    let Value::Heap(text) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc(HeapObj::RegexMatch { start, end, text })?;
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
                    let id = self.alloc(HeapObj::Captures { groups })?;
                    results.push(Value::Heap(id));
                }
                Task::BuildDiffLine { tag } => {
                    let Value::Heap(value) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc(HeapObj::DiffLine { tag, value })?;
                    results.push(Value::Heap(id));
                }
                Task::BuildTineError { variant } => {
                    let Value::Heap(message) = results.pop().unwrap() else {
                        unreachable!();
                    };
                    let id = self.alloc(HeapObj::TineError { variant, message })?;
                    results.push(Value::Heap(id));
                }
            }
        }
        Ok(results.pop().unwrap_or(Value::Unit))
    }

    fn deep_clone_simple_key_val(&mut self, kv: &Value) -> Result<Value, VmError> {
        match kv {
            Value::Heap(hid) => {
                if let HeapObj::String(s) = self.get(*hid)? {
                    let s = s.clone();
                    let new_id = self.alloc_string(s)?;
                    return Ok(Value::Heap(new_id));
                }
                self.deep_clone_value(kv)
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
        if matches!(val, Value::Heap(_)) && self.is_copy_value(module, val)? {
            self.deep_clone_value(val)
        } else {
            Ok(val.clone())
        }
    }
}
