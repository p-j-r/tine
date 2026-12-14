use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tine_bc::{BcModule, Reg};
use tine_check::hir::{CheckedTy, FormatMode, FormatSpec};
use tine_std::TineError;
use tine_std::collections::HashMap as DetHashMap;
use tine_std::json::Value as JsonValue;

use crate::error::{LimitKind, VmError};
use crate::json_conv::{json_repr_to_std, json_to_typed_value_gc, std_json_to_heap_gc};
use crate::heap::{
    ClosureCapture, DebugBuilderKind, FmtState, GcHeapMut, GrantVal, HeapObj, JsonRepr,
    MeteredHeap,
};
use crate::value::{HeapId, Place, PlaceRoot, Projection, Value, ValueKey};

/// Read-only access to local frame registers for resolving [`PlaceRoot::Local`].
pub trait LocalReader {
    fn get_local(&self, frame_idx: usize, reg: Reg) -> Result<&Value, VmError>;
}

/// Resolved slice target for reading elements or slicing.
#[derive(Debug, Clone)]
pub enum ResolvedSlice {
    HeapVec { hid: HeapId, start: usize, end: usize, is_mut: bool },
    HeapArray { hid: HeapId, start: usize, end: usize, is_mut: bool },
    StaticBytes { pool_idx: u32, start: usize, end: usize },
    HeapStrBytes { hid: HeapId, start: usize, end: usize },
    StaticStrBytes { pool_idx: u32, start: usize, end: usize },
}

impl ResolvedSlice {
    pub fn len(&self) -> usize {
        match self {
            Self::HeapVec { start, end, .. }
            | Self::HeapArray { start, end, .. }
            | Self::StaticBytes { start, end, .. }
            | Self::HeapStrBytes { start, end, .. }
            | Self::StaticStrBytes { start, end, .. } => end.saturating_sub(*start),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Resolved UTF-8 string slice target.
#[derive(Debug, Clone)]
pub struct ResolvedStr {
    pub root: PlaceRoot,
    pub start: usize,
    pub end: usize,
    pub is_mut: bool,
}

/// Resolves a [`Place`] to its target [`Value`], returning an owned clone (dereferencing intermediate `Ref`/`Box` only on `Projection::Deref`).
pub fn read_place_value(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    place: &Place,
) -> Result<Value, VmError> {
    let mut cur: Value = match &place.root {
        PlaceRoot::Local { frame_idx, reg } => locals.get_local(*frame_idx, *reg)?.clone(),
        PlaceRoot::Heap(hid) => Value::Heap(*hid),
        PlaceRoot::StaticStr(idx) => {
            if place.proj.is_empty() {
                return Ok(Value::Ref(Place::static_str(*idx)));
            }
            Value::Ref(Place::static_str(*idx))
        }
        PlaceRoot::StaticBytes(idx) => {
            if place.proj.is_empty() {
                return Ok(Value::Ref(Place::static_bytes(*idx)));
            }
            Value::Ref(Place::static_bytes(*idx))
        }
        PlaceRoot::StaticJsonNull => return Ok(Value::Unit),
    };

    let mut i = 0usize;
    while i < place.proj.len() {
        let p = &place.proj[i];
        match p {
            Projection::Deref => {
                match cur {
                    Value::Ref(inner_p) => {
                        cur = read_place_value(module, heap, locals, &inner_p)?;
                    }
                    Value::Rc(hid) => match heap.get(hid)? {
                        HeapObj::RcBox {
                            val: Some(inner), ..
                        } => cur = inner.clone(),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "Deref projection on Rc object {other:?}"
                            )));
                        }
                    },
                    Value::RefGuard(ghid) => match heap.get(ghid)? {
                        HeapObj::RefGuard { cell_hid, .. } => match heap.get(*cell_hid)? {
                            HeapObj::RefCell { val, .. } => cur = val.clone(),
                            other => {
                                return Err(VmError::InvalidBytecode(format!(
                                    "RefGuard target not RefCell: {other:?}"
                                )));
                            }
                        },
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "RefGuard projection on {other:?}"
                            )));
                        }
                    },
                    Value::Heap(hid) => match heap.get(hid)? {
                        HeapObj::Box(inner) | HeapObj::Cell(inner) => cur = inner.clone(),
                        HeapObj::RcBox {
                            val: Some(inner), ..
                        } => cur = inner.clone(),
                        HeapObj::RefCell { val, .. } => cur = val.clone(),
                        other => {
                            return Err(VmError::InvalidBytecode(format!(
                                "Deref projection on non-pointer heap object {other:?}"
                            )));
                        }
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "Deref projection on non-pointer {other:?}"
                        )));
                    }
                }
                i += 1;
            }
            Projection::Field(fidx) => {
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("Field projection on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Tuple(fs) | HeapObj::Struct { fields: fs, .. } | HeapObj::Enum { fields: fs, .. } => fs
                        .get(*fidx)
                        .cloned()
                        .ok_or_else(|| VmError::InvalidBytecode(format!("field index {fidx} out of bounds")))?,
                    HeapObj::Option(Some(v)) if *fidx == 0 => v.clone(),
                    HeapObj::Result(Ok(v) | Err(v)) if *fidx == 0 => v.clone(),
                    HeapObj::Json(JsonRepr::Bool(b)) if *fidx == 0 => Value::Bool(*b),
                    HeapObj::Json(JsonRepr::Int(n)) if *fidx == 0 => Value::I64(*n),
                    HeapObj::Json(JsonRepr::Float(f)) if *fidx == 0 => Value::F64(*f),
                    HeapObj::Json(JsonRepr::String(sh) | JsonRepr::Array(sh) | JsonRepr::Object(sh))
                        if *fidx == 0 =>
                    {
                        Value::Heap(*sh)
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "Field({fidx}) projection on {other:?}"
                        )));
                    }
                };
                i += 1;
            }
            Projection::ClosureCapture(cidx) => {
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode(
                        "ClosureCapture projection on non-heap".into(),
                    ));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Closure { captures, .. } => match captures.get(*cidx) {
                        Some(ClosureCapture::Owned(v)) => v.clone(),
                        Some(ClosureCapture::Ref(p)) => {
                            read_place_value(module, heap, locals, p)?
                        }
                        None => {
                            return Err(VmError::InvalidBytecode(format!(
                                "closure capture index {cidx} out of bounds"
                            )));
                        }
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "ClosureCapture({cidx}) projection on {other:?}"
                        )));
                    }
                };
                i += 1;
            }
            Projection::CapField(name) => {
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("CapField projection on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::CapStruct { fields, .. } => fields.get(name).cloned().ok_or_else(|| {
                        VmError::InvalidBytecode(format!("unknown cap field `{name}`"))
                    })?,
                    HeapObj::RegexMatch { start, end, text } => match name.as_str() {
                        "start" => Value::Usize(*start),
                        "end" => Value::Usize(*end),
                        "text" => Value::Heap(*text),
                        _ => {
                            return Err(VmError::InvalidBytecode(format!(
                                "unknown Match field `{name}`"
                            )));
                        }
                    },
                    HeapObj::DiffLine { tag, value } => match name.as_str() {
                        "tag" => Value::DiffTag(*tag),
                        "value" => Value::Heap(*value),
                        _ => {
                            return Err(VmError::InvalidBytecode(format!(
                                "unknown DiffLine field `{name}`"
                            )));
                        }
                    },
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "CapField({name}) projection on {other:?}"
                        )));
                    }
                };
                i += 1;
            }
            Projection::Index(idx) => {
                if matches!(cur, Value::Ref(_))
                    && let Ok(rs) = resolve_slice(module, heap, locals, &cur)
                {
                    cur = read_slice_elem_at(module, heap, &rs, *idx)?;
                    i += 1;
                    continue;
                }
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("Index projection on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Vec(v) | HeapObj::Array(v) => v.get(*idx).cloned().ok_or_else(|| {
                        VmError::Panic(crate::error::VmPanic {
                            message: format!(
                                "index out of bounds: the len is {} but the index is {}",
                                v.len(),
                                idx
                            ),
                            fn_idx: None,
                            pc: None,
                        })
                    })?,
                    HeapObj::String(s) => {
                        let b = s.as_bytes().get(*idx).copied().ok_or_else(|| {
                            VmError::Panic(crate::error::VmPanic {
                                message: format!(
                                    "index out of bounds: the len is {} but the index is {}",
                                    s.len(),
                                    idx
                                ),
                                fn_idx: None,
                                pc: None,
                            })
                        })?;
                        Value::U8(b)
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "Index({idx}) projection on {other:?}"
                        )));
                    }
                };
                i += 1;
            }
            Projection::MapKey(vk) => {
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("MapKey projection on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::BTreeMap(m) => m
                        .get(vk)
                        .map(|(_, v)| v.clone())
                        .ok_or_else(|| VmError::Panic(crate::error::VmPanic {
                            message: "no entry found for key".into(),
                            fn_idx: None,
                            pc: None,
                        }))?,
                    HeapObj::HashMap(m) => m
                        .get(vk)
                        .map(|(_, v)| v.clone())
                        .ok_or_else(|| VmError::Panic(crate::error::VmPanic {
                            message: "no entry found for key".into(),
                            fn_idx: None,
                            pc: None,
                        }))?,
                    HeapObj::BTreeSet(s) => s
                        .get(vk)
                        .cloned()
                        .ok_or_else(|| VmError::InvalidBytecode("missing BTreeSet key".into()))?,
                    HeapObj::HashSet(s) => s
                        .get(vk)
                        .cloned()
                        .ok_or_else(|| VmError::InvalidBytecode("missing HashSet key".into()))?,
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "MapKey projection on {other:?}"
                        )));
                    }
                };
                i += 1;
            }
            Projection::MapEntryKey(vk) => {
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("MapEntryKey projection on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::BTreeMap(m) => m
                        .get(vk)
                        .map(|(k, _)| k.clone())
                        .ok_or_else(|| VmError::InvalidBytecode("missing BTreeMap entry key".into()))?,
                    HeapObj::HashMap(m) => m
                        .get(vk)
                        .map(|(k, _)| k.clone())
                        .ok_or_else(|| VmError::InvalidBytecode("missing HashMap entry key".into()))?,
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "MapEntryKey projection on {other:?}"
                        )));
                    }
                };
                i += 1;
            }
            Projection::JsonKey(key) => {
                cur = deref_to_heap_val(module, heap, locals, cur)?;
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("JsonKey projection on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Json(JsonRepr::Object(ohid)) => match heap.get(*ohid)? {
                        HeapObj::BTreeMap(m) => m
                            .get(&ValueKey::String(key.clone()))
                            .map(|(_, v)| v.clone())
                            .unwrap_or(Value::Ref(Place {
                                root: PlaceRoot::StaticJsonNull,
                                proj: Vec::new(),
                                is_mut: false,
                            })),
                        _ => Value::Ref(Place {
                            root: PlaceRoot::StaticJsonNull,
                            proj: Vec::new(),
                            is_mut: false,
                        }),
                    },
                    _ => Value::Ref(Place {
                        root: PlaceRoot::StaticJsonNull,
                        proj: Vec::new(),
                        is_mut: false,
                    }),
                };
                i += 1;
            }
            Projection::SliceRange { .. } | Projection::AsBytes => {
                let mut j = i;
                while j < place.proj.len()
                    && matches!(
                        place.proj[j],
                        Projection::SliceRange { .. } | Projection::AsBytes
                    )
                {
                    j += 1;
                }
                let rem_slice_proj = place.proj[i..j].to_vec();
                let slice_val = match cur {
                    Value::Heap(hid) => Value::Ref(Place {
                        root: PlaceRoot::Heap(hid),
                        proj: rem_slice_proj,
                        is_mut: place.is_mut,
                    }),
                    Value::Ref(p) => {
                        let mut combined = p.proj;
                        combined.extend(rem_slice_proj);
                        Value::Ref(Place {
                            root: p.root,
                            proj: combined,
                            is_mut: place.is_mut,
                        })
                    }
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "SliceRange/AsBytes projection on non-slice".into(),
                        ));
                    }
                };
                if j == place.proj.len() {
                    return Ok(slice_val);
                }
                if let Projection::Index(idx) = place.proj[j] {
                    let rs = resolve_slice(module, heap, locals, &slice_val)?;
                    cur = read_slice_elem_at(module, heap, &rs, idx)?;
                    i = j + 1;
                } else {
                    cur = slice_val;
                    i = j;
                }
            }
            Projection::IterPendingItem => {
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("IterPendingItem on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Iter(crate::iter::IterNode::Filter { pending_item: Some(v), .. })
                    | HeapObj::Iter(crate::iter::IterNode::Inspect { pending_item: Some(v), .. }) => {
                        v.clone()
                    }
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "IterPendingItem missing on iter node".into(),
                        ));
                    }
                };
                i += 1;
            }
            Projection::IterPeekedItem => {
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("IterPeekedItem on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Iter(crate::iter::IterNode::Peekable {
                        peeked: Some(Some(v)),
                        ..
                    }) => v.clone(),
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "IterPeekedItem missing on peekable".into(),
                        ));
                    }
                };
                i += 1;
            }
            Projection::UserIterState => {
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("UserIterState on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Iter(crate::iter::IterNode::UserIter { state, .. }) => state.clone(),
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "UserIterState on non-UserIter".into(),
                        ));
                    }
                };
                i += 1;
            }
            Projection::SuccessorsCurItem => {
                let Value::Heap(hid) = cur else {
                    return Err(VmError::InvalidBytecode("SuccessorsCurItem on non-heap".into()));
                };
                cur = match heap.get(hid)? {
                    HeapObj::Iter(crate::iter::IterNode::Successors {
                        cur_item: Some(v),
                        ..
                    }) => v.clone(),
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "SuccessorsCurItem missing on Successors".into(),
                        ));
                    }
                };
                i += 1;
            }
        }
    }
    Ok(cur)
}

fn deref_to_heap_val(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    mut cur: Value,
) -> Result<Value, VmError> {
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
                let next = read_place_value(module, heap, locals, p)?;
                if next == cur {
                    return Ok(cur);
                }
                cur = next;
            }
            Value::Rc(hid) => match heap.get(*hid)? {
                HeapObj::RcBox {
                    val: Some(inner), ..
                } => cur = inner.clone(),
                _ => return Ok(cur),
            },
            Value::RefGuard(ghid) => match heap.get(*ghid)? {
                HeapObj::RefGuard { cell_hid, .. } => match heap.get(*cell_hid)? {
                    HeapObj::RefCell { val, .. } => cur = val.clone(),
                    _ => return Ok(cur),
                },
                _ => return Ok(cur),
            },
            Value::Heap(hid) => {
                if let HeapObj::Box(inner) = heap.get(*hid)? {
                    cur = inner.clone();
                } else {
                    return Ok(Value::Heap(*hid));
                }
            }
            _ => return Ok(cur),
        }
    }
    Err(VmError::Limit(LimitKind::RecursionDepth))
}

/// Read-write access to frame locals for mutating [`PlaceRoot::Local`].
pub trait LocalWriter: LocalReader {
    fn set_local(&mut self, frame_idx: usize, reg: Reg, val: Value) -> Result<(), VmError>;
}

/// Mutable slice window inside a `HeapObj::Vec` or `HeapObj::Array`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutSliceTarget {
    pub hid: HeapId,
    pub start: usize,
    pub end: usize,
}

fn read_single_step_for_write(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalWriter,
    cur: Value,
    proj: &Projection,
) -> Result<Value, VmError> {
    let single = Place {
        root: match cur {
            Value::Heap(hid) => PlaceRoot::Heap(hid),
            Value::Rc(hid) => PlaceRoot::Heap(hid),
            Value::RefGuard(ghid) => match heap.get(ghid)? {
                HeapObj::RefGuard { cell_hid, .. } => PlaceRoot::Heap(*cell_hid),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "RefGuard project target {other:?}"
                    )));
                }
            },
            other => {
                let p = match other {
                    Value::Ref(rp) => rp,
                    _ => {
                        return Err(VmError::InvalidBytecode(format!(
                            "cannot project {proj:?} through {other:?}"
                        )));
                    }
                };
                let mut combined = p.proj;
                combined.push(proj.clone());
                return read_place_value(
                    module,
                    heap,
                    locals,
                    &Place {
                        root: p.root,
                        proj: combined,
                        is_mut: p.is_mut,
                    },
                );
            }
        },
        proj: vec![proj.clone()],
        is_mut: true,
    };
    read_place_value(module, heap, locals, &single)
}

/// Normalizes a [`Place`] by chasing `Value::Ref` and `ClosureCapture::Ref` until reaching
/// the direct container + non-ref leaf projection (or an empty-projection `PlaceRoot::Local`).
fn normalize_place_for_write<L: LocalWriter>(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &L,
    place: &Place,
) -> Result<Place, VmError> {
    let mut cur_place = place.clone();
    for _ in 0..32 {
        let mut cur_val = match &cur_place.root {
            PlaceRoot::Local { frame_idx, reg } => locals.get_local(*frame_idx, *reg)?.clone(),
            PlaceRoot::Heap(hid) => Value::Heap(*hid),
            PlaceRoot::StaticStr(_) | PlaceRoot::StaticBytes(_) | PlaceRoot::StaticJsonNull => {
                return Err(VmError::InvalidBytecode(
                    "cannot mutably write through static literal".into(),
                ));
            }
        };
        let mut restarted = false;
        for i in 0..cur_place.proj.len() {
            let proj = &cur_place.proj[i];
            // Unwrap intermediate `Value::Ref` if encountered before a projection step
            if let Value::Ref(inner_p) = &cur_val {
                let rem = if matches!(proj, Projection::Deref) {
                    cur_place.proj[i + 1..].to_vec()
                } else {
                    cur_place.proj[i..].to_vec()
                };
                let mut combined = inner_p.proj.clone();
                combined.extend(rem);
                cur_place = Place {
                    root: inner_p.root.clone(),
                    proj: combined,
                    is_mut: cur_place.is_mut,
                };
                restarted = true;
                break;
            }
            if let Value::RefGuard(ghid) = cur_val
                && !(i + 1 == cur_place.proj.len() && matches!(proj, Projection::Deref))
                && let HeapObj::RefGuard { cell_hid, .. } = heap.get(ghid)?
            {
                let mut combined = vec![Projection::Deref];
                if matches!(proj, Projection::Deref) {
                    combined.extend(cur_place.proj[i + 1..].iter().cloned());
                } else {
                    combined.extend(cur_place.proj[i..].iter().cloned());
                }
                cur_place = Place {
                    root: PlaceRoot::Heap(*cell_hid),
                    proj: combined,
                    is_mut: cur_place.is_mut,
                };
                restarted = true;
                break;
            }
            if let Value::Rc(rhid) = cur_val
                && !(i + 1 == cur_place.proj.len() && matches!(proj, Projection::Deref))
            {
                let mut combined = vec![Projection::Deref];
                if matches!(proj, Projection::Deref) {
                    combined.extend(cur_place.proj[i + 1..].iter().cloned());
                } else {
                    combined.extend(cur_place.proj[i..].iter().cloned());
                }
                cur_place = Place {
                    root: PlaceRoot::Heap(rhid),
                    proj: combined,
                    is_mut: cur_place.is_mut,
                };
                restarted = true;
                break;
            }
            // Chase `ClosureCapture::Ref` transparently
            if let Projection::ClosureCapture(cidx) = proj {
                let Value::Heap(hid) = cur_val else {
                    return Err(VmError::InvalidBytecode(
                        "ClosureCapture on non-heap object".into(),
                    ));
                };
                if let HeapObj::Closure { captures, .. } = heap.get(hid)?
                    && let Some(ClosureCapture::Ref(inner_p)) = captures.get(*cidx)
                {
                    let mut combined = inner_p.proj.clone();
                    combined.extend(cur_place.proj[i + 1..].iter().cloned());
                    cur_place = Place {
                        root: inner_p.root.clone(),
                        proj: combined,
                        is_mut: cur_place.is_mut,
                    };
                    restarted = true;
                    break;
                }
            }
            if i + 1 < cur_place.proj.len() {
                if matches!(proj, Projection::SliceRange { .. }) {
                    // Check for SliceRange followed by Index
                    if let Projection::Index(idx) = cur_place.proj[i + 1]
                        && let Value::Heap(hid) =
                            deref_to_heap_val(module, heap, locals, cur_val.clone())?
                    {
                        let mut j = i;
                        let mut base_start = 0usize;
                        let cur_len = match heap.get(hid)? {
                            HeapObj::Vec(v) | HeapObj::Array(v) => v.len(),
                            _ => {
                                return Err(VmError::InvalidBytecode(
                                    "SliceRange on non-slice".into(),
                                ));
                            }
                        };
                        let mut end_bound = cur_len;
                        while j < cur_place.proj.len() {
                            if let Projection::SliceRange { start, end } = cur_place.proj[j] {
                                let next_start = base_start + start;
                                let next_end = base_start + end;
                                if next_end > end_bound || next_start > next_end {
                                    return Err(VmError::InvalidBytecode(
                                        "invalid nested slice range".into(),
                                    ));
                                }
                                base_start = next_start;
                                end_bound = next_end;
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        if j < cur_place.proj.len()
                            && let Projection::Index(slice_idx) = cur_place.proj[j]
                        {
                            let slice_len = end_bound - base_start;
                            if slice_idx >= slice_len {
                                return Err(VmError::Panic(crate::error::VmPanic {
                                    message: format!(
                                        "index out of bounds: the len is {} but the index is {}",
                                        slice_len, slice_idx
                                    ),
                                    fn_idx: None,
                                    pc: None,
                                }));
                            }
                            let real_idx = base_start + slice_idx;
                            let _ = idx;
                            let mut new_proj = cur_place.proj[..i].to_vec();
                            new_proj.push(Projection::Index(real_idx));
                            new_proj.extend(cur_place.proj[j + 1..].iter().cloned());
                            cur_place.proj = new_proj;
                            restarted = true;
                            break;
                        }
                    }
                }
                cur_val = read_single_step_for_write(module, heap, locals, cur_val, proj)?;
            }
        }
        if !restarted {
            return Ok(cur_place);
        }
    }
    Err(VmError::Limit(LimitKind::RecursionDepth))
}

/// Writes `new_val` into the exact storage location denoted by `place`.
pub fn write_place_value<L: LocalWriter>(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &mut L,
    place: &Place,
    new_val: Value,
) -> Result<(), VmError> {
    write_place_value_inner(module, heap, locals, place, new_val, true)
}

/// Replaces the moved-out storage location denoted by `place` with `Value::Unit`
/// WITHOUT running `drop_value` on the previous value.
pub fn clear_place_value_moved<L: LocalWriter>(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &mut L,
    place: &Place,
) -> Result<(), VmError> {
    write_place_value_inner(module, heap, locals, place, Value::Unit, false)
}

fn write_place_value_inner<L: LocalWriter>(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &mut L,
    place: &Place,
    new_val: Value,
    drop_old: bool,
) -> Result<(), VmError> {
    let norm = normalize_place_for_write(module, heap, locals, place)?;
    if norm.proj.is_empty() {
        return match norm.root {
            PlaceRoot::Local { frame_idx, reg } => {
                let old = locals.get_local(frame_idx, reg)?.clone();
                locals.set_local(frame_idx, reg, new_val)?;
                if drop_old {
                    heap.drop_value(old)?;
                }
                Ok(())
            }
            PlaceRoot::Heap(_) => Err(VmError::InvalidBytecode(
                "cannot overwrite bare Heap root without projection".into(),
            )),
            _ => Err(VmError::InvalidBytecode("cannot write to static root".into())),
        };
    }

    let mut cur_val = match &norm.root {
        PlaceRoot::Local { frame_idx, reg } => locals.get_local(*frame_idx, *reg)?.clone(),
        PlaceRoot::Heap(hid) => Value::Heap(*hid),
        _ => return Err(VmError::InvalidBytecode("cannot write to static root".into())),
    };

    let last_idx = norm.proj.len() - 1;
    for proj in &norm.proj[..last_idx] {
        if !matches!(proj, Projection::Deref) {
            cur_val = deref_to_heap_val(module, heap, locals, cur_val)?;
        }
        cur_val = read_single_step_for_write(module, heap, locals, cur_val, proj)?;
    }

    let container_val = match &norm.proj[last_idx] {
        Projection::Deref => {
            // Only deref intermediate `Value::Ref`, keep outermost `HeapObj::Box`/`Rc`/`RefGuard`!
            let mut v = cur_val;
            for _ in 0..16 {
                match v {
                    Value::Ref(p) => v = read_place_value(module, heap, locals, &p)?,
                    other => {
                        v = other;
                        break;
                    }
                }
            }
            v
        }
        _ => deref_to_heap_val(module, heap, locals, cur_val)?,
    };

    let hid = match container_val {
        Value::Heap(hid) | Value::Rc(hid) => hid,
        Value::RefGuard(ghid) => match heap.get(ghid)? {
            HeapObj::RefGuard { cell_hid, .. } => *cell_hid,
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "RefGuard target invalid for write: {other:?}"
                )));
            }
        },
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "cannot mutate {:?} through {other:?}",
                norm.proj[last_idx]
            )));
        }
    };

    let replaced_old = match &norm.proj[last_idx] {
        Projection::Deref => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Box(inner)
                | HeapObj::RcBox {
                    val: Some(inner), ..
                }
                | HeapObj::RefCell { val: inner, .. }
                | HeapObj::Cell(inner) => Some(std::mem::replace(inner, new_val)),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Deref write on non-pointer container {other:?}"
                    )));
                }
            }
        }
        Projection::Field(fidx) => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Tuple(fs)
                | HeapObj::Struct { fields: fs, .. }
                | HeapObj::Enum { fields: fs, .. } => {
                    let slot = fs.get_mut(*fidx).ok_or_else(|| {
                        VmError::InvalidBytecode(format!("field index {fidx} out of bounds"))
                    })?;
                    Some(std::mem::replace(slot, new_val))
                }
                HeapObj::Option(Some(inner)) if *fidx == 0 => {
                    Some(std::mem::replace(inner, new_val))
                }
                HeapObj::Result(Ok(inner) | Err(inner)) if *fidx == 0 => {
                    Some(std::mem::replace(inner, new_val))
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Field({fidx}) write on {other:?}"
                    )));
                }
            }
        }
        Projection::ClosureCapture(cidx) => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Closure { captures, .. } => match captures.get_mut(*cidx) {
                    Some(ClosureCapture::Owned(v)) => Some(std::mem::replace(v, new_val)),
                    Some(ClosureCapture::Ref(_)) => {
                        return Err(VmError::InvalidBytecode(
                            "unnormalized ClosureCapture::Ref on write".into(),
                        ));
                    }
                    None => {
                        return Err(VmError::InvalidBytecode(format!(
                            "closure capture index {cidx} out of bounds"
                        )));
                    }
                },
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "ClosureCapture({cidx}) write on {other:?}"
                    )));
                }
            }
        }
        Projection::Index(idx) => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Vec(v) | HeapObj::Array(v) => {
                    let len = v.len();
                    let slot = v.get_mut(*idx).ok_or_else(|| {
                        VmError::Panic(crate::error::VmPanic {
                            message: format!(
                                "index out of bounds: the len is {len} but the index is {idx}"
                            ),
                            fn_idx: None,
                            pc: None,
                        })
                    })?;
                    Some(std::mem::replace(slot, new_val))
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Index({idx}) write on {other:?}"
                    )));
                }
            }
        }
        Projection::MapKey(vk) => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::BTreeMap(m) => {
                    if let Some((_, v)) = m.get_mut(vk) {
                        Some(std::mem::replace(v, new_val))
                    } else {
                        return Err(VmError::Panic(crate::error::VmPanic {
                            message: "no entry found for key".into(),
                            fn_idx: None,
                            pc: None,
                        }));
                    }
                }
                HeapObj::HashMap(m) => {
                    if let Some((_, v)) = m.get_mut(vk) {
                        Some(std::mem::replace(v, new_val))
                    } else {
                        return Err(VmError::Panic(crate::error::VmPanic {
                            message: "no entry found for key".into(),
                            fn_idx: None,
                            pc: None,
                        }));
                    }
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "MapKey write on {other:?}"
                    )));
                }
            }
        }
        Projection::IterPendingItem => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Iter(crate::iter::IterNode::Filter {
                    pending_item: Some(v),
                    ..
                })
                | HeapObj::Iter(crate::iter::IterNode::Inspect {
                    pending_item: Some(v),
                    ..
                }) => Some(std::mem::replace(v, new_val)),
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "IterPendingItem write on invalid iter node".into(),
                    ));
                }
            }
        }
        Projection::IterPeekedItem => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Iter(crate::iter::IterNode::Peekable {
                    peeked: Some(Some(v)),
                    ..
                }) => Some(std::mem::replace(v, new_val)),
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "IterPeekedItem write on invalid peekable".into(),
                    ));
                }
            }
        }
        Projection::UserIterState => {
            let obj = heap.get_mut(hid)?;
            match obj {
                HeapObj::Iter(crate::iter::IterNode::UserIter { state, .. }) => {
                    Some(std::mem::replace(state, new_val))
                }
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "UserIterState write on non-UserIter".into(),
                    ));
                }
            }
        }
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "unsupported mutable write projection {other:?}"
            )));
        }
    };
    if drop_old && let Some(old) = replaced_old {
        heap.drop_value(old)?;
    }
    heap.sync_slot_cost(hid)?;
    Ok(())
}

/// Resolves a receiver value (`Value::Heap(hid)` or `&mut` `Value::Ref(Place)`) to its
/// underlying mutable `HeapId`, validating `Box` / `Ref` chains along the way.
pub fn resolve_mut_heap_id<L: LocalWriter>(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &L,
    val: &Value,
) -> Result<HeapId, VmError> {
    let mut cur = val.clone();
    for _ in 0..16 {
        match cur {
            Value::Heap(hid) => {
                if let HeapObj::Box(inner) = heap.get(hid)? {
                    cur = inner.clone();
                } else {
                    return Ok(hid);
                }
            }
            Value::Ref(p) => {
                cur = read_place_value(module, heap, locals, &p)?;
            }
            Value::Rc(rhid) => {
                if let HeapObj::RcBox {
                    val: Some(inner), ..
                } = heap.get(rhid)?
                {
                    cur = inner.clone();
                } else {
                    return Err(VmError::InvalidBytecode("RcBox empty on mut resolve".into()));
                }
            }
            Value::RefGuard(ghid) => {
                if let HeapObj::RefGuard { cell_hid, .. } = heap.get(ghid)?
                    && let HeapObj::RefCell { val, .. } = heap.get(*cell_hid)?
                {
                    cur = val.clone();
                } else {
                    return Err(VmError::InvalidBytecode("invalid RefGuard on mut resolve".into()));
                }
            }
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected mutable heap reference, found {other:?}"
                )));
            }
        }
    }
    Err(VmError::Limit(LimitKind::RecursionDepth))
}

/// Resolves a `&mut [T]` / `&mut Vec<T>` / `&mut [T; N]` / `&mut v[a..b]` value into a [`MutSliceTarget`].
pub fn resolve_mut_slice(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<MutSliceTarget, VmError> {
    match resolve_slice(module, heap, locals, val)? {
        ResolvedSlice::HeapVec { hid, start, end, .. }
        | ResolvedSlice::HeapArray { hid, start, end, .. } => {
            Ok(MutSliceTarget { hid, start, end })
        }
        other => Err(VmError::InvalidBytecode(format!(
            "cannot borrow slice mutably: {other:?}"
        ))),
    }
}

/// Computes `Place` for creating an immutable/mutable reference through `base_place + extra_proj`.
/// If `base_place` ends in `Projection::Deref` or passes through a `Value::Ref`, this preserves
/// exact aliasing semantics.
pub fn append_place_proj(mut base: Place, extra: Projection, is_mut: bool) -> Place {
    base.proj.push(extra);
    base.is_mut = is_mut;
    base
}

/// Resolves a string value (`Value::Ref` or `Value::Heap(String)`) into a [`ResolvedStr`].
pub fn resolve_str(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<ResolvedStr, VmError> {
    match val {
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(ResolvedStr {
                root: PlaceRoot::Heap(*hid),
                start: 0,
                end: s.len(),
                is_mut: false,
            }),
            HeapObj::Box(inner) => resolve_str(module, heap, locals, inner),
            other => Err(VmError::InvalidBytecode(format!(
                "expected String heap object, found {other:?}"
            ))),
        },
        Value::Rc(hid) => match heap.get(*hid)? {
            HeapObj::RcBox {
                val: Some(inner), ..
            } => resolve_str(module, heap, locals, inner),
            other => Err(VmError::InvalidBytecode(format!(
                "expected Rc<String>, found {other:?}"
            ))),
        },
        Value::RefGuard(ghid) => match heap.get(*ghid)? {
            HeapObj::RefGuard { cell_hid, .. } => match heap.get(*cell_hid)? {
                HeapObj::RefCell { val, .. } => resolve_str(module, heap, locals, val),
                other => Err(VmError::InvalidBytecode(format!(
                    "expected RefCell in RefGuard for str, found {other:?}"
                ))),
            },
            other => Err(VmError::InvalidBytecode(format!(
                "expected RefGuard for str, found {other:?}"
            ))),
        },
        Value::Ref(place) => resolve_str_from_place(module, heap, locals, place),
        other => Err(VmError::InvalidBytecode(format!(
            "expected string or &str, found {other:?}"
        ))),
    }
}

fn resolve_str_from_place(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    place: &Place,
) -> Result<ResolvedStr, VmError> {
    let cur_root = place.root.clone();
    let mut range: Option<(usize, usize)> = None;
    let mut is_mut = place.is_mut;
    let mut pending_projs: Vec<Projection> = Vec::new();

    for p in &place.proj {
        match p {
            Projection::SliceRange { start, end } => {
                range = Some(match range {
                    Some((bs, _)) => (bs + *start, bs + *end),
                    None => (*start, *end),
                });
            }
            other => {
                if let Some((rs, re)) = range.take() {
                    pending_projs.push(Projection::SliceRange { start: rs, end: re });
                }
                pending_projs.push(other.clone());
            }
        }
    }

    if !pending_projs.is_empty() {
        let base_place = Place {
            root: cur_root,
            proj: pending_projs,
            is_mut,
        };
        let v = read_place_value(module, heap, locals, &base_place)?;
        let mut inner = resolve_str(module, heap, locals, &v)?;
        if let Some((rs, re)) = range {
            inner.start += rs;
            inner.end = inner.start + (re - rs);
        }
        inner.is_mut = is_mut;
        return Ok(inner);
    }

    // Peel `Local` if `local` points to `Heap(String)` or `Ref(...)`.
    if let PlaceRoot::Local { frame_idx, reg } = &cur_root {
        let lv = locals.get_local(*frame_idx, *reg)?;
        let mut inner = resolve_str(module, heap, locals, lv)?;
        if let Some((rs, re)) = range {
            inner.start += rs;
            inner.end = inner.start + (re - rs);
        }
        inner.is_mut = is_mut;
        return Ok(inner);
    }

    let full_len = match &cur_root {
        PlaceRoot::StaticStr(idx) => module
            .strings
            .get(*idx as usize)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid string pool idx {idx}")))?
            .len(),
        PlaceRoot::Heap(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => s.len(),
            HeapObj::Box(inner) => {
                let mut res = resolve_str(module, heap, locals, inner)?;
                if let Some((rs, re)) = range {
                    res.start += rs;
                    res.end = res.start + (re - rs);
                }
                res.is_mut = is_mut;
                return Ok(res);
            }
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected String at HeapId({}), found {other:?}",
                    hid.0
                )));
            }
        },
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "invalid string root {other:?}"
            )));
        }
    };

    let (start, end) = range.unwrap_or((0, full_len));
    if end > full_len || start > end {
        return Err(VmError::InvalidBytecode("invalid string slice range".into()));
    }
    is_mut = place.is_mut;
    Ok(ResolvedStr {
        root: cur_root,
        start,
        end,
        is_mut,
    })
}

/// Borrows the exact `&str` slice for a [`ResolvedStr`].
pub fn borrow_resolved_str<'a>(
    module: &'a BcModule,
    heap: &'a MeteredHeap,
    rs: &ResolvedStr,
) -> Result<&'a str, VmError> {
    let full = match &rs.root {
        PlaceRoot::StaticStr(idx) => module
            .strings
            .get(*idx as usize)
            .map(String::as_str)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid string pool idx {idx}")))?,
        PlaceRoot::Heap(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => s.as_str(),
            _ => return Err(VmError::InvalidBytecode("expected String heap object".into())),
        },
        _ => return Err(VmError::InvalidBytecode("invalid ResolvedStr root".into())),
    };
    full.get(rs.start..rs.end)
        .ok_or_else(|| VmError::InvalidBytecode("string slice range not on UTF-8 boundary".into()))
}

/// Convenience helper borrowing `&str` from any string/ref `Value`.
pub fn read_str<'a>(
    module: &'a BcModule,
    heap: &'a MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<&'a str, VmError> {
    let rs = resolve_str(module, heap, locals, val)?;
    borrow_resolved_str(module, heap, &rs)
}

/// Resolves a slice/array/vec/bytes value (`Value::Ref` or `Value::Heap`) to a [`ResolvedSlice`].
pub fn resolve_slice(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<ResolvedSlice, VmError> {
    match val {
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::Vec(v) => Ok(ResolvedSlice::HeapVec {
                hid: *hid,
                start: 0,
                end: v.len(),
                is_mut: false,
            }),
            HeapObj::Array(a) => Ok(ResolvedSlice::HeapArray {
                hid: *hid,
                start: 0,
                end: a.len(),
                is_mut: false,
            }),
            HeapObj::Box(inner) => resolve_slice(module, heap, locals, inner),
            HeapObj::String(s) => Ok(ResolvedSlice::HeapStrBytes {
                hid: *hid,
                start: 0,
                end: s.len(),
            }),
            other => Err(VmError::InvalidBytecode(format!(
                "expected slice/Vec/Array, found {other:?}"
            ))),
        },
        Value::Rc(hid) => match heap.get(*hid)? {
            HeapObj::RcBox {
                val: Some(inner), ..
            } => resolve_slice(module, heap, locals, inner),
            other => Err(VmError::InvalidBytecode(format!(
                "expected Rc slice target, found {other:?}"
            ))),
        },
        Value::RefGuard(ghid) => match heap.get(*ghid)? {
            HeapObj::RefGuard { cell_hid, .. } => match heap.get(*cell_hid)? {
                HeapObj::RefCell { val, .. } => resolve_slice(module, heap, locals, val),
                other => Err(VmError::InvalidBytecode(format!(
                    "expected RefCell in RefGuard for slice, found {other:?}"
                ))),
            },
            other => Err(VmError::InvalidBytecode(format!(
                "expected RefGuard for slice, found {other:?}"
            ))),
        },
        Value::Ref(place) => resolve_slice_from_place(module, heap, locals, place),
        other => Err(VmError::InvalidBytecode(format!(
            "expected slice/Vec/Array ref, found {other:?}"
        ))),
    }
}

fn resolve_slice_from_place(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    place: &Place,
) -> Result<ResolvedSlice, VmError> {
    let mut prefix_projs = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut as_bytes = false;

    for p in &place.proj {
        match p {
            Projection::SliceRange { start, end } => {
                ranges.push((*start, *end));
            }
            Projection::AsBytes => {
                as_bytes = true;
            }
            other => {
                // Earlier SliceRange / AsBytes should only occur at the tail, unless chained
                for (rs, re) in ranges.drain(..) {
                    prefix_projs.push(Projection::SliceRange { start: rs, end: re });
                }
                if as_bytes {
                    prefix_projs.push(Projection::AsBytes);
                    as_bytes = false;
                }
                prefix_projs.push(other.clone());
            }
        }
    }

    let mut base = if !prefix_projs.is_empty() {
        let base_place = Place {
            root: place.root.clone(),
            proj: prefix_projs,
            is_mut: place.is_mut,
        };
        let v = read_place_value(module, heap, locals, &base_place)?;
        resolve_slice(module, heap, locals, &v)?
    } else {
        match &place.root {
            PlaceRoot::Local { frame_idx, reg } => {
                let lv = locals.get_local(*frame_idx, *reg)?;
                resolve_slice(module, heap, locals, lv)?
            }
            PlaceRoot::StaticBytes(pool_idx) => {
                let bs = module.bytes_pool.get(*pool_idx as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid bytes pool idx {pool_idx}"))
                })?;
                ResolvedSlice::StaticBytes {
                    pool_idx: *pool_idx,
                    start: 0,
                    end: bs.len(),
                }
            }
            PlaceRoot::StaticStr(pool_idx) => {
                let s = module.strings.get(*pool_idx as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid string pool idx {pool_idx}"))
                })?;
                ResolvedSlice::StaticStrBytes {
                    pool_idx: *pool_idx,
                    start: 0,
                    end: s.len(),
                }
            }
            PlaceRoot::Heap(hid) => resolve_slice(module, heap, locals, &Value::Heap(*hid))?,
            PlaceRoot::StaticJsonNull => {
                return Err(VmError::InvalidBytecode("StaticJsonNull is not a slice".into()));
            }
        }
    };

    if as_bytes {
        base = match base {
            ResolvedSlice::HeapStrBytes { hid, start, end } => {
                ResolvedSlice::HeapStrBytes { hid, start, end }
            }
            ResolvedSlice::StaticStrBytes {
                pool_idx,
                start,
                end,
            } => ResolvedSlice::StaticStrBytes {
                pool_idx,
                start,
                end,
            },
            other => other,
        };
    }

    for (rs, re) in ranges {
        match &mut base {
            ResolvedSlice::HeapVec { start, end, .. }
            | ResolvedSlice::HeapArray { start, end, .. }
            | ResolvedSlice::StaticBytes { start, end, .. }
            | ResolvedSlice::HeapStrBytes { start, end, .. }
            | ResolvedSlice::StaticStrBytes { start, end, .. } => {
                let new_start = *start + rs;
                let new_end = *start + re;
                if new_end > *end || new_start > new_end {
                    return Err(VmError::InvalidBytecode("invalid nested slice range".into()));
                }
                *start = new_start;
                *end = new_end;
            }
        }
    }

    match &mut base {
        ResolvedSlice::HeapVec { is_mut, .. } | ResolvedSlice::HeapArray { is_mut, .. } => {
            *is_mut = place.is_mut;
        }
        _ => {}
    }

    Ok(base)
}

/// Reads the elements of a [`ResolvedSlice`] as `Vec<Value>`.
pub fn read_slice_elems(
    module: &BcModule,
    heap: &MeteredHeap,
    rs: &ResolvedSlice,
) -> Result<Vec<Value>, VmError> {
    match rs {
        ResolvedSlice::HeapVec { hid, start, end, .. } => match heap.get(*hid)? {
            HeapObj::Vec(v) => Ok(v[*start..*end].to_vec()),
            _ => Err(VmError::InvalidBytecode("expected Vec".into())),
        },
        ResolvedSlice::HeapArray { hid, start, end, .. } => match heap.get(*hid)? {
            HeapObj::Array(a) => Ok(a[*start..*end].to_vec()),
            _ => Err(VmError::InvalidBytecode("expected Array".into())),
        },
        ResolvedSlice::StaticBytes {
            pool_idx,
            start,
            end,
        } => {
            let bs = &module.bytes_pool[*pool_idx as usize];
            Ok(bs[*start..*end].iter().copied().map(Value::U8).collect())
        }
        ResolvedSlice::HeapStrBytes { hid, start, end } => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(s.as_bytes()[*start..*end]
                .iter()
                .copied()
                .map(Value::U8)
                .collect()),
            _ => Err(VmError::InvalidBytecode("expected String".into())),
        },
        ResolvedSlice::StaticStrBytes {
            pool_idx,
            start,
            end,
        } => {
            let s = &module.strings[*pool_idx as usize];
            Ok(s.as_bytes()[*start..*end]
                .iter()
                .copied()
                .map(Value::U8)
                .collect())
        }
    }
}

/// Reads one element `idx` from a [`ResolvedSlice`] with exact Rust bounds panic message.
pub fn read_slice_elem_at(
    module: &BcModule,
    heap: &MeteredHeap,
    rs: &ResolvedSlice,
    idx: usize,
) -> Result<Value, VmError> {
    let len = rs.len();
    if idx >= len {
        return Err(VmError::Panic(crate::error::VmPanic {
            message: format!("index out of bounds: the len is {len} but the index is {idx}"),
            fn_idx: None,
            pc: None,
        }));
    }
    match rs {
        ResolvedSlice::HeapVec { hid, start, .. } => match heap.get(*hid)? {
            HeapObj::Vec(v) => Ok(v[start + idx].clone()),
            _ => Err(VmError::InvalidBytecode("expected Vec".into())),
        },
        ResolvedSlice::HeapArray { hid, start, .. } => match heap.get(*hid)? {
            HeapObj::Array(a) => Ok(a[start + idx].clone()),
            _ => Err(VmError::InvalidBytecode("expected Array".into())),
        },
        ResolvedSlice::StaticBytes {
            pool_idx, start, ..
        } => Ok(Value::U8(module.bytes_pool[*pool_idx as usize][start + idx])),
        ResolvedSlice::HeapStrBytes { hid, start, .. } => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(Value::U8(s.as_bytes()[start + idx])),
            _ => Err(VmError::InvalidBytecode("expected String".into())),
        },
        ResolvedSlice::StaticStrBytes {
            pool_idx, start, ..
        } => Ok(Value::U8(module.strings[*pool_idx as usize].as_bytes()[start + idx])),
    }
}

// ── Value Equality & Ordering ─────────────────────────────────────────────

/// Compares two VM values for structural equality (`==` / `PartialEq`), matching `rustc` semantics.
pub fn val_eq(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    lhs: &Value,
    rhs: &Value,
    depth: usize,
) -> Result<bool, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }

    // Peel `Ref` / `Box` layers transparently unless comparing string/byte slices directly.
    let l_peeled = peel_for_cmp(module, heap, locals, lhs)?;
    let r_peeled = peel_for_cmp(module, heap, locals, rhs)?;

    // String vs &str / StaticStr vs String
    if let (Ok(ls), Ok(rs)) = (
        resolve_str(module, heap, locals, &l_peeled),
        resolve_str(module, heap, locals, &r_peeled),
    ) {
        let la = borrow_resolved_str(module, heap, &ls)?;
        let ra = borrow_resolved_str(module, heap, &rs)?;
        return Ok(la == ra);
    }

    // Slice vs Slice / Array / Vec
    if (matches!(
        &l_peeled,
        Value::Ref(p) if p.proj.iter().any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
            || matches!(p.root, PlaceRoot::StaticBytes(_))
    ) || matches!(
        &r_peeled,
        Value::Ref(p) if p.proj.iter().any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
            || matches!(p.root, PlaceRoot::StaticBytes(_))
    )) && let (Ok(ls), Ok(rs)) = (
        resolve_slice(module, heap, locals, &l_peeled),
        resolve_slice(module, heap, locals, &r_peeled),
    ) {
        let le = read_slice_elems(module, heap, &ls)?;
        let re = read_slice_elems(module, heap, &rs)?;
        if le.len() != re.len() {
            return Ok(false);
        }
        for (a, b) in le.iter().zip(re.iter()) {
            if !val_eq(module, heap, locals, a, b, depth + 1)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }

    match (&l_peeled, &r_peeled) {
        (Value::Unit, Value::Unit) => Ok(true),
        (Value::Bool(a), Value::Bool(b)) => Ok(a == b),
        (Value::Char(a), Value::Char(b)) => Ok(a == b),
        (Value::I8(a), Value::I8(b)) => Ok(a == b),
        (Value::I16(a), Value::I16(b)) => Ok(a == b),
        (Value::I32(a), Value::I32(b)) => Ok(a == b),
        (Value::I64(a), Value::I64(b)) => Ok(a == b),
        (Value::I128(a), Value::I128(b)) => Ok(a == b),
        (Value::Isize(a), Value::Isize(b)) => Ok(a == b),
        (Value::U8(a), Value::U8(b)) => Ok(a == b),
        (Value::U16(a), Value::U16(b)) => Ok(a == b),
        (Value::U32(a), Value::U32(b)) => Ok(a == b),
        (Value::U64(a), Value::U64(b)) => Ok(a == b),
        (Value::U128(a), Value::U128(b)) => Ok(a == b),
        (Value::Usize(a), Value::Usize(b)) => Ok(a == b),
        (Value::F32(a), Value::F32(b)) => Ok(a == b),
        (Value::F64(a), Value::F64(b)) => Ok(a == b),
        (Value::Ordering(a), Value::Ordering(b)) => Ok(a == b),
        (Value::DiffTag(a), Value::DiffTag(b)) => Ok(a == b),
        (Value::FmtAlignment(a), Value::FmtAlignment(b)) => Ok(a == b),
        (Value::FmtError, Value::FmtError) => Ok(true),
        (Value::FnPtr(a), Value::FnPtr(b)) => Ok(a == b),
        (Value::Ref(a), Value::Ref(b))
            if matches!(a.root, PlaceRoot::StaticJsonNull)
                || matches!(b.root, PlaceRoot::StaticJsonNull) =>
        {
            match (&a.root, &b.root) {
                (PlaceRoot::StaticJsonNull, PlaceRoot::StaticJsonNull) => Ok(true),
                (PlaceRoot::StaticJsonNull, _) => {
                    val_eq(module, heap, locals, &Value::Heap(HeapId(u32::MAX)), &r_peeled, depth + 1)
                        .or_else(|_| match &r_peeled {
                            Value::Heap(hid) => Ok(matches!(heap.get(*hid)?, HeapObj::Json(JsonRepr::Null))),
                            _ => Ok(false),
                        })
                }
                (_, PlaceRoot::StaticJsonNull) => match &l_peeled {
                    Value::Heap(hid) => Ok(matches!(heap.get(*hid)?, HeapObj::Json(JsonRepr::Null))),
                    _ => Ok(false),
                },
                _ => Ok(false),
            }
        }
        (Value::Heap(la), Value::Heap(ra)) => {
            if la == ra {
                // Only shortcut if it cannot contain NaN floats!
                // Wait: Vec/Struct/Json can contain `f64::NAN`, which is `!=` itself!
                // Let's compare structurally unless it's String/Regex/etc.
            }
            match (heap.get(*la)?, heap.get(*ra)?) {
                (HeapObj::String(a), HeapObj::String(b)) => Ok(a == b),
                (HeapObj::Tuple(a), HeapObj::Tuple(b))
                | (HeapObj::Vec(a), HeapObj::Vec(b))
                | (HeapObj::Array(a), HeapObj::Array(b))
                | (HeapObj::Vec(a), HeapObj::Array(b))
                | (HeapObj::Array(a), HeapObj::Vec(b)) => {
                    if a.len() != b.len() {
                        return Ok(false);
                    }
                    for (x, y) in a.iter().zip(b.iter()) {
                        if !val_eq(module, heap, locals, x, y, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (
                    HeapObj::Struct {
                        struct_id: s1,
                        fields: f1,
                    },
                    HeapObj::Struct {
                        struct_id: s2,
                        fields: f2,
                    },
                ) => {
                    if s1 != s2 || f1.len() != f2.len() {
                        return Ok(false);
                    }
                    for (x, y) in f1.iter().zip(f2.iter()) {
                        if !val_eq(module, heap, locals, x, y, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (
                    HeapObj::Enum {
                        enum_id: e1,
                        variant_idx: v1,
                        fields: f1,
                    },
                    HeapObj::Enum {
                        enum_id: e2,
                        variant_idx: v2,
                        fields: f2,
                    },
                ) => {
                    if e1 != e2 || v1 != v2 || f1.len() != f2.len() {
                        return Ok(false);
                    }
                    for (x, y) in f1.iter().zip(f2.iter()) {
                        if !val_eq(module, heap, locals, x, y, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (
                    HeapObj::CapStruct {
                        kind: k1,
                        fields: f1,
                    },
                    HeapObj::CapStruct {
                        kind: k2,
                        fields: f2,
                    },
                ) => {
                    if k1 != k2 || f1.len() != f2.len() {
                        return Ok(false);
                    }
                    for (k, v1) in f1 {
                        let Some(v2) = f2.get(k) else {
                            return Ok(false);
                        };
                        if !val_eq(module, heap, locals, v1, v2, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (HeapObj::Grant(a), HeapObj::Grant(b)) => Ok(a == b),
                (HeapObj::Option(a), HeapObj::Option(b)) => match (a, b) {
                    (None, None) => Ok(true),
                    (Some(x), Some(y)) => val_eq(module, heap, locals, x, y, depth + 1),
                    _ => Ok(false),
                },
                (HeapObj::Result(a), HeapObj::Result(b)) => match (a, b) {
                    (Ok(x), Ok(y)) | (Err(x), Err(y)) => val_eq(module, heap, locals, x, y, depth + 1),
                    _ => Ok(false),
                },
                (
                    HeapObj::Range {
                        start: s1,
                        end: e1,
                        inclusive: i1,
                    },
                    HeapObj::Range {
                        start: s2,
                        end: e2,
                        inclusive: i2,
                    },
                ) => {
                    if i1 != i2 {
                        return Ok(false);
                    }
                    let s_eq = match (s1, s2) {
                        (None, None) => true,
                        (Some(a), Some(b)) => val_eq(module, heap, locals, a, b, depth + 1)?,
                        _ => false,
                    };
                    let e_eq = match (e1, e2) {
                        (None, None) => true,
                        (Some(a), Some(b)) => val_eq(module, heap, locals, a, b, depth + 1)?,
                        _ => false,
                    };
                    Ok(s_eq && e_eq)
                }
                (HeapObj::BTreeMap(a), HeapObj::BTreeMap(b)) => {
                    if a.len() != b.len() {
                        return Ok(false);
                    }
                    for (k, (_, v1)) in a {
                        let Some((_, v2)) = b.get(k) else {
                            return Ok(false);
                        };
                        if !val_eq(module, heap, locals, v1, v2, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (HeapObj::HashMap(a), HeapObj::HashMap(b)) => {
                    if a.len() != b.len() {
                        return Ok(false);
                    }
                    for (k, (_, v1)) in a.iter() {
                        let Some((_, v2)) = b.get(k) else {
                            return Ok(false);
                        };
                        if !val_eq(module, heap, locals, v1, v2, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (HeapObj::BTreeSet(a), HeapObj::BTreeSet(b)) => {
                    Ok(a.len() == b.len() && a.keys().all(|k| b.contains_key(k)))
                }
                (HeapObj::HashSet(a), HeapObj::HashSet(b)) => {
                    Ok(a.len() == b.len() && a.keys().all(|k| b.contains_key(k)))
                }
                (HeapObj::BorrowError, HeapObj::BorrowError)
                | (HeapObj::BorrowMutError, HeapObj::BorrowMutError) => Ok(true),
                (HeapObj::Cell(a), HeapObj::Cell(b)) => {
                    val_eq(module, heap, locals, a, b, depth + 1)
                }
                (
                    HeapObj::RefCell {
                        val: a,
                        borrow_state: ba,
                    },
                    HeapObj::RefCell {
                        val: b,
                        borrow_state: bb,
                    },
                ) => {
                    if *ba < 0 || *bb < 0 {
                        return Err(VmError::Panic(crate::error::VmPanic {
                            message: "RefCell already mutably borrowed".to_owned(),
                            fn_idx: None,
                            pc: None,
                        }));
                    }
                    val_eq(module, heap, locals, a, b, depth + 1)
                }
                (HeapObj::Json(a), HeapObj::Json(b)) => {
                    let ja = json_repr_to_std(heap, a, depth + 1)?;
                    let jb = json_repr_to_std(heap, b, depth + 1)?;
                    Ok(ja == jb)
                }
                (
                    HeapObj::RegexMatch {
                        start: s1,
                        end: e1,
                        text: t1,
                    },
                    HeapObj::RegexMatch {
                        start: s2,
                        end: e2,
                        text: t2,
                    },
                ) => {
                    if s1 != s2 || e1 != e2 {
                        return Ok(false);
                    }
                    val_eq(module, heap, locals, &Value::Heap(*t1), &Value::Heap(*t2), depth + 1)
                }
                (HeapObj::Captures { groups: g1 }, HeapObj::Captures { groups: g2 }) => {
                    if g1.len() != g2.len() {
                        return Ok(false);
                    }
                    for (a, b) in g1.iter().zip(g2.iter()) {
                        match (a, b) {
                            (None, None) => {}
                            (Some(ha), Some(hb)) => {
                                if !val_eq(
                                    module,
                                    heap,
                                    locals,
                                    &Value::Heap(*ha),
                                    &Value::Heap(*hb),
                                    depth + 1,
                                )? {
                                    return Ok(false);
                                }
                            }
                            _ => return Ok(false),
                        }
                    }
                    Ok(true)
                }
                (
                    HeapObj::DiffLine {
                        tag: t1,
                        value: v1,
                    },
                    HeapObj::DiffLine {
                        tag: t2,
                        value: v2,
                    },
                ) => {
                    if t1 != t2 {
                        return Ok(false);
                    }
                    val_eq(module, heap, locals, &Value::Heap(*v1), &Value::Heap(*v2), depth + 1)
                }
                (
                    HeapObj::TineError {
                        variant: v1,
                        message: m1,
                    },
                    HeapObj::TineError {
                        variant: v2,
                        message: m2,
                    },
                ) => {
                    if v1 != v2 {
                        return Ok(false);
                    }
                    val_eq(module, heap, locals, &Value::Heap(*m1), &Value::Heap(*m2), depth + 1)
                }
                _ => Ok(false),
            }
        }
        _ => Ok(false),
    }
}

/// Compares two VM values for `PartialOrd` / `Ord` (`partial_cmp` semantics, returning `None` for unordered floats like `NaN`).
pub fn val_partial_cmp(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    lhs: &Value,
    rhs: &Value,
    depth: usize,
) -> Result<Option<Ordering>, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }

    let l_peeled = peel_for_cmp(module, heap, locals, lhs)?;
    let r_peeled = peel_for_cmp(module, heap, locals, rhs)?;

    if let (Ok(ls), Ok(rs)) = (
        resolve_str(module, heap, locals, &l_peeled),
        resolve_str(module, heap, locals, &r_peeled),
    ) {
        let la = borrow_resolved_str(module, heap, &ls)?;
        let ra = borrow_resolved_str(module, heap, &rs)?;
        return Ok(la.partial_cmp(ra));
    }

    if (matches!(
        &l_peeled,
        Value::Ref(p) if p.proj.iter().any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
            || matches!(p.root, PlaceRoot::StaticBytes(_))
    ) || matches!(
        &r_peeled,
        Value::Ref(p) if p.proj.iter().any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
            || matches!(p.root, PlaceRoot::StaticBytes(_))
    )) && let (Ok(ls), Ok(rs)) = (
        resolve_slice(module, heap, locals, &l_peeled),
        resolve_slice(module, heap, locals, &r_peeled),
    ) {
        let le = read_slice_elems(module, heap, &ls)?;
        let re = read_slice_elems(module, heap, &rs)?;
        return cmp_slice(module, heap, locals, &le, &re, depth + 1);
    }

    match (&l_peeled, &r_peeled) {
        (Value::Unit, Value::Unit) => Ok(Some(Ordering::Equal)),
        (Value::Bool(a), Value::Bool(b)) => Ok(a.partial_cmp(b)),
        (Value::Char(a), Value::Char(b)) => Ok(a.partial_cmp(b)),
        (Value::I8(a), Value::I8(b)) => Ok(a.partial_cmp(b)),
        (Value::I16(a), Value::I16(b)) => Ok(a.partial_cmp(b)),
        (Value::I32(a), Value::I32(b)) => Ok(a.partial_cmp(b)),
        (Value::I64(a), Value::I64(b)) => Ok(a.partial_cmp(b)),
        (Value::I128(a), Value::I128(b)) => Ok(a.partial_cmp(b)),
        (Value::Isize(a), Value::Isize(b)) => Ok(a.partial_cmp(b)),
        (Value::U8(a), Value::U8(b)) => Ok(a.partial_cmp(b)),
        (Value::U16(a), Value::U16(b)) => Ok(a.partial_cmp(b)),
        (Value::U32(a), Value::U32(b)) => Ok(a.partial_cmp(b)),
        (Value::U64(a), Value::U64(b)) => Ok(a.partial_cmp(b)),
        (Value::U128(a), Value::U128(b)) => Ok(a.partial_cmp(b)),
        (Value::Usize(a), Value::Usize(b)) => Ok(a.partial_cmp(b)),
        (Value::F32(a), Value::F32(b)) => Ok(a.partial_cmp(b)),
        (Value::F64(a), Value::F64(b)) => Ok(a.partial_cmp(b)),
        (Value::Ordering(a), Value::Ordering(b)) => Ok(a.partial_cmp(b)),
        (Value::DiffTag(a), Value::DiffTag(b)) => Ok(a.partial_cmp(b)),
        (Value::FmtError, Value::FmtError) => Ok(Some(Ordering::Equal)),
        (Value::Heap(la), Value::Heap(ra)) => match (heap.get(*la)?, heap.get(*ra)?) {
            (HeapObj::String(a), HeapObj::String(b)) => Ok(a.partial_cmp(b)),
            (HeapObj::Tuple(a), HeapObj::Tuple(b))
            | (HeapObj::Vec(a), HeapObj::Vec(b))
            | (HeapObj::Array(a), HeapObj::Array(b)) => {
                cmp_slice(module, heap, locals, a, b, depth + 1)
            }
            (
                HeapObj::Struct { fields: f1, .. },
                HeapObj::Struct { fields: f2, .. },
            ) => cmp_slice(module, heap, locals, f1, f2, depth + 1),
            (
                HeapObj::Enum {
                    variant_idx: v1,
                    fields: f1,
                    ..
                },
                HeapObj::Enum {
                    variant_idx: v2,
                    fields: f2,
                    ..
                },
            ) => match v1.cmp(v2) {
                Ordering::Equal => cmp_slice(module, heap, locals, f1, f2, depth + 1),
                ord => Ok(Some(ord)),
            },
            (HeapObj::Option(a), HeapObj::Option(b)) => match (a, b) {
                (None, None) => Ok(Some(Ordering::Equal)),
                (None, Some(_)) => Ok(Some(Ordering::Less)),
                (Some(_), None) => Ok(Some(Ordering::Greater)),
                (Some(x), Some(y)) => val_partial_cmp(module, heap, locals, x, y, depth + 1),
            },
            (HeapObj::Result(a), HeapObj::Result(b)) => match (a, b) {
                (Ok(x), Ok(y)) => val_partial_cmp(module, heap, locals, x, y, depth + 1),
                (Ok(_), Err(_)) => Ok(Some(Ordering::Less)),
                (Err(_), Ok(_)) => Ok(Some(Ordering::Greater)),
                (Err(x), Err(y)) => val_partial_cmp(module, heap, locals, x, y, depth + 1),
            },
            (HeapObj::BTreeMap(a), HeapObj::BTreeMap(b)) => {
                for ((_, (k1, v1)), (_, (k2, v2))) in a.iter().zip(b.iter()) {
                    match val_partial_cmp(module, heap, locals, k1, k2, depth + 1)? {
                        Some(Ordering::Equal) => {}
                        other => return Ok(other),
                    }
                    match val_partial_cmp(module, heap, locals, v1, v2, depth + 1)? {
                        Some(Ordering::Equal) => {}
                        other => return Ok(other),
                    }
                }
                Ok(Some(a.len().cmp(&b.len())))
            }
            (HeapObj::BTreeSet(a), HeapObj::BTreeSet(b)) => {
                for (k1, k2) in a.values().zip(b.values()) {
                    match val_partial_cmp(module, heap, locals, k1, k2, depth + 1)? {
                        Some(Ordering::Equal) => {}
                        other => return Ok(other),
                    }
                }
                Ok(Some(a.len().cmp(&b.len())))
            }
            (HeapObj::BorrowError, HeapObj::BorrowError)
            | (HeapObj::BorrowMutError, HeapObj::BorrowMutError) => Ok(Some(Ordering::Equal)),
            (
                HeapObj::RefCell {
                    val: a,
                    borrow_state: ba,
                },
                HeapObj::RefCell {
                    val: b,
                    borrow_state: bb,
                },
            ) => {
                if *ba < 0 || *bb < 0 {
                    return Err(VmError::Panic(crate::error::VmPanic {
                        message: "RefCell already mutably borrowed".to_owned(),
                        fn_idx: None,
                        pc: None,
                    }));
                }
                val_partial_cmp(module, heap, locals, a, b, depth + 1)
            }
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn cmp_slice(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    a: &[Value],
    b: &[Value],
    depth: usize,
) -> Result<Option<Ordering>, VmError> {
    for (x, y) in a.iter().zip(b.iter()) {
        match val_partial_cmp(module, heap, locals, x, y, depth)? {
            Some(Ordering::Equal) => {}
            other => return Ok(other),
        }
    }
    Ok(Some(a.len().cmp(&b.len())))
}

pub fn val_cmp(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    lhs: &Value,
    rhs: &Value,
) -> Result<Ordering, VmError> {
    val_partial_cmp(module, heap, locals, lhs, rhs, 0)?
        .ok_or_else(|| VmError::InvalidBytecode("unordered comparison in Ord::cmp".into()))
}

pub fn peel_for_cmp(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<Value, VmError> {
    let mut cur = val.clone();
    for _ in 0..64 {
        match &cur {
            Value::Ref(p) => {
                if p.proj.iter().any(|pr| {
                    matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes)
                }) || matches!(p.root, PlaceRoot::StaticStr(_) | PlaceRoot::StaticBytes(_) | PlaceRoot::StaticJsonNull)
                {
                    return Ok(cur);
                }
                let next = read_place_value(module, heap, locals, p)?;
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
    Ok(cur)
}

// ── Display / Debug Formatting ────────────────────────────────────────────

/// Formats a [`CheckedFormatTemplate`] given register values and [`FormatSpec`]s.
pub fn format_template(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    segments: &[tine_check::hir::FormatSegment],
    args: &[(Value, FormatSpec)],
) -> Result<String, VmError> {
    let mut out = String::new();
    for seg in segments {
        match seg {
            tine_check::hir::FormatSegment::Literal(lit) => out.push_str(lit),
            tine_check::hir::FormatSegment::Placeholder { arg_index, spec } => {
                let (val, _) = args.get(*arg_index).ok_or_else(|| {
                    VmError::InvalidBytecode("format placeholder arg_index out of bounds".into())
                })?;
                let formatted = format_value_with_spec(module, heap, locals, val, spec)?;
                out.push_str(&formatted);
            }
        }
    }
    Ok(out)
}

struct ParsedSpec {
    fill: char,
    align: Option<char>,
    sign_plus: bool,
    alt: bool,
    zero_pad: bool,
    width: Option<usize>,
    precision: Option<usize>,
}

fn parse_raw_spec(raw: &str) -> ParsedSpec {
    let mut s = raw;
    // Strip trailing format type character(s)
    if let Some(stripped) = s.strip_suffix("#?") {
        s = stripped;
    } else if s.ends_with(['?', 'x', 'X', 'b', 'o', 'e', 'E', 'p']) {
        s = &s[..s.len() - 1];
    }

    let mut fill = ' ';
    let mut align = None;
    let mut chars = s.chars();
    if let Some(c0) = chars.next() {
        if matches!(c0, '<' | '^' | '>') {
            align = Some(c0);
            s = chars.as_str();
        } else if let Some(c1) = chars.next()
            && matches!(c1, '<' | '^' | '>')
        {
            fill = c0;
            align = Some(c1);
            s = chars.as_str();
        }
    }

    let mut sign_plus = false;
    if let Some(rest) = s.strip_prefix('+') {
        sign_plus = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('-') {
        s = rest;
    }

    let mut alt = false;
    if let Some(rest) = s.strip_prefix('#') {
        alt = true;
        s = rest;
    }

    let mut zero_pad = false;
    if let Some(rest) = s.strip_prefix('0') {
        zero_pad = true;
        s = rest;
    }

    let (width_str, prec_str) = match s.split_once('.') {
        Some((w, p)) => (w, Some(p)),
        None => (s, None),
    };
    let width = if width_str.is_empty() {
        None
    } else {
        width_str.parse::<usize>().ok()
    };
    let precision = prec_str.and_then(|p| p.parse::<usize>().ok());

    ParsedSpec {
        fill,
        align,
        sign_plus,
        alt,
        zero_pad,
        width,
        precision,
    }
}

fn apply_alignment(text: &str, spec: &ParsedSpec, default_align: char) -> String {
    let Some(width) = spec.width else {
        return text.to_string();
    };
    let len = text.chars().count();
    if len >= width {
        return text.to_string();
    }
    let pad = width - len;
    let align = spec.align.unwrap_or(default_align);
    let mut out = String::with_capacity(text.len() + pad);
    match align {
        '<' => {
            out.push_str(text);
            for _ in 0..pad {
                out.push(spec.fill);
            }
        }
        '>' => {
            for _ in 0..pad {
                out.push(spec.fill);
            }
            out.push_str(text);
        }
        '^' => {
            let left = pad / 2;
            let right = pad - left;
            for _ in 0..left {
                out.push(spec.fill);
            }
            out.push_str(text);
            for _ in 0..right {
                out.push(spec.fill);
            }
        }
        _ => out.push_str(text),
    }
    out
}

fn apply_numeric_pad(prefix: &str, digits: &str, spec: &ParsedSpec) -> String {
    if spec.zero_pad
        && spec.align.is_none()
        && let Some(width) = spec.width
    {
        let total_len = prefix.len() + digits.len();
        if total_len < width {
            let zeros = width - total_len;
            let mut out = String::with_capacity(width);
            out.push_str(prefix);
            for _ in 0..zeros {
                out.push('0');
            }
            out.push_str(digits);
            return out;
        }
    }
    let combined = format!("{prefix}{digits}");
    apply_alignment(&combined, spec, '>')
}

/// Formats a VM [`Value`] using the given [`FormatSpec`].
pub fn format_value_with_spec(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
    spec: &FormatSpec,
) -> Result<String, VmError> {
    let parsed = parse_raw_spec(&spec.raw_spec);
    if spec.mode == FormatMode::Pointer {
        let addr_val: usize = match val {
            Value::Ref(p) => match &p.root {
                PlaceRoot::Local { frame_idx, reg } => {
                    0x1000_0000usize + frame_idx * 0x10000 + (*reg as usize) * 8
                }
                PlaceRoot::Heap(hid) => 0x2000_0000usize + (hid.0 as usize) * 16,
                PlaceRoot::StaticStr(idx) => 0x3000_0000usize + (*idx as usize) * 16,
                PlaceRoot::StaticBytes(idx) => 0x4000_0000usize + (*idx as usize) * 16,
                PlaceRoot::StaticJsonNull => 0x5000_0000usize,
            },
            Value::Heap(hid) => 0x2000_0000usize + (hid.0 as usize) * 16,
            _ => 0,
        };
        let rendered = format!("{addr_val:#x}");
        return Ok(apply_alignment(&rendered, &parsed, '<'));
    }

    let peeled = peel_for_cmp(module, heap, locals, val)?;

    // Numeric / integer / float / str spec formatting
    match &peeled {
        Value::I8(_)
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
        | Value::Usize(_) => {
            return Ok(format_int_with_spec(&peeled, spec.mode, &parsed));
        }
        Value::F32(f) => {
            return Ok(format_f32_with_spec(*f, spec.mode, &parsed));
        }
        Value::F64(f) => {
            return Ok(format_float_with_spec(*f, spec.mode, &parsed));
        }
        _ => {}
    }

    if matches!(spec.mode, FormatMode::Display)
        && let Ok(rs) = resolve_str(module, heap, locals, &peeled)
    {
        let s = borrow_resolved_str(module, heap, &rs)?;
        let truncated = if let Some(prec) = parsed.precision {
            let end_byte = s
                .char_indices()
                .nth(prec)
                .map(|(idx, _)| idx)
                .unwrap_or(s.len());
            &s[..end_byte]
        } else {
            s
        };
        return Ok(apply_alignment(truncated, &parsed, '<'));
    }

    let raw = match spec.mode {
        FormatMode::Display => format_display_inner(module, heap, locals, &peeled, 0)?,
        FormatMode::Debug => format_debug_inner(module, heap, locals, &peeled, false, 0, 0)?,
        FormatMode::DebugPretty => format_debug_inner(module, heap, locals, &peeled, true, 0, 0)?,
        _ => format_display_inner(module, heap, locals, &peeled, 0)?,
    };
    Ok(apply_alignment(&raw, &parsed, '<'))
}

fn format_int_with_spec(val: &Value, mode: FormatMode, spec: &ParsedSpec) -> String {
    match mode {
        FormatMode::LowerHex | FormatMode::UpperHex | FormatMode::Binary | FormatMode::Octal => {
            let bits: u128 = match val {
                Value::I8(v) => *v as u8 as u128,
                Value::I16(v) => *v as u16 as u128,
                Value::I32(v) => *v as u32 as u128,
                Value::I64(v) | Value::Isize(v) => *v as u64 as u128,
                Value::I128(v) => *v as u128,
                Value::U8(v) => *v as u128,
                Value::U16(v) => *v as u128,
                Value::U32(v) => *v as u128,
                Value::U64(v) | Value::Usize(v) => *v as u128,
                Value::U128(v) => *v,
                _ => 0,
            };
            let (prefix, digits) = match mode {
                FormatMode::LowerHex => (if spec.alt { "0x" } else { "" }, format!("{bits:x}")),
                FormatMode::UpperHex => (if spec.alt { "0X" } else { "" }, format!("{bits:X}")),
                FormatMode::Binary => (if spec.alt { "0b" } else { "" }, format!("{bits:b}")),
                FormatMode::Octal => (if spec.alt { "0o" } else { "" }, format!("{bits:o}")),
                _ => unreachable!(),
            };
            apply_numeric_pad(prefix, &digits, spec)
        }
        _ => {
            if let Value::U128(u) = val {
                let prefix = if spec.sign_plus { "+" } else { "" };
                return apply_numeric_pad(prefix, &u.to_string(), spec);
            }
            let s = match val {
                Value::I8(v) => *v as i128,
                Value::I16(v) => *v as i128,
                Value::I32(v) => *v as i128,
                Value::I64(v) | Value::Isize(v) => *v as i128,
                Value::I128(v) => *v,
                Value::U8(v) => *v as i128,
                Value::U16(v) => *v as i128,
                Value::U32(v) => *v as i128,
                Value::U64(v) | Value::Usize(v) => *v as i128,
                _ => 0,
            };
            let (prefix, digits) = if s < 0 {
                ("-", s.unsigned_abs().to_string())
            } else if spec.sign_plus {
                ("+", s.to_string())
            } else {
                ("", s.to_string())
            };
            apply_numeric_pad(prefix, &digits, spec)
        }
    }
}

macro_rules! impl_format_float {
    ($fn_name:ident, $fty:ty) => {
        fn $fn_name(f: $fty, mode: FormatMode, spec: &ParsedSpec) -> String {
            let mut rendered = match (mode, spec.precision) {
                (FormatMode::LowerExp, Some(p)) => format!("{f:.p$e}"),
                (FormatMode::LowerExp, None) => format!("{f:e}"),
                (FormatMode::UpperExp, Some(p)) => format!("{f:.p$E}"),
                (FormatMode::UpperExp, None) => format!("{f:E}"),
                (FormatMode::Debug | FormatMode::DebugPretty, Some(p)) => format!("{f:.p$?}"),
                (FormatMode::Debug | FormatMode::DebugPretty, None) => format!("{f:?}"),
                (_, Some(p)) => format!("{f:.p$}"),
                (_, None) => format!("{f}"),
            };
            if spec.sign_plus && !rendered.starts_with('-') && !f.is_nan() {
                rendered.insert(0, '+');
            }
            if spec.zero_pad && spec.align.is_none() && !f.is_nan() && !f.is_infinite() {
                let (prefix, rest) = if let Some(r) = rendered.strip_prefix('-') {
                    ("-", r)
                } else if let Some(r) = rendered.strip_prefix('+') {
                    ("+", r)
                } else {
                    ("", rendered.as_str())
                };
                return apply_numeric_pad(prefix, rest, spec);
            }
            apply_alignment(&rendered, spec, '>')
        }
    };
}

impl_format_float!(format_f32_with_spec, f32);
impl_format_float!(format_float_with_spec, f64);

pub fn format_display(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<String, VmError> {
    let peeled = peel_for_cmp(module, heap, locals, val)?;
    format_display_inner(module, heap, locals, &peeled, 0)
}

pub fn format_debug(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<String, VmError> {
    let peeled = peel_for_cmp(module, heap, locals, val)?;
    format_debug_inner(module, heap, locals, &peeled, false, 0, 0)
}

pub fn format_debug_pretty(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<String, VmError> {
    let peeled = peel_for_cmp(module, heap, locals, val)?;
    format_debug_inner(module, heap, locals, &peeled, true, 0, 0)
}

fn format_display_inner(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
    depth: usize,
) -> Result<String, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    if let Ok(rs) = resolve_str(module, heap, locals, val) {
        return Ok(borrow_resolved_str(module, heap, &rs)?.to_string());
    }
    match val {
        Value::Bool(b) => Ok(b.to_string()),
        Value::Char(c) => Ok(c.to_string()),
        Value::I8(v) => Ok(v.to_string()),
        Value::I16(v) => Ok(v.to_string()),
        Value::I32(v) => Ok(v.to_string()),
        Value::I64(v) | Value::Isize(v) => Ok(v.to_string()),
        Value::I128(v) => Ok(v.to_string()),
        Value::U8(v) => Ok(v.to_string()),
        Value::U16(v) => Ok(v.to_string()),
        Value::U32(v) => Ok(v.to_string()),
        Value::U64(v) | Value::Usize(v) => Ok(v.to_string()),
        Value::U128(v) => Ok(v.to_string()),
        Value::F32(f) => Ok(f.to_string()),
        Value::F64(f) => Ok(f.to_string()),
        Value::FmtError => Ok("an error occurred when formatting an argument".to_string()),
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::DynError(inner) => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                format_display_inner(module, heap, locals, &p, depth + 1)
            }
            HeapObj::BorrowError => Ok("RefCell already mutably borrowed".to_string()),
            HeapObj::BorrowMutError => Ok("RefCell already borrowed".to_string()),
            HeapObj::String(s) => Ok(s.clone()),
            HeapObj::TineError { variant, message } => {
                let msg = match heap.get(*message)? {
                    HeapObj::String(s) => s.as_str(),
                    _ => "",
                };
                let te = match variant.as_str() {
                    "Io" => TineError::Io(msg.to_string()),
                    "PermissionDenied" => TineError::PermissionDenied(msg.to_string()),
                    "NotFound" => TineError::NotFound(msg.to_string()),
                    "InvalidInput" => TineError::InvalidInput(msg.to_string()),
                    "Json" => TineError::Json(msg.to_string()),
                    "Regex" => TineError::Regex(msg.to_string()),
                    "Csv" => TineError::Csv(msg.to_string()),
                    "Patch" => TineError::Patch(msg.to_string()),
                    "Host" => TineError::Host(msg.to_string()),
                    "Limit" => TineError::Limit(msg.to_string()),
                    "Conflict" => TineError::Conflict(msg.to_string()),
                    "Rejected" => TineError::Rejected(msg.to_string()),
                    "TooLarge" => TineError::TooLarge(msg.to_string()),
                    "Unavailable" => TineError::Unavailable(msg.to_string()),
                    "Other" => TineError::Other(msg.to_string()),
                    _ => TineError::Custom(msg.to_string()),
                };
                Ok(te.to_string())
            }
            HeapObj::Enum {
                enum_id,
                variant_idx,
                ..
            } => {
                let desc = module.enums.get(*enum_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid enum_id {enum_id}"))
                })?;
                let vdesc = desc.variants.get(*variant_idx).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid variant_idx {variant_idx}"))
                })?;
                Ok(vdesc.name.clone())
            }
            HeapObj::Struct { struct_id, fields } => {
                let desc = module.structs.get(*struct_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid struct_id {struct_id}"))
                })?;
                if desc.is_unit {
                    return Ok(desc.name.clone());
                }
                if desc.is_tuple {
                    let mut parts = Vec::with_capacity(fields.len());
                    for fv in fields {
                        let p = peel_for_cmp(module, heap, locals, fv)?;
                        parts.push(format_display_inner(module, heap, locals, &p, depth + 1)?);
                    }
                    return Ok(format!("{}({})", desc.name, parts.join(", ")));
                }
                let mut parts = Vec::with_capacity(fields.len());
                for (i, fv) in fields.iter().enumerate() {
                    let fname = desc.field_names.get(i).map(String::as_str).unwrap_or("?");
                    let p = peel_for_cmp(module, heap, locals, fv)?;
                    let vstr = format_display_inner(module, heap, locals, &p, depth + 1)?;
                    parts.push(format!("{fname}: {vstr}"));
                }
                Ok(format!("{} {{ {} }}", desc.name, parts.join(", ")))
            }
            _ => format_debug_inner(module, heap, locals, val, false, 0, depth),
        },
        _ => format_debug_inner(module, heap, locals, val, false, 0, depth),
    }
}

fn format_debug_inner(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
    pretty: bool,
    indent: usize,
    depth: usize,
) -> Result<String, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    if let Ok(rs) = resolve_str(module, heap, locals, val) {
        let s = borrow_resolved_str(module, heap, &rs)?;
        return Ok(format!("{s:?}"));
    }
    if let Ok(rslice) = resolve_slice(module, heap, locals, val)
        && matches!(
            val,
            Value::Ref(p) if p.proj.iter().any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
                || matches!(p.root, PlaceRoot::StaticBytes(_))
        )
    {
        let elems = read_slice_elems(module, heap, &rslice)?;
        return format_seq_debug(module, heap, locals, &elems, pretty, indent, depth);
    }

    match val {
        Value::Unit => Ok("()".to_string()),
        Value::Bool(b) => Ok(format!("{b:?}")),
        Value::Char(c) => Ok(format!("{c:?}")),
        Value::I8(v) => Ok(format!("{v:?}")),
        Value::I16(v) => Ok(format!("{v:?}")),
        Value::I32(v) => Ok(format!("{v:?}")),
        Value::I64(v) | Value::Isize(v) => Ok(format!("{v:?}")),
        Value::I128(v) => Ok(format!("{v:?}")),
        Value::U8(v) => Ok(format!("{v:?}")),
        Value::U16(v) => Ok(format!("{v:?}")),
        Value::U32(v) => Ok(format!("{v:?}")),
        Value::U64(v) | Value::Usize(v) => Ok(format!("{v:?}")),
        Value::U128(v) => Ok(format!("{v:?}")),
        Value::F32(f) => Ok(format!("{f:?}")),
        Value::F64(f) => Ok(format!("{f:?}")),
        Value::Ordering(o) => Ok(format!("{o:?}")),
        Value::DiffTag(t) => Ok(format!("{t:?}")),
        Value::FmtAlignment(a) => Ok(match a {
            0 => "Left",
            1 => "Right",
            2 => "Center",
            _ => "Left",
        }
        .to_string()),
        Value::FmtError => Ok("Error".to_string()),
        Value::FnPtr(idx) => Ok(format!("fn#{idx}")),
        Value::Cap(id) => Ok(format!("Cap({})", id.0)),
        Value::Ref(p) if matches!(p.root, PlaceRoot::StaticJsonNull) => Ok("Null".to_string()),
        Value::Ref(p) => {
            let inner = read_place_value(module, heap, locals, p)?;
            format_debug_inner(module, heap, locals, &inner, pretty, indent, depth + 1)
        }
        Value::Weak(_) => Ok("(Weak)".to_string()),
        Value::Rc(hid) => {
            if let HeapObj::RcBox {
                val: Some(inner), ..
            } = heap.get(*hid)?
            {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                format_debug_inner(module, heap, locals, &p, pretty, indent, depth + 1)
            } else {
                Ok("<dropped Rc>".to_string())
            }
        }
        Value::RefGuard(ghid) => {
            if let HeapObj::RefGuard { cell_hid, .. } = heap.get(*ghid)?
                && let HeapObj::RefCell { val, .. } = heap.get(*cell_hid)?
            {
                let p = peel_for_cmp(module, heap, locals, val)?;
                format_debug_inner(module, heap, locals, &p, pretty, indent, depth + 1)
            } else {
                Ok("<released Ref>".to_string())
            }
        }
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(format!("{s:?}")),
            HeapObj::Box(inner) => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                format_debug_inner(module, heap, locals, &p, pretty, indent, depth + 1)
            }
            HeapObj::Vec(elems) | HeapObj::Array(elems) => {
                format_seq_debug(module, heap, locals, elems, pretty, indent, depth)
            }
            HeapObj::Tuple(elems) => {
                if elems.is_empty() {
                    return Ok("()".to_string());
                }
                if elems.len() == 1 {
                    let p = peel_for_cmp(module, heap, locals, &elems[0])?;
                    let inner = format_debug_inner(module, heap, locals, &p, pretty, indent + 4, depth + 1)?;
                    if pretty {
                        let pad = " ".repeat(indent + 4);
                        let end_pad = " ".repeat(indent);
                        return Ok(format!("(\n{pad}{inner},\n{end_pad})"));
                    }
                    return Ok(format!("({inner},)"));
                }
                let mut parts = Vec::with_capacity(elems.len());
                for e in elems {
                    let p = peel_for_cmp(module, heap, locals, e)?;
                    parts.push(format_debug_inner(
                        module,
                        heap,
                        locals,
                        &p,
                        pretty,
                        indent + 4,
                        depth + 1,
                    )?);
                }
                if pretty {
                    let pad = " ".repeat(indent + 4);
                    let end_pad = " ".repeat(indent);
                    Ok(format!("(\n{pad}{},\n{end_pad})", parts.join(&format!(",\n{pad}"))))
                } else {
                    Ok(format!("({})", parts.join(", ")))
                }
            }
            HeapObj::Option(None) => Ok("None".to_string()),
            HeapObj::Option(Some(inner)) => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                let s = format_debug_inner(module, heap, locals, &p, pretty, indent + 4, depth + 1)?;
                if pretty {
                    let pad = " ".repeat(indent + 4);
                    let end_pad = " ".repeat(indent);
                    Ok(format!("Some(\n{pad}{s},\n{end_pad})"))
                } else {
                    Ok(format!("Some({s})"))
                }
            }
            HeapObj::Result(Ok(inner)) => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                let s = format_debug_inner(module, heap, locals, &p, pretty, indent + 4, depth + 1)?;
                if pretty {
                    let pad = " ".repeat(indent + 4);
                    let end_pad = " ".repeat(indent);
                    Ok(format!("Ok(\n{pad}{s},\n{end_pad})"))
                } else {
                    Ok(format!("Ok({s})"))
                }
            }
            HeapObj::Result(Err(inner)) => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                let s = format_debug_inner(module, heap, locals, &p, pretty, indent + 4, depth + 1)?;
                if pretty {
                    let pad = " ".repeat(indent + 4);
                    let end_pad = " ".repeat(indent);
                    Ok(format!("Err(\n{pad}{s},\n{end_pad})"))
                } else {
                    Ok(format!("Err({s})"))
                }
            }
            HeapObj::Range {
                start,
                end,
                inclusive,
            } => {
                let s_str = match start {
                    Some(v) => format_debug_inner(module, heap, locals, v, false, 0, depth + 1)?,
                    None => String::new(),
                };
                let e_str = match end {
                    Some(v) => format_debug_inner(module, heap, locals, v, false, 0, depth + 1)?,
                    None => String::new(),
                };
                let op = if *inclusive { "..=" } else { ".." };
                Ok(format!("{s_str}{op}{e_str}"))
            }
            HeapObj::Struct { struct_id, fields } => {
                let desc = module.structs.get(*struct_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid struct_id {struct_id}"))
                })?;
                if desc.is_unit || (fields.is_empty() && desc.field_names.is_empty()) {
                    return Ok(desc.name.clone());
                }
                if desc.is_tuple {
                    return format_tuple_struct_debug(
                        module,
                        heap,
                        locals,
                        &desc.name,
                        fields,
                        pretty,
                        indent,
                        depth,
                    );
                }
                let pairs: Vec<(String, Value)> = desc
                    .field_names
                    .iter()
                    .cloned()
                    .zip(fields.iter().cloned())
                    .collect();
                format_named_struct_debug(module, heap, locals, &desc.name, &pairs, pretty, indent, depth)
            }
            HeapObj::Enum {
                enum_id,
                variant_idx,
                fields,
            } => {
                let desc = module.enums.get(*enum_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid enum_id {enum_id}"))
                })?;
                let vdesc = desc.variants.get(*variant_idx).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid variant_idx {variant_idx}"))
                })?;
                if vdesc.is_unit {
                    return Ok(vdesc.name.clone());
                }
                if vdesc.is_tuple {
                    return format_tuple_struct_debug(
                        module,
                        heap,
                        locals,
                        &vdesc.name,
                        fields,
                        pretty,
                        indent,
                        depth,
                    );
                }
                let pairs: Vec<(String, Value)> = vdesc
                    .field_names
                    .iter()
                    .cloned()
                    .zip(fields.iter().cloned())
                    .collect();
                format_named_struct_debug(
                    module,
                    heap,
                    locals,
                    &vdesc.name,
                    &pairs,
                    pretty,
                    indent,
                    depth,
                )
            }
            HeapObj::BTreeMap(m) => {
                format_map_debug(module, heap, locals, m.values().map(|(k, v)| (k, v)), pretty, indent, depth)
            }
            HeapObj::HashMap(m) => {
                format_map_debug(module, heap, locals, m.values().map(|(k, v)| (k, v)), pretty, indent, depth)
            }
            HeapObj::BTreeSet(s) => {
                format_set_debug(module, heap, locals, s.values(), pretty, indent, depth)
            }
            HeapObj::HashSet(s) => {
                format_set_debug(module, heap, locals, s.values(), pretty, indent, depth)
            }
            HeapObj::Json(jr) => {
                let jv = json_repr_to_std(heap, jr, depth + 1)?;
                Ok(if pretty {
                    format!("{jv:#?}")
                } else {
                    format!("{jv:?}")
                })
            }
            HeapObj::TineError { variant, message } => {
                let msg = match heap.get(*message)? {
                    HeapObj::String(s) => s.as_str(),
                    _ => "",
                };
                Ok(format!("{variant}({msg:?})"))
            }
            HeapObj::Regex(r) => Ok(format!("Regex({:?})", r.pattern)),
            HeapObj::RegexMatch { start, end, text } => {
                let txt = match heap.get(*text)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                let rm = tine_std::regex::Match {
                    start: *start as usize,
                    end: *end as usize,
                    text: txt,
                };
                Ok(if pretty {
                    format!("{rm:#?}")
                } else {
                    format!("{rm:?}")
                })
            }
            HeapObj::Captures { groups } => {
                let mut gvals = Vec::with_capacity(groups.len());
                for g in groups {
                    match g {
                        None => gvals.push("None".to_string()),
                        Some(mh) => {
                            let s = format_debug_inner(
                                module,
                                heap,
                                locals,
                                &Value::Heap(*mh),
                                pretty,
                                indent + 4,
                                depth + 1,
                            )?;
                            gvals.push(format!("Some({s})"));
                        }
                    }
                }
                Ok(format!("Captures {{ groups: [{}] }}", gvals.join(", ")))
            }
            HeapObj::DiffLine { tag, value } => {
                let txt = match heap.get(*value)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                let dl = tine_std::diff::DiffLine {
                    tag: (*tag).into(),
                    value: txt,
                };
                Ok(if pretty {
                    format!("{dl:#?}")
                } else {
                    format!("{dl:?}")
                })
            }
            HeapObj::Grant(g) => match g {
                GrantVal::Dir {
                    capability,
                    root,
                    writable,
                } => Ok(format!(
                    "Dir {{ capability: {capability:?}, root: {root:?}, writable: {writable:?} }}"
                )),
                GrantVal::File {
                    capability,
                    path,
                    writable,
                } => Ok(format!(
                    "File {{ capability: {capability:?}, path: {path:?}, writable: {writable:?} }}"
                )),
                GrantVal::Vc {
                    repo,
                    rev,
                    root,
                    writable,
                } => Ok(format!(
                    "Vc {{ repo: {repo:?}, rev: {rev:?}, root: {root:?}, writable: {writable:?} }}"
                )),
            },
            HeapObj::CapStruct { kind, fields } => {
                let pairs: Vec<(String, Value)> =
                    fields.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                format_named_struct_debug(
                    module,
                    heap,
                    locals,
                    kind.as_str(),
                    &pairs,
                    pretty,
                    indent,
                    depth,
                )
            }
            HeapObj::Closure { fn_idx, .. } => Ok(format!("<closure fn#{fn_idx}>")),
            HeapObj::Iter(_) => Ok("<iterator>".to_string()),
            HeapObj::DynTrait { box_hid, .. } => {
                format_debug_inner(module, heap, locals, &Value::Heap(*box_hid), pretty, indent, depth + 1)
            }
            HeapObj::MapEntry { key_val, .. } => {
                let k = format_debug_inner(module, heap, locals, key_val, false, 0, depth + 1)?;
                Ok(format!("MapEntry({k})"))
            }
            HeapObj::Formatter(_) => Ok("Formatter".to_string()),
            HeapObj::DebugBuilder(b) => Ok(format!("DebugBuilder({})", b.name)),
            HeapObj::DynError(inner) => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                format_debug_inner(module, heap, locals, &p, pretty, indent, depth + 1)
            }
            HeapObj::BorrowError => Ok("BorrowError".to_string()),
            HeapObj::BorrowMutError => Ok("BorrowMutError".to_string()),
            HeapObj::RcBox {
                val: Some(inner), ..
            } => {
                let p = peel_for_cmp(module, heap, locals, inner)?;
                format_debug_inner(module, heap, locals, &p, pretty, indent, depth + 1)
            }
            HeapObj::RcBox { val: None, .. } => Ok("<dropped Rc>".to_string()),
            HeapObj::RefGuard { cell_hid, .. } => match heap.get(*cell_hid)? {
                HeapObj::RefCell { val, .. } => {
                    let p = peel_for_cmp(module, heap, locals, val)?;
                    format_debug_inner(module, heap, locals, &p, pretty, indent, depth + 1)
                }
                _ => Ok("<released Ref>".to_string()),
            },
            HeapObj::RefCell { val, borrow_state } => {
                let rendered = if *borrow_state < 0 {
                    "<borrowed>".to_string()
                } else {
                    format_debug_inner(module, heap, locals, val, pretty, indent + 4, depth + 1)?
                };
                if pretty {
                    let pad = " ".repeat(indent + 4);
                    let close_pad = " ".repeat(indent);
                    Ok(format!("RefCell {{\n{pad}value: {rendered},\n{close_pad}}}"))
                } else {
                    Ok(format!("RefCell {{ value: {rendered} }}"))
                }
            }
            HeapObj::Cell(val) => {
                let rendered =
                    format_debug_inner(module, heap, locals, val, pretty, indent + 4, depth + 1)?;
                if pretty {
                    let pad = " ".repeat(indent + 4);
                    let close_pad = " ".repeat(indent);
                    Ok(format!("Cell {{\n{pad}value: {rendered},\n{close_pad}}}"))
                } else {
                    Ok(format!("Cell {{ value: {rendered} }}"))
                }
            }
            HeapObj::Future(_) => Ok("<future>".to_string()),
        },
    }
}

fn format_seq_debug(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    elems: &[Value],
    pretty: bool,
    indent: usize,
    depth: usize,
) -> Result<String, VmError> {
    if elems.is_empty() {
        return Ok("[]".to_string());
    }
    let mut parts = Vec::with_capacity(elems.len());
    for e in elems {
        let p = peel_for_cmp(module, heap, locals, e)?;
        parts.push(format_debug_inner(
            module,
            heap,
            locals,
            &p,
            pretty,
            indent + 4,
            depth + 1,
        )?);
    }
    if pretty {
        let pad = " ".repeat(indent + 4);
        let end_pad = " ".repeat(indent);
        Ok(format!("[\n{pad}{},\n{end_pad}]", parts.join(&format!(",\n{pad}"))))
    } else {
        Ok(format!("[{}]", parts.join(", ")))
    }
}

#[allow(clippy::too_many_arguments)]
fn format_tuple_struct_debug(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    name: &str,
    fields: &[Value],
    pretty: bool,
    indent: usize,
    depth: usize,
) -> Result<String, VmError> {
    if fields.is_empty() {
        return Ok(name.to_string());
    }
    let mut parts = Vec::with_capacity(fields.len());
    for f in fields {
        let p = peel_for_cmp(module, heap, locals, f)?;
        parts.push(format_debug_inner(
            module,
            heap,
            locals,
            &p,
            pretty,
            indent + 4,
            depth + 1,
        )?);
    }
    if pretty {
        let pad = " ".repeat(indent + 4);
        let end_pad = " ".repeat(indent);
        Ok(format!(
            "{name}(\n{pad}{},\n{end_pad})",
            parts.join(&format!(",\n{pad}"))
        ))
    } else {
        Ok(format!("{name}({})", parts.join(", ")))
    }
}

#[allow(clippy::too_many_arguments)]
fn format_named_struct_debug(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    name: &str,
    fields: &[(String, Value)],
    pretty: bool,
    indent: usize,
    depth: usize,
) -> Result<String, VmError> {
    if fields.is_empty() {
        return Ok(name.to_string());
    }
    let mut parts = Vec::with_capacity(fields.len());
    for (fname, fval) in fields {
        let p = peel_for_cmp(module, heap, locals, fval)?;
        let vstr = format_debug_inner(
            module,
            heap,
            locals,
            &p,
            pretty,
            indent + 4,
            depth + 1,
        )?;
        parts.push(format!("{fname}: {vstr}"));
    }
    if pretty {
        let pad = " ".repeat(indent + 4);
        let end_pad = " ".repeat(indent);
        Ok(format!(
            "{name} {{\n{pad}{},\n{end_pad}}}",
            parts.join(&format!(",\n{pad}"))
        ))
    } else {
        Ok(format!("{name} {{ {} }}", parts.join(", ")))
    }
}

fn format_map_debug<'a>(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    entries: impl Iterator<Item = (&'a Value, &'a Value)>,
    pretty: bool,
    indent: usize,
    depth: usize,
) -> Result<String, VmError> {
    let items: Vec<_> = entries.collect();
    if items.is_empty() {
        return Ok("{}".to_string());
    }
    let mut parts = Vec::with_capacity(items.len());
    for (k, v) in items {
        let kp = peel_for_cmp(module, heap, locals, k)?;
        let vp = peel_for_cmp(module, heap, locals, v)?;
        let ks = format_debug_inner(module, heap, locals, &kp, pretty, indent + 4, depth + 1)?;
        let vs = format_debug_inner(module, heap, locals, &vp, pretty, indent + 4, depth + 1)?;
        parts.push(format!("{ks}: {vs}"));
    }
    if pretty {
        let pad = " ".repeat(indent + 4);
        let end_pad = " ".repeat(indent);
        Ok(format!("{{\n{pad}{},\n{end_pad}}}", parts.join(&format!(",\n{pad}"))))
    } else {
        Ok(format!("{{{}}}", parts.join(", ")))
    }
}

fn format_set_debug<'a>(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    items_iter: impl Iterator<Item = &'a Value>,
    pretty: bool,
    indent: usize,
    depth: usize,
) -> Result<String, VmError> {
    let items: Vec<_> = items_iter.collect();
    if items.is_empty() {
        return Ok("{}".to_string());
    }
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let p = peel_for_cmp(module, heap, locals, item)?;
        parts.push(format_debug_inner(
            module,
            heap,
            locals,
            &p,
            pretty,
            indent + 4,
            depth + 1,
        )?);
    }
    if pretty {
        let pad = " ".repeat(indent + 4);
        let end_pad = " ".repeat(indent);
        Ok(format!("{{\n{pad}{},\n{end_pad}}}", parts.join(&format!(",\n{pad}"))))
    } else {
        Ok(format!("{{{}}}", parts.join(", ")))
    }
}

/// Converts a VM value implementing [`tine_std::json::TineJson`] into a VM `JsonValue` (`HeapObj::Json`).
pub fn tine_json_encode(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &dyn LocalReader,
    ty: &CheckedTy,
    val: &Value,
) -> Result<Value, VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    tine_json_encode_gc(module, &mut wrapped, locals, ty, val)
}

/// GC-aware variant of [`tine_json_encode`].
pub fn tine_json_encode_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    ty: &CheckedTy,
    val: &Value,
) -> Result<Value, VmError> {
    let jv = tine_json_encode_std(module, heap, locals, ty, val, 0)?;
    std_json_to_heap_gc(heap, &jv, 0)
}

fn tine_json_encode_std(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    ty: &CheckedTy,
    val: &Value,
    depth: usize,
) -> Result<JsonValue, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    let peeled = peel_for_cmp(module, heap, locals, val)?;
    match ty {
        CheckedTy::Ref { inner, .. } => {
            tine_json_encode_std(module, heap, locals, inner, &peeled, depth)
        }
        CheckedTy::Unit => Ok(JsonValue::Null),
        CheckedTy::Bool => Ok(JsonValue::Bool(peeled.as_bool().unwrap_or(false))),
        CheckedTy::Char => match peeled {
            Value::Char(c) => Ok(JsonValue::String(c.to_string())),
            _ => Err(VmError::InvalidBytecode("TineJson expected char".into())),
        },
        CheckedTy::I8 => match peeled {
            Value::I8(i) => Ok(JsonValue::Int(i as i64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected i8".into())),
        },
        CheckedTy::I16 => match peeled {
            Value::I16(i) => Ok(JsonValue::Int(i as i64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected i16".into())),
        },
        CheckedTy::I32 => match peeled {
            Value::I32(i) => Ok(JsonValue::Int(i as i64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected i32".into())),
        },
        CheckedTy::I64 => match peeled {
            Value::I64(i) => Ok(JsonValue::Int(i)),
            _ => Err(VmError::InvalidBytecode("TineJson expected i64".into())),
        },
        CheckedTy::I128 => match peeled {
            Value::I128(i) => Ok(if let Ok(v) = i64::try_from(i) {
                JsonValue::Int(v)
            } else {
                JsonValue::String(i.to_string())
            }),
            _ => Err(VmError::InvalidBytecode("TineJson expected i128".into())),
        },
        CheckedTy::Isize => match peeled {
            Value::Isize(i) => Ok(JsonValue::Int(i)),
            _ => Err(VmError::InvalidBytecode("TineJson expected isize".into())),
        },
        CheckedTy::U8 => match peeled {
            Value::U8(u) => Ok(JsonValue::Int(u as i64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected u8".into())),
        },
        CheckedTy::U16 => match peeled {
            Value::U16(u) => Ok(JsonValue::Int(u as i64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected u16".into())),
        },
        CheckedTy::U32 => match peeled {
            Value::U32(u) => Ok(JsonValue::Int(u as i64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected u32".into())),
        },
        CheckedTy::U64 => match peeled {
            Value::U64(u) => Ok(if let Ok(i) = i64::try_from(u) {
                JsonValue::Int(i)
            } else {
                JsonValue::Float(u as f64)
            }),
            _ => Err(VmError::InvalidBytecode("TineJson expected u64".into())),
        },
        CheckedTy::U128 => match peeled {
            Value::U128(u) => Ok(if let Ok(i) = i64::try_from(u) {
                JsonValue::Int(i)
            } else {
                JsonValue::String(u.to_string())
            }),
            _ => Err(VmError::InvalidBytecode("TineJson expected u128".into())),
        },
        CheckedTy::Usize => match peeled {
            Value::Usize(u) => Ok(if let Ok(i) = i64::try_from(u) {
                JsonValue::Int(i)
            } else {
                JsonValue::Float(u as f64)
            }),
            _ => Err(VmError::InvalidBytecode("TineJson expected usize".into())),
        },
        CheckedTy::F32 => match peeled {
            Value::F32(f) => Ok(JsonValue::Float(f as f64)),
            _ => Err(VmError::InvalidBytecode("TineJson expected f32".into())),
        },
        CheckedTy::F64 => match peeled {
            Value::F64(f) => Ok(JsonValue::Float(f)),
            _ => Err(VmError::InvalidBytecode("TineJson expected f64".into())),
        },
        CheckedTy::String => {
            let s = read_str(module, heap, locals, &peeled)?;
            Ok(JsonValue::String(s.to_string()))
        }
        CheckedTy::JsonValue => match peeled {
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::Json(jr) => json_repr_to_std(heap, jr, depth + 1),
                _ => Err(VmError::InvalidBytecode("expected JsonValue".into())),
            },
            Value::Ref(p) if matches!(p.root, PlaceRoot::StaticJsonNull) => Ok(JsonValue::Null),
            _ => Err(VmError::InvalidBytecode("expected JsonValue".into())),
        },
        CheckedTy::Option(inner) => match peeled {
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::Option(None) => Ok(JsonValue::Null),
                HeapObj::Option(Some(v)) => {
                    tine_json_encode_std(module, heap, locals, inner, v, depth + 1)
                }
                _ => Err(VmError::InvalidBytecode("expected Option".into())),
            },
            _ => Err(VmError::InvalidBytecode("expected Option".into())),
        },
        CheckedTy::Vec(elem) => match peeled {
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::Vec(elems) => {
                    let mut out = Vec::with_capacity(elems.len());
                    for e in elems {
                        out.push(tine_json_encode_std(
                            module,
                            heap,
                            locals,
                            elem,
                            e,
                            depth + 1,
                        )?);
                    }
                    Ok(JsonValue::Array(out))
                }
                _ => Err(VmError::InvalidBytecode("expected Vec".into())),
            },
            _ => Err(VmError::InvalidBytecode("expected Vec".into())),
        },
        CheckedTy::Tuple(tys) => match peeled {
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::Tuple(elems) => {
                    let mut out = Vec::with_capacity(elems.len());
                    for (et, e) in tys.iter().zip(elems.iter()) {
                        out.push(tine_json_encode_std(module, heap, locals, et, e, depth + 1)?);
                    }
                    Ok(JsonValue::Array(out))
                }
                _ => Err(VmError::InvalidBytecode("expected Tuple".into())),
            },
            _ => Err(VmError::InvalidBytecode("expected Tuple".into())),
        },
        CheckedTy::BTreeMap { val: vty, .. } => match peeled {
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::BTreeMap(m) => {
                    let mut obj = BTreeMap::new();
                    for (vk, (_, vv)) in m {
                        let ValueKey::String(ks) = vk else {
                            return Err(VmError::InvalidBytecode(
                                "TineJson BTreeMap key must be String".into(),
                            ));
                        };
                        obj.insert(
                            ks.clone(),
                            tine_json_encode_std(module, heap, locals, vty, vv, depth + 1)?,
                        );
                    }
                    Ok(JsonValue::Object(obj))
                }
                _ => Err(VmError::InvalidBytecode("expected BTreeMap".into())),
            },
            _ => Err(VmError::InvalidBytecode("expected BTreeMap".into())),
        },
        CheckedTy::HashMap { val: vty, .. } => match peeled {
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::HashMap(m) => {
                    let mut obj = BTreeMap::new();
                    for (_, (kv, vv)) in m.iter() {
                        let kstr = format_display(module, heap, locals, kv)?;
                        obj.insert(
                            kstr,
                            tine_json_encode_std(module, heap, locals, vty, vv, depth + 1)?,
                        );
                    }
                    Ok(JsonValue::Object(obj))
                }
                _ => Err(VmError::InvalidBytecode("expected HashMap".into())),
            },
            _ => Err(VmError::InvalidBytecode("expected HashMap".into())),
        },
        _ => crate::json_conv::value_to_json(module, heap, Some(ty), &peeled, depth),
    }
}

/// Decodes a VM `JsonValue` into a typed VM `Value` according to `tine_std::json::TineJson`.
pub fn tine_json_decode(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &dyn LocalReader,
    ty: &CheckedTy,
    json_val: &Value,
) -> Result<std::result::Result<Value, TineError>, VmError> {
    let peeled = peel_for_cmp(module, heap, locals, json_val)?;
    let jv = match peeled {
        Value::Heap(hid) => match heap.get(hid)? {
            HeapObj::Json(jr) => json_repr_to_std(heap, jr, 0)?,
            _ => return Err(VmError::InvalidBytecode("from_json expected JsonValue".into())),
        },
        Value::Ref(p) if matches!(p.root, PlaceRoot::StaticJsonNull) => JsonValue::Null,
        _ => return Err(VmError::InvalidBytecode("from_json expected JsonValue".into())),
    };
    tine_json_decode_std_gc(module, &mut GcHeapMut::uncollected(heap), ty, &jv, 0)
}

/// GC-aware variant of `tine_json_decode_std`.
pub fn tine_json_decode_std_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    ty: &CheckedTy,
    v: &JsonValue,
    depth: usize,
) -> Result<std::result::Result<Value, TineError>, VmError> {
    gc_json_decode::tine_json_decode_std(module, heap, ty, v, depth)
}

pub fn tine_json_decode_std(
    module: &BcModule,
    heap: &mut MeteredHeap,
    ty: &CheckedTy,
    v: &JsonValue,
    depth: usize,
) -> Result<std::result::Result<Value, TineError>, VmError> {
    tine_json_decode_std_gc(module, &mut GcHeapMut::uncollected(heap), ty, v, depth)
}

/// GC-aware variant of `tine_json_decode`.
pub fn tine_json_decode_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    ty: &CheckedTy,
    json_val: &Value,
) -> Result<std::result::Result<Value, TineError>, VmError> {
    let peeled = peel_for_cmp(module, heap, locals, json_val)?;
    let jv = match peeled {
        Value::Heap(hid) => match heap.get(hid)? {
            HeapObj::Json(jr) => json_repr_to_std(heap, jr, 0)?,
            _ => return Err(VmError::InvalidBytecode("from_json expected JsonValue".into())),
        },
        Value::Ref(p) if matches!(p.root, PlaceRoot::StaticJsonNull) => JsonValue::Null,
        _ => return Err(VmError::InvalidBytecode("from_json expected JsonValue".into())),
    };
    tine_json_decode_std_gc(module, heap, ty, &jv, 0)
}

mod gc_json_decode {
    use super::*;
    use super::std_json_to_heap_gc as std_json_to_heap;
    use super::json_to_typed_value_gc as json_to_typed_value;

pub(super) fn tine_json_decode_std(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    ty: &CheckedTy,
    v: &JsonValue,
    depth: usize,
) -> Result<std::result::Result<Value, TineError>, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match ty {
        CheckedTy::JsonValue => Ok(Ok(std_json_to_heap(heap, v, depth + 1)?)),
        CheckedTy::Unit => {
            if v.is_null() {
                Ok(Ok(Value::Unit))
            } else {
                Ok(Err(TineError::Json("expected null for ()".into())))
            }
        }
        CheckedTy::Bool => Ok(v
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| TineError::Json("expected bool".into()))),
        CheckedTy::I8 => {
            let Some(i) = v.as_i64() else {
                return Ok(Err(TineError::Json("expected integer".into())));
            };
            Ok(i8::try_from(i)
                .map(Value::I8)
                .map_err(|_| TineError::Json("i8 overflow".into())))
        }
        CheckedTy::I16 => {
            let Some(i) = v.as_i64() else {
                return Ok(Err(TineError::Json("expected integer".into())));
            };
            Ok(i16::try_from(i)
                .map(Value::I16)
                .map_err(|_| TineError::Json("i16 overflow".into())))
        }
        CheckedTy::I32 => {
            let Some(i) = v.as_i64() else {
                return Ok(Err(TineError::Json("expected integer".into())));
            };
            Ok(i32::try_from(i)
                .map(Value::I32)
                .map_err(|_| TineError::Json("i32 overflow".into())))
        }
        CheckedTy::I64 => Ok(v
            .as_i64()
            .map(Value::I64)
            .ok_or_else(|| TineError::Json("expected i64".into()))),
        CheckedTy::I128 => {
            if let Some(i) = v.as_i64() {
                Ok(Ok(Value::I128(i as i128)))
            } else if let Some(s) = v.as_str() {
                Ok(s.parse::<i128>()
                    .map(Value::I128)
                    .map_err(|_| TineError::Json("expected i128".into())))
            } else {
                Ok(Err(TineError::Json("expected i128".into())))
            }
        }
        CheckedTy::Isize => Ok(v
            .as_i64()
            .map(Value::Isize)
            .ok_or_else(|| TineError::Json("expected isize".into()))),
        CheckedTy::U8 => {
            let Some(u) = v.as_u64() else {
                return Ok(Err(TineError::Json("expected unsigned integer".into())));
            };
            Ok(u8::try_from(u)
                .map(Value::U8)
                .map_err(|_| TineError::Json("u8 overflow".into())))
        }
        CheckedTy::U16 => {
            let Some(u) = v.as_u64() else {
                return Ok(Err(TineError::Json("expected u16".into())));
            };
            Ok(u16::try_from(u)
                .map(Value::U16)
                .map_err(|_| TineError::Json("u16 overflow".into())))
        }
        CheckedTy::U32 => {
            let Some(u) = v.as_u64() else {
                return Ok(Err(TineError::Json("expected u32".into())));
            };
            Ok(u32::try_from(u)
                .map(Value::U32)
                .map_err(|_| TineError::Json("u32 overflow".into())))
        }
        CheckedTy::U64 => Ok(v
            .as_u64()
            .map(Value::U64)
            .ok_or_else(|| TineError::Json("expected u64".into()))),
        CheckedTy::U128 => {
            if let Some(u) = v.as_u64() {
                Ok(Ok(Value::U128(u as u128)))
            } else if let Some(s) = v.as_str() {
                Ok(s.parse::<u128>()
                    .map(Value::U128)
                    .map_err(|_| TineError::Json("expected u128".into())))
            } else {
                Ok(Err(TineError::Json("expected u128".into())))
            }
        }
        CheckedTy::Usize => {
            let Some(u) = v.as_u64() else {
                return Ok(Err(TineError::Json("expected usize".into())));
            };
            Ok(usize::try_from(u)
                .map(|x| Value::Usize(x as u64))
                .map_err(|_| TineError::Json("usize overflow".into())))
        }
        CheckedTy::F32 => Ok(v
            .as_f64()
            .map(|f| Value::F32(f as f32))
            .ok_or_else(|| TineError::Json("expected f32".into()))),
        CheckedTy::F64 => Ok(v
            .as_f64()
            .map(Value::F64)
            .ok_or_else(|| TineError::Json("expected f64".into()))),
        CheckedTy::String => {
            let Some(s) = v.as_str() else {
                return Ok(Err(TineError::Json("expected string".into())));
            };
            let hid = heap.alloc_string(s.to_string())?;
            Ok(Ok(Value::Heap(hid)))
        }
        CheckedTy::Option(inner) => {
            if v.is_null() {
                let hid = heap.alloc(HeapObj::Option(None))?;
                return Ok(Ok(Value::Heap(hid)));
            }
            match tine_json_decode_std(module, heap, inner, v, depth + 1)? {
                Ok(iv) => {
                    let hid = heap.alloc(HeapObj::Option(Some(iv)))?;
                    Ok(Ok(Value::Heap(hid)))
                }
                Err(e) => Ok(Err(e)),
            }
        }
        CheckedTy::Vec(elem) => {
            let Some(arr) = v.as_array() else {
                return Ok(Err(TineError::Json("expected array".into())));
            };
            let _ = heap.precheck_array_bytes(arr.len(), 24)?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match tine_json_decode_std(module, heap, elem, item, depth + 1)? {
                    Ok(iv) => out.push(iv),
                    Err(e) => return Ok(Err(e)),
                }
            }
            let hid = heap.alloc(HeapObj::Vec(out))?;
            Ok(Ok(Value::Heap(hid)))
        }
        CheckedTy::BTreeMap { val: vty, .. } => {
            let Some(obj) = v.as_object() else {
                return Ok(Err(TineError::Json("expected object".into())));
            };
            let _ = heap.precheck_array_bytes(obj.len(), 48)?;
            let mut out = BTreeMap::new();
            for (k, val_j) in obj {
                match tine_json_decode_std(module, heap, vty, val_j, depth + 1)? {
                    Ok(vv) => {
                        let khid = heap.alloc_string(k.clone())?;
                        out.insert(ValueKey::String(k.clone()), (Value::Heap(khid), vv));
                    }
                    Err(e) => return Ok(Err(e)),
                }
            }
            let hid = heap.alloc(HeapObj::BTreeMap(out))?;
            Ok(Ok(Value::Heap(hid)))
        }
        CheckedTy::HashMap { key, val: vty } => {
            let Some(obj) = v.as_object() else {
                return Ok(Err(TineError::Json("expected object".into())));
            };
            let _ = heap.precheck_array_bytes(obj.len(), 56)?;
            let mut out = DetHashMap::with_capacity(obj.len());
            for (k, val_j) in obj {
                if !matches!(key.as_ref(), CheckedTy::String) {
                    return Ok(Err(TineError::Json(
                        "HashMap key type must implement From<String>".into(),
                    )));
                }
                match tine_json_decode_std(module, heap, vty, val_j, depth + 1)? {
                    Ok(vv) => {
                        let khid = heap.alloc_string(k.clone())?;
                        out.insert(ValueKey::String(k.clone()), (Value::Heap(khid), vv));
                    }
                    Err(e) => return Ok(Err(e)),
                }
            }
            let hid = heap.alloc(HeapObj::HashMap(out))?;
            Ok(Ok(Value::Heap(hid)))
        }
        CheckedTy::Tuple(tys) => {
            let Some(arr) = v.as_array() else {
                return Ok(Err(TineError::Json(format!(
                    "expected {}-element array",
                    tys.len()
                ))));
            };
            if arr.len() != tys.len() {
                return Ok(Err(TineError::Json(format!(
                    "expected {}-element array",
                    tys.len()
                ))));
            }
            let mut out = Vec::with_capacity(tys.len());
            for (t, item) in tys.iter().zip(arr.iter()) {
                match tine_json_decode_std(module, heap, t, item, depth + 1)? {
                    Ok(iv) => out.push(iv),
                    Err(e) => return Ok(Err(e)),
                }
            }
            let hid = heap.alloc(HeapObj::Tuple(out))?;
            Ok(Ok(Value::Heap(hid)))
        }
        CheckedTy::Struct(_) | CheckedTy::Enum(_) | CheckedTy::Array { .. } | CheckedTy::Box(_) | CheckedTy::Char => {
            match json_to_typed_value(module, heap, ty, v, depth) {
                Ok(val) => Ok(Ok(val)),
                Err(VmError::JsonConversion(msg)) => Ok(Err(TineError::Json(msg))),
                Err(other) => Err(other),
            }
        }
        other => Ok(Err(TineError::Json(format!(
            "unsupported TineJson target type {other:?}"
        )))),
    }
}
} // mod gc_json_decode

/// Allocates a `HeapObj::TineError` on `heap` from a [`tine_std::TineError`].
pub fn alloc_tine_error(heap: &mut MeteredHeap, err: &TineError) -> Result<Value, VmError> {
    alloc_tine_error_gc(&mut GcHeapMut::uncollected(heap), err)
}

/// GC-aware variant of [`alloc_tine_error`].
pub fn alloc_tine_error_gc(heap: &mut GcHeapMut<'_>, err: &TineError) -> Result<Value, VmError> {
    let (variant, msg) = match err {
        TineError::Io(m) => ("Io", m.as_str()),
        TineError::PermissionDenied(m) => ("PermissionDenied", m.as_str()),
        TineError::NotFound(m) => ("NotFound", m.as_str()),
        TineError::InvalidInput(m) => ("InvalidInput", m.as_str()),
        TineError::Json(m) => ("Json", m.as_str()),
        TineError::Regex(m) => ("Regex", m.as_str()),
        TineError::Csv(m) => ("Csv", m.as_str()),
        TineError::Patch(m) => ("Patch", m.as_str()),
        TineError::Host(m) => ("Host", m.as_str()),
        TineError::Limit(m) => ("Limit", m.as_str()),
        TineError::Conflict(m) => ("Conflict", m.as_str()),
        TineError::Rejected(m) => ("Rejected", m.as_str()),
        TineError::TooLarge(m) => ("TooLarge", m.as_str()),
        TineError::Unavailable(m) => ("Unavailable", m.as_str()),
        TineError::Other(m) => ("Other", m.as_str()),
        TineError::Custom(m) => ("Custom", m.as_str()),
    };
    let msg_hid = heap.alloc_string(msg.to_string())?;
    let hid = heap.alloc(HeapObj::TineError {
        variant: variant.to_string(),
        message: msg_hid,
    })?;
    Ok(Value::Heap(hid))
}

/// Helper to construct `Result::Ok` or `Result::Err` on `heap`.
pub fn alloc_result_ok(heap: &mut MeteredHeap, val: Value) -> Result<Value, VmError> {
    alloc_result_ok_gc(&mut GcHeapMut::uncollected(heap), val)
}

pub fn alloc_result_ok_gc(heap: &mut GcHeapMut<'_>, val: Value) -> Result<Value, VmError> {
    let hid = heap.alloc(HeapObj::Result(Ok(val)))?;
    Ok(Value::Heap(hid))
}

pub fn alloc_result_err(heap: &mut MeteredHeap, err: &TineError) -> Result<Value, VmError> {
    alloc_result_err_gc(&mut GcHeapMut::uncollected(heap), err)
}

pub fn alloc_result_err_gc(heap: &mut GcHeapMut<'_>, err: &TineError) -> Result<Value, VmError> {
    let eval = alloc_tine_error_gc(heap, err)?;
    let hid = heap.alloc(HeapObj::Result(Err(eval)))?;
    Ok(Value::Heap(hid))
}

// ── B2: Formatting, Formatter::pad, DebugBuilder, and Non-Recursive FormatEvalState ───────

pub fn fmt_state_from_spec(spec: &FormatSpec) -> FmtState {
    let parsed = parse_raw_spec(&spec.raw_spec);
    FmtState {
        buf: String::new(),
        width: parsed.width,
        precision: parsed.precision,
        fill: parsed.fill,
        align: parsed.align.map(|c| match c {
            '<' => 0,
            '>' => 1,
            '^' => 2,
            _ => 0,
        }),
        alternate: parsed.alt || matches!(spec.mode, FormatMode::DebugPretty),
        sign_plus: parsed.sign_plus,
        sign_zero: parsed.zero_pad,
    }
}

pub fn format_pad_str(s: &str, state: &FmtState) -> String {
    let truncated = if let Some(prec) = state.precision {
        let end_byte = s
            .char_indices()
            .nth(prec)
            .map(|(idx, _)| idx)
            .unwrap_or(s.len());
        &s[..end_byte]
    } else {
        s
    };
    let parsed = ParsedSpec {
        fill: state.fill,
        align: state.align.map(|a| match a {
            0 => '<',
            1 => '>',
            2 => '^',
            _ => '<',
        }),
        sign_plus: state.sign_plus,
        alt: state.alternate,
        zero_pad: state.sign_zero,
        width: state.width,
        precision: state.precision,
    };
    apply_alignment(truncated, &parsed, '<')
}

pub fn spec_has_explicit_alignment(spec: &FormatSpec) -> bool {
    let parsed = parse_raw_spec(&spec.raw_spec);
    parsed.width.is_some()
        || parsed.precision.is_some()
        || parsed.align.is_some()
        || parsed.alt
        || parsed.sign_plus
        || parsed.zero_pad
}

pub fn apply_spec_alignment_if_needed(text: &str, spec: &FormatSpec) -> String {
    if spec.raw_spec.is_empty() || spec.raw_spec == "?" || spec.raw_spec == "#?" {
        return text.to_string();
    }
    let parsed = parse_raw_spec(&spec.raw_spec);
    apply_alignment(text, &parsed, '<')
}

pub fn render_debug_builder(
    kind: DebugBuilderKind,
    name: &str,
    entries: &[(Option<String>, String)],
    non_exhaustive: bool,
    alternate: bool,
) -> String {
    struct RawDebug<'a>(&'a str);
    impl std::fmt::Debug for RawDebug<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    struct BuilderWrapper<'a> {
        kind: DebugBuilderKind,
        name: &'a str,
        entries: &'a [(Option<String>, String)],
        non_exhaustive: bool,
    }
    impl std::fmt::Debug for BuilderWrapper<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self.kind {
                DebugBuilderKind::Struct => {
                    let mut d = f.debug_struct(self.name);
                    for (k, v) in self.entries {
                        d.field(k.as_deref().unwrap_or(""), &RawDebug(v));
                    }
                    if self.non_exhaustive {
                        d.finish_non_exhaustive()
                    } else {
                        d.finish()
                    }
                }
                DebugBuilderKind::Tuple => {
                    let mut d = f.debug_tuple(self.name);
                    for (_, v) in self.entries {
                        d.field(&RawDebug(v));
                    }
                    d.finish()
                }
                DebugBuilderKind::List => {
                    let mut d = f.debug_list();
                    for (_, v) in self.entries {
                        d.entry(&RawDebug(v));
                    }
                    d.finish()
                }
                DebugBuilderKind::Set => {
                    let mut d = f.debug_set();
                    for (_, v) in self.entries {
                        d.entry(&RawDebug(v));
                    }
                    d.finish()
                }
                DebugBuilderKind::Map => {
                    let mut d = f.debug_map();
                    for (k, v) in self.entries {
                        d.entry(&RawDebug(k.as_deref().unwrap_or("")), &RawDebug(v));
                    }
                    d.finish()
                }
            }
        }
    }
    let w = BuilderWrapper {
        kind,
        name,
        entries,
        non_exhaustive,
    };
    if alternate {
        format!("{w:#?}")
    } else {
        format!("{w:?}")
    }
}

/// Checks if formatting `val` requires calling any guest `Display::fmt` or `Debug::fmt` function.
pub fn value_needs_vm_format(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
    is_display: bool,
    depth: usize,
) -> Result<bool, VmError> {
    if depth > 128 {
        return Ok(false);
    }
    let peeled = match peel_for_cmp(module, heap, locals, val) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    if let Value::Ref(p) = &peeled {
        if let Ok(rslice) = resolve_slice(module, heap, locals, &peeled)
            && (p.proj.iter().any(|pr| matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes))
                || matches!(p.root, PlaceRoot::StaticBytes(_)))
        {
            if is_display {
                return Ok(false);
            }
            let elems = read_slice_elems(module, heap, &rslice)?;
            for e in elems {
                if value_needs_vm_format(module, heap, locals, &e, false, depth + 1)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        return Ok(false);
    }
    let Value::Heap(hid) = peeled else {
        return Ok(false);
    };
    match heap.get(hid)? {
        HeapObj::Box(inner) => value_needs_vm_format(module, heap, locals, inner, is_display, depth + 1),
        HeapObj::DynTrait { box_hid, .. } => {
            value_needs_vm_format(module, heap, locals, &Value::Heap(*box_hid), is_display, depth + 1)
        }
        HeapObj::DynError(inner) => {
            if value_needs_vm_format(module, heap, locals, inner, is_display, depth + 1)? {
                return Ok(true);
            }
            let inner_peeled = peel_for_cmp(module, heap, locals, inner)?;
            if let Value::Heap(ihid) = inner_peeled {
                match heap.get(ihid)? {
                    HeapObj::Struct { struct_id, .. } => Ok(module
                        .structs
                        .get(*struct_id as usize)
                        .is_some_and(|d| if is_display { d.display_fn.is_some() } else { d.debug_fn.is_some() })),
                    HeapObj::Enum { enum_id, .. } => Ok(module
                        .enums
                        .get(*enum_id as usize)
                        .is_some_and(|d| if is_display { d.display_fn.is_some() } else { d.debug_fn.is_some() })),
                    _ => Ok(false),
                }
            } else {
                Ok(false)
            }
        }
        HeapObj::Struct { struct_id, fields } => {
            if let Some(desc) = module.structs.get(*struct_id as usize) {
                if is_display {
                    if desc.display_fn.is_some() {
                        return Ok(true);
                    }
                } else if desc.debug_fn.is_some() {
                    return Ok(true);
                }
            }
            if !is_display {
                for f in fields {
                    if value_needs_vm_format(module, heap, locals, f, false, depth + 1)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        HeapObj::Enum { enum_id, fields, .. } => {
            if let Some(desc) = module.enums.get(*enum_id as usize) {
                if is_display {
                    if desc.display_fn.is_some() {
                        return Ok(true);
                    }
                } else if desc.debug_fn.is_some() {
                    return Ok(true);
                }
            }
            if !is_display {
                for f in fields {
                    if value_needs_vm_format(module, heap, locals, f, false, depth + 1)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        HeapObj::Option(Some(inner)) => {
            if is_display {
                Ok(false)
            } else {
                value_needs_vm_format(module, heap, locals, inner, false, depth + 1)
            }
        }
        HeapObj::Result(Ok(inner) | Err(inner)) => {
            if is_display {
                Ok(false)
            } else {
                value_needs_vm_format(module, heap, locals, inner, false, depth + 1)
            }
        }
        HeapObj::Tuple(elems) | HeapObj::Vec(elems) | HeapObj::Array(elems) => {
            if is_display {
                return Ok(false);
            }
            for e in elems {
                if value_needs_vm_format(module, heap, locals, e, false, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        HeapObj::BTreeSet(s) => {
            if is_display {
                return Ok(false);
            }
            for v in s.values() {
                if value_needs_vm_format(module, heap, locals, v, false, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        HeapObj::HashSet(s) => {
            if is_display {
                return Ok(false);
            }
            for v in s.values() {
                if value_needs_vm_format(module, heap, locals, v, false, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        HeapObj::BTreeMap(m) => {
            if is_display {
                return Ok(false);
            }
            for (k, v) in m.values() {
                if value_needs_vm_format(module, heap, locals, k, false, depth + 1)?
                    || value_needs_vm_format(module, heap, locals, v, false, depth + 1)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        HeapObj::HashMap(m) => {
            if is_display {
                return Ok(false);
            }
            for (k, v) in m.values() {
                if value_needs_vm_format(module, heap, locals, k, false, depth + 1)?
                    || value_needs_vm_format(module, heap, locals, v, false, depth + 1)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        HeapObj::RcBox {
            val: Some(inner), ..
        } => value_needs_vm_format(module, heap, locals, inner, is_display, depth + 1),
        HeapObj::RefCell { val, borrow_state } => {
            if !is_display && *borrow_state >= 0 {
                value_needs_vm_format(module, heap, locals, val, false, depth + 1)
            } else {
                Ok(false)
            }
        }
        HeapObj::Cell(val) => {
            if !is_display {
                value_needs_vm_format(module, heap, locals, val, false, depth + 1)
            } else {
                Ok(false)
            }
        }
        _ => Ok(false),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FormatFinishTarget {
    WriteStringReg {
        dst: Reg,
    },
    WriteBuilderRef {
        ret_ref: Value,
        dst: Reg,
    },
    DebugStructField {
        builder_hid: HeapId,
        field_name: String,
        ret_ref: Value,
        dst: Reg,
    },
    DebugTupleField {
        builder_hid: HeapId,
        ret_ref: Value,
        dst: Reg,
    },
    DebugListOrSetEntry {
        builder_hid: HeapId,
        ret_ref: Value,
        dst: Reg,
    },
    DebugMapKey {
        builder_hid: HeapId,
        ret_ref: Value,
        dst: Reg,
    },
    DebugMapValue {
        builder_hid: HeapId,
        ret_ref: Value,
        dst: Reg,
    },
    DebugMapEntry {
        builder_hid: HeapId,
        key_str: Option<String>,
        val_v: Value,
        alternate: bool,
        ret_ref: Value,
        dst: Reg,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FmtContainerKind {
    Tuple,
    List,
    Set,
    Map,
    Struct {
        name: String,
        field_names: Vec<String>,
    },
    TupleStruct {
        name: String,
    },
    OptionSome,
    ResultVariant(bool),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FmtValuePhase {
    Start,
    WaitUserFmt { fmt_hid: HeapId },
    WaitChild,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FmtFrame {
    Template {
        segments: Vec<tine_check::hir::FormatSegment>,
        args: Vec<(Value, FormatSpec)>,
        seg_idx: usize,
        waiting_child: bool,
        buf: String,
    },
    Value {
        val: Value,
        spec: FormatSpec,
        apply_outer_pad: bool,
        phase: FmtValuePhase,
    },
    Container {
        kind: FmtContainerKind,
        items: Vec<Value>,
        next_idx: usize,
        rendered: Vec<String>,
        alternate: bool,
    },
    DebugEntries {
        builder_hid: HeapId,
        iter_hid: HeapId,
        is_map: bool,
        alternate: bool,
        step: u8, // 0 = need_item, 1 = wait_list_or_key, 2 = wait_map_val
        pending_key: Option<String>,
        pending_val: Option<Value>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FormatEvalState {
    pub finish: FormatFinishTarget,
    pub stack: Vec<FmtFrame>,
    pub last_str: Option<String>,
    pub pending_user_ret: Option<Value>,
    pub pending_iter_item: Option<Option<Value>>,
}

impl FormatEvalState {
    pub fn for_template(
        dst: Reg,
        segments: Vec<tine_check::hir::FormatSegment>,
        args: Vec<(Value, FormatSpec)>,
    ) -> Self {
        Self {
            finish: FormatFinishTarget::WriteStringReg { dst },
            stack: vec![FmtFrame::Template {
                segments,
                args,
                seg_idx: 0,
                waiting_child: false,
                buf: String::new(),
            }],
            last_str: None,
            pending_user_ret: None,
            pending_iter_item: None,
        }
    }

    pub fn for_single(finish: FormatFinishTarget, val: Value, spec: FormatSpec) -> Self {
        Self {
            finish,
            stack: vec![FmtFrame::Value {
                val,
                spec,
                apply_outer_pad: true,
                phase: FmtValuePhase::Start,
            }],
            last_str: None,
            pending_user_ret: None,
            pending_iter_item: None,
        }
    }

    pub fn for_debug_entries(
        builder_hid: HeapId,
        iter_hid: HeapId,
        is_map: bool,
        alternate: bool,
        ret_ref: Value,
        dst: Reg,
    ) -> Self {
        Self {
            finish: FormatFinishTarget::WriteBuilderRef { ret_ref, dst },
            stack: vec![FmtFrame::DebugEntries {
                builder_hid,
                iter_hid,
                is_map,
                alternate,
                step: 0,
                pending_key: None,
                pending_val: None,
            }],
            last_str: None,
            pending_user_ret: None,
            pending_iter_item: None,
        }
    }
}
