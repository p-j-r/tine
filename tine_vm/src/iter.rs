use serde::{Deserialize, Serialize};
use tine_bc::{FnIdx, Reg, ScalarTy};

use crate::error::VmError;
use crate::value::{HeapId, Place, PlaceRoot, Projection, Value, ValueKey};

/// Reference to an immutable UTF-8 slice backed by either static pool or heap `String`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrSliceRef {
    pub root: PlaceRoot,
    pub base_start: usize,
    pub base_end: usize,
}

impl StrSliceRef {
    pub fn make_subslice_place(&self, start: usize, end: usize) -> Value {
        Value::Ref(Place {
            root: self.root.clone(),
            proj: vec![Projection::SliceRange { start, end }],
            is_mut: false,
        })
    }
}

/// Source target for slice iterators (`&[T]`, `&mut [T]`, `&[T; N]`, `&Vec<T>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SliceRootKind {
    HeapVec(HeapId),
    HeapArray(HeapId),
    StaticBytes(u32),
    HeapStrBytes(HeapId),
    StaticStrBytes(u32),
}

impl SliceRootKind {
    pub fn elem_place(&self, idx: usize, is_mut: bool) -> Place {
        match self {
            Self::HeapVec(hid) | Self::HeapArray(hid) => Place {
                root: PlaceRoot::Heap(*hid),
                proj: vec![Projection::Index(idx)],
                is_mut,
            },
            Self::StaticBytes(pool_idx) => Place {
                root: PlaceRoot::StaticBytes(*pool_idx),
                proj: vec![Projection::Index(idx)],
                is_mut: false,
            },
            Self::HeapStrBytes(hid) => Place {
                root: PlaceRoot::Heap(*hid),
                proj: vec![Projection::AsBytes, Projection::Index(idx)],
                is_mut: false,
            },
            Self::StaticStrBytes(pool_idx) => Place {
                root: PlaceRoot::StaticStr(*pool_idx),
                proj: vec![Projection::AsBytes, Projection::Index(idx)],
                is_mut: false,
            },
        }
    }

    pub fn subslice_place(&self, start: usize, end: usize, is_mut: bool) -> Place {
        match self {
            Self::HeapVec(hid) | Self::HeapArray(hid) => Place {
                root: PlaceRoot::Heap(*hid),
                proj: vec![Projection::SliceRange { start, end }],
                is_mut,
            },
            Self::StaticBytes(pool_idx) => Place {
                root: PlaceRoot::StaticBytes(*pool_idx),
                proj: vec![Projection::SliceRange { start, end }],
                is_mut: false,
            },
            Self::HeapStrBytes(hid) => Place {
                root: PlaceRoot::Heap(*hid),
                proj: vec![Projection::AsBytes, Projection::SliceRange { start, end }],
                is_mut: false,
            },
            Self::StaticStrBytes(pool_idx) => Place {
                root: PlaceRoot::StaticStr(*pool_idx),
                proj: vec![Projection::AsBytes, Projection::SliceRange { start, end }],
                is_mut: false,
            },
        }
    }
}

/// String pattern for `str::split` / `str::rsplit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StrPat {
    Char(char),
    Str(String),
}

/// Kind of map reference iterator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MapIterKind {
    Iter,
    IterMut,
    Keys,
    Values,
    ValuesMut,
}

/// Kind of owning map into-iterator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MapIntoKind {
    Entries,
    Keys,
    Values,
}

/// Explicit state node for a Tine iterator stored in [`crate::heap::MeteredHeap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IterNode {
    SliceIter {
        source: SliceRootKind,
        base_start: usize,
        front: usize,
        back: usize,
        is_mut: bool,
    },
    SliceWindows {
        source: SliceRootKind,
        base_start: usize,
        len: usize,
        size: usize,
        front: usize,
        back: usize,
    },
    SliceChunks {
        source: SliceRootKind,
        base_start: usize,
        len: usize,
        size: usize,
        front: usize,
        back: usize,
    },
    VecIntoIter {
        items: Vec<Value>,
        front: usize,
        back: usize,
    },
    StrChars {
        src: StrSliceRef,
        front: usize,
        back: usize,
    },
    StrBytes {
        src: StrSliceRef,
        front: usize,
        back: usize,
    },
    StrLines {
        src: StrSliceRef,
        front: usize,
        back: usize,
    },
    StrSplit {
        src: StrSliceRef,
        pat: StrPat,
        pos: usize,
        finished: bool,
        empty_stage: u8,
    },
    StrRsplit {
        src: StrSliceRef,
        pat: StrPat,
        end: usize,
        finished: bool,
        empty_stage: u8,
    },
    StrSplitWhitespace {
        src: StrSliceRef,
        front: usize,
        back: usize,
    },
    MapIter {
        map_hid: HeapId,
        keys: Vec<ValueKey>,
        front: usize,
        back: usize,
        is_btree: bool,
        kind: MapIterKind,
    },
    MapIntoIter {
        entries: Vec<(Value, Value)>,
        front: usize,
        back: usize,
        kind: MapIntoKind,
    },
    SetIter {
        set_hid: HeapId,
        keys: Vec<ValueKey>,
        front: usize,
        back: usize,
        is_btree: bool,
    },
    SetIntoIter {
        items: Vec<Value>,
        front: usize,
        back: usize,
    },
    OptionIter {
        opt_hid: HeapId,
        yielded: bool,
        is_mut: bool,
    },
    OptionIntoIter {
        item: Option<Value>,
    },
    Range {
        cur_front: i128,
        cur_back: i128,
        ty: ScalarTy,
        empty: bool,
    },
    // Adapters
    Map {
        inner: HeapId,
        func: Value,
    },
    Filter {
        inner: HeapId,
        pred: Value,
        pending_item: Option<Value>,
    },
    FilterMap {
        inner: HeapId,
        func: Value,
    },
    FlatMap {
        inner: HeapId,
        func: Value,
        current_sub: Option<HeapId>,
    },
    Flatten {
        inner: HeapId,
        current_sub: Option<HeapId>,
    },
    Enumerate {
        inner: HeapId,
        count: usize,
    },
    Zip {
        left: HeapId,
        right: HeapId,
    },
    Chain {
        first: HeapId,
        second: HeapId,
        first_done: bool,
        second_done: bool,
    },
    Take {
        inner: HeapId,
        remaining: usize,
    },
    Skip {
        inner: HeapId,
        remaining: usize,
    },
    Rev {
        inner: HeapId,
    },
    Peekable {
        inner: HeapId,
        peeked: Option<Option<Value>>,
    },
    Copied {
        inner: HeapId,
    },
    Cloned {
        inner: HeapId,
    },
    Inspect {
        inner: HeapId,
        func: Value,
        pending_item: Option<Value>,
    },
    // B2 sources & user iterators
    Once {
        item: Option<Value>,
    },
    Repeat {
        item: Value,
    },
    Empty,
    FromFn {
        closure: Value,
    },
    Successors {
        next: Option<Value>,
        cur_item: Option<Value>,
        func: Value,
    },
    UserIter {
        state: Value,
        next_fn: FnIdx,
        next_back_fn: Option<FnIdx>,
        len_fn: Option<FnIdx>,
    },
}

/// What the VM should do once an [`IterEvalState`] completes pulling one `Option<Value>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IterFinishTarget {
    WriteIterNext { dst_opt: Reg },
    WritePeek { peekable_id: HeapId, dst_opt: Reg },
    FeedFormat,
}

/// Phase of a single frame on the non-recursive iterator pipeline stack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IterFramePhase {
    Start,
    ForwardResult,
    TakeWait,
    SkipWait,
    EnumerateWait,
    CopiedWait,
    ClonedWait,
    ChainFirstWait,
    ChainSecondWait,
    ZipLeftWait,
    ZipWaitRight { left_item: Value },
    MapWaitInput,
    MapWaitClosure,
    FilterWaitInput,
    FilterWaitPred,
    FilterMapWaitInput,
    FilterMapWaitClosure,
    InspectWaitInput,
    InspectWaitClosure,
    FlattenWaitOuter,
    FlattenWaitSub,
    FlatMapWaitOuter,
    FlatMapWaitClosure,
    FlatMapWaitSub,
    FromFnWaitClosure,
    SuccessorsWaitClosure,
    UserIterWait,
}

/// Explicit frame in [`IterEvalState`] representing one adapter in a chained iterator pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IterFrame {
    pub iter_id: HeapId,
    pub reverse: bool,
    pub phase: IterFramePhase,
}

/// Non-recursive iterator evaluation state stored directly on a [`crate::vm::CallFrame`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IterEvalState {
    pub target: IterFinishTarget,
    pub stack: Vec<IterFrame>,
    pub pending_value: Option<Option<Value>>,
}

impl IterEvalState {
    pub fn for_next(iter_id: HeapId, dst_opt: Reg) -> Self {
        Self {
            target: IterFinishTarget::WriteIterNext { dst_opt },
            stack: vec![IterFrame {
                iter_id,
                reverse: false,
                phase: IterFramePhase::Start,
            }],
            pending_value: None,
        }
    }

    pub fn for_peek(peekable_id: HeapId, inner_id: HeapId, dst_opt: Reg) -> Self {
        Self {
            target: IterFinishTarget::WritePeek {
                peekable_id,
                dst_opt,
            },
            stack: vec![IterFrame {
                iter_id: inner_id,
                reverse: false,
                phase: IterFramePhase::Start,
            }],
            pending_value: None,
        }
    }

    pub fn for_fmt(iter_id: HeapId) -> Self {
        Self {
            target: IterFinishTarget::FeedFormat,
            stack: vec![IterFrame {
                iter_id,
                reverse: false,
                phase: IterFramePhase::Start,
            }],
            pending_value: None,
        }
    }
}

/// Constructs an integer [`Value`] from an `i128` for `Range` / `RangeInclusive` iteration.
pub fn int_value_for_scalar(val: i128, ty: ScalarTy) -> Result<Value, VmError> {
    match ty {
        ScalarTy::I8 => Ok(Value::I8(val as i8)),
        ScalarTy::I16 => Ok(Value::I16(val as i16)),
        ScalarTy::I32 => Ok(Value::I32(val as i32)),
        ScalarTy::I64 => Ok(Value::I64(val as i64)),
        ScalarTy::I128 => Ok(Value::I128(val)),
        ScalarTy::Isize => Ok(Value::Isize(val as i64)),
        ScalarTy::U8 => Ok(Value::U8(val as u8)),
        ScalarTy::U16 => Ok(Value::U16(val as u16)),
        ScalarTy::U32 => Ok(Value::U32(val as u32)),
        ScalarTy::U64 => Ok(Value::U64(val as u64)),
        ScalarTy::U128 => Ok(Value::U128(val as u128)),
        ScalarTy::Usize => Ok(Value::Usize(val as u64)),
        ScalarTy::Char => char::from_u32(val as u32)
            .map(Value::Char)
            .ok_or_else(|| VmError::InvalidBytecode("invalid char in range iterator".into())),
        other => Err(VmError::InvalidBytecode(format!(
            "unsupported range element scalar type {other:?}"
        ))),
    }
}

/// Pulls the next line byte-bounds `(line_start, line_end, next_front)` or `(line_start, line_end, next_back)`
/// matching `std::str::Lines` semantics exactly.
pub fn step_lines_front(s: &str, front: usize, back: usize) -> Option<(usize, usize, usize)> {
    if front >= back {
        return None;
    }
    let sub = &s[front..back];
    if let Some(rel_nl) = sub.find('\n') {
        let abs_nl = front + rel_nl;
        let line_end = if rel_nl > 0 && s.as_bytes()[abs_nl - 1] == b'\r' {
            abs_nl - 1
        } else {
            abs_nl
        };
        Some((front, line_end, abs_nl + 1))
    } else {
        Some((front, back, back))
    }
}

pub fn step_lines_back(s: &str, front: usize, back: usize) -> Option<(usize, usize, usize)> {
    if front >= back {
        return None;
    }
    let mut end = back;
    if s.as_bytes()[end - 1] == b'\n' {
        end -= 1;
        if end > front && s.as_bytes()[end - 1] == b'\r' {
            end -= 1;
        }
    }
    let sub = &s[front..end];
    if let Some(rel_nl) = sub.rfind('\n') {
        let line_start = front + rel_nl + 1;
        Some((line_start, end, line_start))
    } else {
        Some((front, end, front))
    }
}
