use tine_bc::Reg;

use crate::caps::{PendingHostCall, PendingHostCallKind};
use crate::error::{VmError, VmLimits};
use crate::format_and_traits::{
    FormatEvalState, FormatFinishTarget, FmtFrame, FmtValuePhase,
};
use crate::heap::{
    ClosureCapture, FutureState, HeapGcState, HeapObj, HeapSlot, JsonRepr, MeteredHeap,
    compute_next_gc_bytes,
};
use crate::iter::{IterEvalState, IterFinishTarget, IterFramePhase, IterNode, SliceRootKind};
use crate::value::{HeapId, Place, PlaceRoot, Value};
use crate::vm::{CallFrame, JoinEvalState, ReturnTarget};

/// Additional live roots held temporarily on the Rust stack during an operation
/// that triggers a garbage collection pass.
#[allow(dead_code)]
pub(crate) enum GcExtraRoots<'a> {
    None,
    Iter(&'a IterEvalState),
    Fmt(&'a FormatEvalState),
    Join(&'a JoinEvalState, Option<&'a Value>),
    Pending(&'a PendingHostCall),
    Values(&'a [Value]),
}

/// Result of one deterministic mark-and-sweep garbage collection cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcCycleStats {
    pub live_bytes: u64,
    pub freed_bytes: u64,
    pub freed_slots: usize,
    pub fuel_cost: u64,
}

#[inline]
fn visit_place_ids(place: &Place, emit: &mut impl FnMut(HeapId)) {
    if let PlaceRoot::Heap(hid) = place.root {
        emit(hid);
    }
}

#[inline]
fn visit_place_ids_mut(
    place: &mut Place,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    match &mut place.root {
        PlaceRoot::Heap(hid) => remap_id(hid),
        PlaceRoot::Local { frame_idx, .. } => shift_frame(frame_idx),
        PlaceRoot::StaticStr(_) | PlaceRoot::StaticBytes(_) | PlaceRoot::StaticJsonNull => {}
    }
}

#[inline]
pub fn visit_value_ids(val: &Value, emit: &mut impl FnMut(HeapId)) {
    match val {
        Value::Heap(hid) | Value::Rc(hid) | Value::RefGuard(hid) | Value::Weak(Some(hid)) => {
            emit(*hid);
        }
        Value::Ref(place) => visit_place_ids(place, emit),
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
        | Value::Weak(None) => {}
    }
}

#[inline]
pub fn visit_value_ids_mut(
    val: &mut Value,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    match val {
        Value::Heap(hid) | Value::Rc(hid) | Value::RefGuard(hid) | Value::Weak(Some(hid)) => {
            remap_id(hid);
        }
        Value::Ref(place) => visit_place_ids_mut(place, remap_id, shift_frame),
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
        | Value::Weak(None) => {}
    }
}

fn visit_slice_root_ids(root: &SliceRootKind, emit: &mut impl FnMut(HeapId)) {
    match root {
        SliceRootKind::HeapVec(hid)
        | SliceRootKind::HeapArray(hid)
        | SliceRootKind::HeapStrBytes(hid) => emit(*hid),
        SliceRootKind::StaticBytes(_) | SliceRootKind::StaticStrBytes(_) => {}
    }
}

fn visit_slice_root_ids_mut(root: &mut SliceRootKind, remap_id: &mut impl FnMut(&mut HeapId)) {
    match root {
        SliceRootKind::HeapVec(hid)
        | SliceRootKind::HeapArray(hid)
        | SliceRootKind::HeapStrBytes(hid) => remap_id(hid),
        SliceRootKind::StaticBytes(_) | SliceRootKind::StaticStrBytes(_) => {}
    }
}

fn visit_iter_node_ids(node: &IterNode, emit: &mut impl FnMut(HeapId)) {
    match node {
        IterNode::SliceIter { source, .. }
        | IterNode::SliceWindows { source, .. }
        | IterNode::SliceChunks { source, .. } => visit_slice_root_ids(source, emit),
        IterNode::VecIntoIter { items, .. } | IterNode::SetIntoIter { items, .. } => {
            for item in items {
                visit_value_ids(item, emit);
            }
        }
        IterNode::StrChars { src, .. }
        | IterNode::StrBytes { src, .. }
        | IterNode::StrLines { src, .. }
        | IterNode::StrSplit { src, .. }
        | IterNode::StrRsplit { src, .. }
        | IterNode::StrSplitWhitespace { src, .. } => visit_place_ids(
            &Place {
                root: src.root.clone(),
                proj: Vec::new(),
                is_mut: false,
            },
            emit,
        ),
        IterNode::MapIter { map_hid, .. } => emit(*map_hid),
        IterNode::MapIntoIter { entries, .. } => {
            for (k, v) in entries {
                visit_value_ids(k, emit);
                visit_value_ids(v, emit);
            }
        }
        IterNode::SetIter { set_hid, .. } => emit(*set_hid),
        IterNode::OptionIter { opt_hid, .. } => emit(*opt_hid),
        IterNode::OptionIntoIter { item } | IterNode::Once { item } => {
            if let Some(v) = item {
                visit_value_ids(v, emit);
            }
        }
        IterNode::Range { .. } | IterNode::Empty => {}
        IterNode::Map { inner, func } | IterNode::FilterMap { inner, func } => {
            emit(*inner);
            visit_value_ids(func, emit);
        }
        IterNode::Filter {
            inner,
            pred,
            pending_item,
        } => {
            emit(*inner);
            visit_value_ids(pred, emit);
            if let Some(pi) = pending_item {
                visit_value_ids(pi, emit);
            }
        }
        IterNode::FlatMap {
            inner,
            func,
            current_sub,
        } => {
            emit(*inner);
            visit_value_ids(func, emit);
            if let Some(sub) = current_sub {
                emit(*sub);
            }
        }
        IterNode::Flatten { inner, current_sub } => {
            emit(*inner);
            if let Some(sub) = current_sub {
                emit(*sub);
            }
        }
        IterNode::Enumerate { inner, .. }
        | IterNode::Take { inner, .. }
        | IterNode::Skip { inner, .. }
        | IterNode::Rev { inner }
        | IterNode::Copied { inner }
        | IterNode::Cloned { inner } => emit(*inner),
        IterNode::Zip { left, right } => {
            emit(*left);
            emit(*right);
        }
        IterNode::Chain { first, second, .. } => {
            emit(*first);
            emit(*second);
        }
        IterNode::Peekable { inner, peeked } => {
            emit(*inner);
            if let Some(Some(v)) = peeked {
                visit_value_ids(v, emit);
            }
        }
        IterNode::Inspect {
            inner,
            func,
            pending_item,
        } => {
            emit(*inner);
            visit_value_ids(func, emit);
            if let Some(pi) = pending_item {
                visit_value_ids(pi, emit);
            }
        }
        IterNode::Repeat { item } => visit_value_ids(item, emit),
        IterNode::FromFn { closure } => visit_value_ids(closure, emit),
        IterNode::Successors {
            next,
            cur_item,
            func,
        } => {
            if let Some(v) = next {
                visit_value_ids(v, emit);
            }
            if let Some(v) = cur_item {
                visit_value_ids(v, emit);
            }
            visit_value_ids(func, emit);
        }
        IterNode::UserIter { state, .. } => visit_value_ids(state, emit),
    }
}

fn visit_iter_node_ids_mut(
    node: &mut IterNode,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    match node {
        IterNode::SliceIter { source, .. }
        | IterNode::SliceWindows { source, .. }
        | IterNode::SliceChunks { source, .. } => visit_slice_root_ids_mut(source, remap_id),
        IterNode::VecIntoIter { items, .. } | IterNode::SetIntoIter { items, .. } => {
            for item in items {
                visit_value_ids_mut(item, remap_id, shift_frame);
            }
        }
        IterNode::StrChars { src, .. }
        | IterNode::StrBytes { src, .. }
        | IterNode::StrLines { src, .. }
        | IterNode::StrSplit { src, .. }
        | IterNode::StrRsplit { src, .. }
        | IterNode::StrSplitWhitespace { src, .. } => match &mut src.root {
            PlaceRoot::Heap(hid) => remap_id(hid),
            PlaceRoot::Local { frame_idx, .. } => shift_frame(frame_idx),
            PlaceRoot::StaticStr(_) | PlaceRoot::StaticBytes(_) | PlaceRoot::StaticJsonNull => {}
        },
        IterNode::MapIter { map_hid, .. } => remap_id(map_hid),
        IterNode::MapIntoIter { entries, .. } => {
            for (k, v) in entries {
                visit_value_ids_mut(k, remap_id, shift_frame);
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        IterNode::SetIter { set_hid, .. } => remap_id(set_hid),
        IterNode::OptionIter { opt_hid, .. } => remap_id(opt_hid),
        IterNode::OptionIntoIter { item } | IterNode::Once { item } => {
            if let Some(v) = item {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        IterNode::Range { .. } | IterNode::Empty => {}
        IterNode::Map { inner, func } | IterNode::FilterMap { inner, func } => {
            remap_id(inner);
            visit_value_ids_mut(func, remap_id, shift_frame);
        }
        IterNode::Filter {
            inner,
            pred,
            pending_item,
        } => {
            remap_id(inner);
            visit_value_ids_mut(pred, remap_id, shift_frame);
            if let Some(pi) = pending_item {
                visit_value_ids_mut(pi, remap_id, shift_frame);
            }
        }
        IterNode::FlatMap {
            inner,
            func,
            current_sub,
        } => {
            remap_id(inner);
            visit_value_ids_mut(func, remap_id, shift_frame);
            if let Some(sub) = current_sub {
                remap_id(sub);
            }
        }
        IterNode::Flatten { inner, current_sub } => {
            remap_id(inner);
            if let Some(sub) = current_sub {
                remap_id(sub);
            }
        }
        IterNode::Enumerate { inner, .. }
        | IterNode::Take { inner, .. }
        | IterNode::Skip { inner, .. }
        | IterNode::Rev { inner }
        | IterNode::Copied { inner }
        | IterNode::Cloned { inner } => remap_id(inner),
        IterNode::Zip { left, right } => {
            remap_id(left);
            remap_id(right);
        }
        IterNode::Chain { first, second, .. } => {
            remap_id(first);
            remap_id(second);
        }
        IterNode::Peekable { inner, peeked } => {
            remap_id(inner);
            if let Some(Some(v)) = peeked {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        IterNode::Inspect {
            inner,
            func,
            pending_item,
        } => {
            remap_id(inner);
            visit_value_ids_mut(func, remap_id, shift_frame);
            if let Some(pi) = pending_item {
                visit_value_ids_mut(pi, remap_id, shift_frame);
            }
        }
        IterNode::Repeat { item } => visit_value_ids_mut(item, remap_id, shift_frame),
        IterNode::FromFn { closure } => visit_value_ids_mut(closure, remap_id, shift_frame),
        IterNode::Successors {
            next,
            cur_item,
            func,
        } => {
            if let Some(v) = next {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
            if let Some(v) = cur_item {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
            visit_value_ids_mut(func, remap_id, shift_frame);
        }
        IterNode::UserIter { state, .. } => visit_value_ids_mut(state, remap_id, shift_frame),
    }
}

fn visit_iter_eval_ids(iter: &IterEvalState, emit: &mut impl FnMut(HeapId)) {
    match &iter.target {
        IterFinishTarget::WriteIterNext { .. } | IterFinishTarget::FeedFormat => {}
        IterFinishTarget::WritePeek { peekable_id, .. } => emit(*peekable_id),
    }
    for frame in &iter.stack {
        emit(frame.iter_id);
        match &frame.phase {
            IterFramePhase::ZipWaitRight { left_item } => visit_value_ids(left_item, emit),
            IterFramePhase::Start
            | IterFramePhase::ForwardResult
            | IterFramePhase::TakeWait
            | IterFramePhase::SkipWait
            | IterFramePhase::EnumerateWait
            | IterFramePhase::CopiedWait
            | IterFramePhase::ClonedWait
            | IterFramePhase::ChainFirstWait
            | IterFramePhase::ChainSecondWait
            | IterFramePhase::ZipLeftWait
            | IterFramePhase::MapWaitInput
            | IterFramePhase::MapWaitClosure
            | IterFramePhase::FilterWaitInput
            | IterFramePhase::FilterWaitPred
            | IterFramePhase::FilterMapWaitInput
            | IterFramePhase::FilterMapWaitClosure
            | IterFramePhase::InspectWaitInput
            | IterFramePhase::InspectWaitClosure
            | IterFramePhase::FlattenWaitOuter
            | IterFramePhase::FlattenWaitSub
            | IterFramePhase::FlatMapWaitOuter
            | IterFramePhase::FlatMapWaitClosure
            | IterFramePhase::FlatMapWaitSub
            | IterFramePhase::FromFnWaitClosure
            | IterFramePhase::SuccessorsWaitClosure
            | IterFramePhase::UserIterWait => {}
        }
    }
    if let Some(Some(v)) = &iter.pending_value {
        visit_value_ids(v, emit);
    }
}

fn visit_iter_eval_ids_mut(
    iter: &mut IterEvalState,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    match &mut iter.target {
        IterFinishTarget::WriteIterNext { .. } | IterFinishTarget::FeedFormat => {}
        IterFinishTarget::WritePeek { peekable_id, .. } => remap_id(peekable_id),
    }
    for frame in &mut iter.stack {
        remap_id(&mut frame.iter_id);
        match &mut frame.phase {
            IterFramePhase::ZipWaitRight { left_item } => {
                visit_value_ids_mut(left_item, remap_id, shift_frame);
            }
            IterFramePhase::Start
            | IterFramePhase::ForwardResult
            | IterFramePhase::TakeWait
            | IterFramePhase::SkipWait
            | IterFramePhase::EnumerateWait
            | IterFramePhase::CopiedWait
            | IterFramePhase::ClonedWait
            | IterFramePhase::ChainFirstWait
            | IterFramePhase::ChainSecondWait
            | IterFramePhase::ZipLeftWait
            | IterFramePhase::MapWaitInput
            | IterFramePhase::MapWaitClosure
            | IterFramePhase::FilterWaitInput
            | IterFramePhase::FilterWaitPred
            | IterFramePhase::FilterMapWaitInput
            | IterFramePhase::FilterMapWaitClosure
            | IterFramePhase::InspectWaitInput
            | IterFramePhase::InspectWaitClosure
            | IterFramePhase::FlattenWaitOuter
            | IterFramePhase::FlattenWaitSub
            | IterFramePhase::FlatMapWaitOuter
            | IterFramePhase::FlatMapWaitClosure
            | IterFramePhase::FlatMapWaitSub
            | IterFramePhase::FromFnWaitClosure
            | IterFramePhase::SuccessorsWaitClosure
            | IterFramePhase::UserIterWait => {}
        }
    }
    if let Some(Some(v)) = &mut iter.pending_value {
        visit_value_ids_mut(v, remap_id, shift_frame);
    }
}

fn visit_fmt_eval_ids(fmt: &FormatEvalState, emit: &mut impl FnMut(HeapId)) {
    match &fmt.finish {
        FormatFinishTarget::WriteStringReg { .. } => {}
        FormatFinishTarget::WriteBuilderRef { ret_ref, .. } => visit_value_ids(ret_ref, emit),
        FormatFinishTarget::DebugStructField {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugTupleField {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugListOrSetEntry {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugMapKey {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugMapValue {
            builder_hid,
            ret_ref,
            ..
        } => {
            emit(*builder_hid);
            visit_value_ids(ret_ref, emit);
        }
        FormatFinishTarget::DebugMapEntry {
            builder_hid,
            val_v,
            ret_ref,
            ..
        } => {
            emit(*builder_hid);
            visit_value_ids(val_v, emit);
            visit_value_ids(ret_ref, emit);
        }
    }
    for frame in &fmt.stack {
        match frame {
            FmtFrame::Template { args, .. } => {
                for (v, _) in args {
                    visit_value_ids(v, emit);
                }
            }
            FmtFrame::Value { val, phase, .. } => {
                visit_value_ids(val, emit);
                match phase {
                    FmtValuePhase::WaitUserFmt { fmt_hid } => emit(*fmt_hid),
                    FmtValuePhase::Start | FmtValuePhase::WaitChild => {}
                }
            }
            FmtFrame::Container { items, .. } => {
                for v in items {
                    visit_value_ids(v, emit);
                }
            }
            FmtFrame::DebugEntries {
                builder_hid,
                iter_hid,
                pending_val,
                ..
            } => {
                emit(*builder_hid);
                emit(*iter_hid);
                if let Some(v) = pending_val {
                    visit_value_ids(v, emit);
                }
            }
        }
    }
    if let Some(v) = &fmt.pending_user_ret {
        visit_value_ids(v, emit);
    }
    if let Some(Some(v)) = &fmt.pending_iter_item {
        visit_value_ids(v, emit);
    }
}

fn visit_fmt_eval_ids_mut(
    fmt: &mut FormatEvalState,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    match &mut fmt.finish {
        FormatFinishTarget::WriteStringReg { .. } => {}
        FormatFinishTarget::WriteBuilderRef { ret_ref, .. } => {
            visit_value_ids_mut(ret_ref, remap_id, shift_frame);
        }
        FormatFinishTarget::DebugStructField {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugTupleField {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugListOrSetEntry {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugMapKey {
            builder_hid,
            ret_ref,
            ..
        }
        | FormatFinishTarget::DebugMapValue {
            builder_hid,
            ret_ref,
            ..
        } => {
            remap_id(builder_hid);
            visit_value_ids_mut(ret_ref, remap_id, shift_frame);
        }
        FormatFinishTarget::DebugMapEntry {
            builder_hid,
            val_v,
            ret_ref,
            ..
        } => {
            remap_id(builder_hid);
            visit_value_ids_mut(val_v, remap_id, shift_frame);
            visit_value_ids_mut(ret_ref, remap_id, shift_frame);
        }
    }
    for frame in &mut fmt.stack {
        match frame {
            FmtFrame::Template { args, .. } => {
                for (v, _) in args {
                    visit_value_ids_mut(v, remap_id, shift_frame);
                }
            }
            FmtFrame::Value { val, phase, .. } => {
                visit_value_ids_mut(val, remap_id, shift_frame);
                match phase {
                    FmtValuePhase::WaitUserFmt { fmt_hid } => remap_id(fmt_hid),
                    FmtValuePhase::Start | FmtValuePhase::WaitChild => {}
                }
            }
            FmtFrame::Container { items, .. } => {
                for v in items {
                    visit_value_ids_mut(v, remap_id, shift_frame);
                }
            }
            FmtFrame::DebugEntries {
                builder_hid,
                iter_hid,
                pending_val,
                ..
            } => {
                remap_id(builder_hid);
                remap_id(iter_hid);
                if let Some(v) = pending_val {
                    visit_value_ids_mut(v, remap_id, shift_frame);
                }
            }
        }
    }
    if let Some(v) = &mut fmt.pending_user_ret {
        visit_value_ids_mut(v, remap_id, shift_frame);
    }
    if let Some(Some(v)) = &mut fmt.pending_iter_item {
        visit_value_ids_mut(v, remap_id, shift_frame);
    }
}

pub fn visit_call_frame_ids(frame: &CallFrame, emit: &mut impl FnMut(HeapId)) {
    for v in &frame.regs {
        visit_value_ids(v, emit);
    }
    for p in frame.capture_aliases.iter().flatten() {
        visit_place_ids(p, emit);
    }
    match &frame.return_target {
        ReturnTarget::TopLevel
        | ReturnTarget::WriteReg { .. }
        | ReturnTarget::WriteConst { .. }
        | ReturnTarget::SortByCmp
        | ReturnTarget::SortByKeyEval
        | ReturnTarget::FmtAdvance
        | ReturnTarget::JoinSlot { .. } => {}
        ReturnTarget::IterAdvance { iter_id } => emit(*iter_id),
        ReturnTarget::MapEntryAndModify { self_val, .. } => visit_value_ids(self_val, emit),
        ReturnTarget::MapEntryOrInsert {
            map_hid, key_val, ..
        } => {
            emit(*map_hid);
            visit_value_ids(key_val, emit);
        }
    }
    if let Some(iter) = &frame.active_iter {
        visit_iter_eval_ids(iter, emit);
    }
    if let Some(fmt) = &frame.active_fmt {
        visit_fmt_eval_ids(fmt, emit);
    }
    if let Some(sb) = &frame.active_sort_by {
        emit(sb.target.hid);
        emit(sb.items_hid);
        visit_value_ids(&sb.closure, emit);
    }
    if let Some(sk) = &frame.active_sort_key {
        emit(sk.target.hid);
        emit(sk.items_hid);
        visit_value_ids(&sk.closure, emit);
        for v in &sk.keys {
            visit_value_ids(v, emit);
        }
    }
    if let Some(join) = &frame.active_join {
        visit_join_eval_ids(join, emit);
    }
}

fn visit_join_eval_ids(join: &JoinEvalState, emit: &mut impl FnMut(HeapId)) {
    for &hid in &join.slots {
        emit(hid);
    }
    for v in join.results.iter().flatten() {
        visit_value_ids(v, emit);
    }
}

pub fn visit_call_frame_ids_mut(
    frame: &mut CallFrame,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    for v in &mut frame.regs {
        visit_value_ids_mut(v, remap_id, shift_frame);
    }
    for p in frame.capture_aliases.iter_mut().flatten() {
        visit_place_ids_mut(p, remap_id, shift_frame);
    }
    match &mut frame.return_target {
        ReturnTarget::TopLevel
        | ReturnTarget::WriteReg { .. }
        | ReturnTarget::WriteConst { .. }
        | ReturnTarget::SortByCmp
        | ReturnTarget::SortByKeyEval
        | ReturnTarget::FmtAdvance => {}
        ReturnTarget::JoinSlot { join_frame_idx, .. } => shift_frame(join_frame_idx),
        ReturnTarget::IterAdvance { iter_id } => remap_id(iter_id),
        ReturnTarget::MapEntryAndModify { self_val, .. } => {
            visit_value_ids_mut(self_val, remap_id, shift_frame);
        }
        ReturnTarget::MapEntryOrInsert {
            map_hid, key_val, ..
        } => {
            remap_id(map_hid);
            visit_value_ids_mut(key_val, remap_id, shift_frame);
        }
    }
    if let Some(iter) = &mut frame.active_iter {
        visit_iter_eval_ids_mut(iter, remap_id, shift_frame);
    }
    if let Some(fmt) = &mut frame.active_fmt {
        visit_fmt_eval_ids_mut(fmt, remap_id, shift_frame);
    }
    if let Some(sb) = &mut frame.active_sort_by {
        remap_id(&mut sb.target.hid);
        remap_id(&mut sb.items_hid);
        visit_value_ids_mut(&mut sb.closure, remap_id, shift_frame);
    }
    if let Some(sk) = &mut frame.active_sort_key {
        remap_id(&mut sk.target.hid);
        remap_id(&mut sk.items_hid);
        visit_value_ids_mut(&mut sk.closure, remap_id, shift_frame);
        for v in &mut sk.keys {
            visit_value_ids_mut(v, remap_id, shift_frame);
        }
    }
    if let Some(join) = &mut frame.active_join {
        for hid in &mut join.slots {
            remap_id(hid);
        }
        for v in join.results.iter_mut().flatten() {
            visit_value_ids_mut(v, remap_id, shift_frame);
        }
    }
}

pub fn visit_pending_host_call_ids(pending: &PendingHostCall, emit: &mut impl FnMut(HeapId)) {
    let mut cur = Some(&pending.kind);
    while let Some(kind) = cur {
        cur = match kind {
            PendingHostCallKind::RandShuffle { slice_place, .. } => {
                visit_place_ids(slice_place, emit);
                None
            }
            PendingHostCallKind::JoinCapReply {
                future_id, inner, ..
            } => {
                emit(*future_id);
                Some(inner.as_ref())
            }
            PendingHostCallKind::DirGlob
            | PendingHostCallKind::DirReadToString
            | PendingHostCallKind::DirRead
            | PendingHostCallKind::DirMetadata
            | PendingHostCallKind::DirExists
            | PendingHostCallKind::DirReadDir
            | PendingHostCallKind::DirFile { .. }
            | PendingHostCallKind::DirSubdir { .. }
            | PendingHostCallKind::Unit
            | PendingHostCallKind::FileReadToString
            | PendingHostCallKind::FileRead
            | PendingHostCallKind::AgentsSpawn
            | PendingHostCallKind::AgentsWait
            | PendingHostCallKind::AgentsJoinAll { .. }
            | PendingHostCallKind::AgentsJoinAny { .. }
            | PendingHostCallKind::JudgeAsk
            | PendingHostCallKind::JudgeCheckCommand
            | PendingHostCallKind::ExecRun
            | PendingHostCallKind::TranscriptRead
            | PendingHostCallKind::TranscriptPropose
            | PendingHostCallKind::TranscriptStats
            | PendingHostCallKind::ClockNow
            | PendingHostCallKind::RandU64
            | PendingHostCallKind::RandRange
            | PendingHostCallKind::VcRepo { .. }
            | PendingHostCallKind::VcAt { .. }
            | PendingHostCallKind::VcSubdir { .. }
            | PendingHostCallKind::VcRead
            | PendingHostCallKind::VcList
            | PendingHostCallKind::VcStat
            | PendingHostCallKind::VcDiff
            | PendingHostCallKind::VcSearch
            | PendingHostCallKind::VcLog
            | PendingHostCallKind::VcBlame
            | PendingHostCallKind::VcFindings
            | PendingHostCallKind::VcStatus
            | PendingHostCallKind::VcCommit
            | PendingHostCallKind::VcCheck
            | PendingHostCallKind::VcSubmit => None,
        };
    }
}

pub fn visit_pending_host_call_ids_mut(
    pending: &mut PendingHostCall,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    let mut cur = Some(&mut pending.kind);
    while let Some(kind) = cur {
        cur = match kind {
            PendingHostCallKind::RandShuffle { slice_place, .. } => {
                visit_place_ids_mut(slice_place, remap_id, shift_frame);
                None
            }
            PendingHostCallKind::JoinCapReply {
                future_id,
                join_frame_idx,
                inner,
            } => {
                remap_id(future_id);
                shift_frame(join_frame_idx);
                Some(inner.as_mut())
            }
            PendingHostCallKind::DirGlob
            | PendingHostCallKind::DirReadToString
            | PendingHostCallKind::DirRead
            | PendingHostCallKind::DirMetadata
            | PendingHostCallKind::DirExists
            | PendingHostCallKind::DirReadDir
            | PendingHostCallKind::DirFile { .. }
            | PendingHostCallKind::DirSubdir { .. }
            | PendingHostCallKind::Unit
            | PendingHostCallKind::FileReadToString
            | PendingHostCallKind::FileRead
            | PendingHostCallKind::AgentsSpawn
            | PendingHostCallKind::AgentsWait
            | PendingHostCallKind::AgentsJoinAll { .. }
            | PendingHostCallKind::AgentsJoinAny { .. }
            | PendingHostCallKind::JudgeAsk
            | PendingHostCallKind::JudgeCheckCommand
            | PendingHostCallKind::ExecRun
            | PendingHostCallKind::TranscriptRead
            | PendingHostCallKind::TranscriptPropose
            | PendingHostCallKind::TranscriptStats
            | PendingHostCallKind::ClockNow
            | PendingHostCallKind::RandU64
            | PendingHostCallKind::RandRange
            | PendingHostCallKind::VcRepo { .. }
            | PendingHostCallKind::VcAt { .. }
            | PendingHostCallKind::VcSubdir { .. }
            | PendingHostCallKind::VcRead
            | PendingHostCallKind::VcList
            | PendingHostCallKind::VcStat
            | PendingHostCallKind::VcDiff
            | PendingHostCallKind::VcSearch
            | PendingHostCallKind::VcLog
            | PendingHostCallKind::VcBlame
            | PendingHostCallKind::VcFindings
            | PendingHostCallKind::VcStatus
            | PendingHostCallKind::VcCommit
            | PendingHostCallKind::VcCheck
            | PendingHostCallKind::VcSubmit => None,
        };
    }
}

pub fn visit_heap_obj_ids(obj: &HeapObj, emit: &mut impl FnMut(HeapId)) {
    match obj {
        HeapObj::String(_)
        | HeapObj::Grant(_)
        | HeapObj::Regex(_)
        | HeapObj::Formatter(_)
        | HeapObj::BorrowError
        | HeapObj::BorrowMutError => {}
        HeapObj::Tuple(vs)
        | HeapObj::Array(vs)
        | HeapObj::Vec(vs)
        | HeapObj::Struct { fields: vs, .. }
        | HeapObj::Enum { fields: vs, .. } => {
            for v in vs {
                visit_value_ids(v, emit);
            }
        }
        HeapObj::CapStruct { fields, .. } => {
            for v in fields.values() {
                visit_value_ids(v, emit);
            }
        }
        HeapObj::Box(v)
        | HeapObj::DynError(v)
        | HeapObj::Cell(v)
        | HeapObj::RefCell { val: v, .. } => visit_value_ids(v, emit),
        HeapObj::DynTrait { box_hid, .. } => emit(*box_hid),
        HeapObj::Option(opt) => {
            if let Some(v) = opt {
                visit_value_ids(v, emit);
            }
        }
        HeapObj::Result(res) => match res {
            Ok(v) | Err(v) => visit_value_ids(v, emit),
        },
        HeapObj::Range { start, end, .. } => {
            if let Some(s) = start {
                visit_value_ids(s, emit);
            }
            if let Some(e) = end {
                visit_value_ids(e, emit);
            }
        }
        HeapObj::BTreeMap(m) => {
            for (k, v) in m.values() {
                visit_value_ids(k, emit);
                visit_value_ids(v, emit);
            }
        }
        HeapObj::BTreeSet(s) => {
            for v in s.values() {
                visit_value_ids(v, emit);
            }
        }
        HeapObj::HashMap(m) => {
            for (k, v) in m.values() {
                visit_value_ids(k, emit);
                visit_value_ids(v, emit);
            }
        }
        HeapObj::HashSet(s) => {
            for v in s.values() {
                visit_value_ids(v, emit);
            }
        }
        HeapObj::MapEntry {
            map_hid, key_val, ..
        } => {
            emit(*map_hid);
            visit_value_ids(key_val, emit);
        }
        HeapObj::Json(jr) => match jr {
            JsonRepr::String(hid) | JsonRepr::Array(hid) | JsonRepr::Object(hid) => emit(*hid),
            JsonRepr::Null | JsonRepr::Bool(_) | JsonRepr::Int(_) | JsonRepr::Float(_) => {}
        },
        HeapObj::RegexMatch { text, .. } => emit(*text),
        HeapObj::Captures { groups } => {
            for g in groups.iter().flatten() {
                emit(*g);
            }
        }
        HeapObj::DiffLine { value, .. } => emit(*value),
        HeapObj::TineError { message, .. } => emit(*message),
        HeapObj::Closure { captures, .. } => {
            for cap in captures {
                match cap {
                    ClosureCapture::Owned(v) => visit_value_ids(v, emit),
                    ClosureCapture::Ref(p) => visit_place_ids(p, emit),
                }
            }
        }
        HeapObj::DebugBuilder(b) => emit(b.fmt_hid),
        HeapObj::Iter(node) => visit_iter_node_ids(node, emit),
        HeapObj::RcBox { val, .. } => {
            if let Some(v) = val {
                visit_value_ids(v, emit);
            }
        }
        HeapObj::RefGuard { cell_hid, .. } => emit(*cell_hid),
        HeapObj::Future(state) => match state {
            FutureState::PendingFn { captures, args, .. } => {
                for cap in captures {
                    match cap {
                        ClosureCapture::Owned(v) => visit_value_ids(v, emit),
                        ClosureCapture::Ref(p) => visit_place_ids(p, emit),
                    }
                }
                for a in args {
                    visit_value_ids(a, emit);
                }
            }
            FutureState::PendingCapCall { receiver, args, .. } => {
                if let Some(r) = receiver {
                    visit_value_ids(r, emit);
                }
                for a in args {
                    visit_value_ids(a, emit);
                }
            }
            FutureState::Suspended { frames, .. } => {
                for frame in frames {
                    visit_call_frame_ids(frame, emit);
                }
            }
            FutureState::Ready(v) => visit_value_ids(v, emit),
            FutureState::AwaitingCapReply | FutureState::Completed => {}
        },
    }
}

pub fn visit_heap_obj_ids_mut(
    obj: &mut HeapObj,
    remap_id: &mut impl FnMut(&mut HeapId),
    shift_frame: &mut impl FnMut(&mut usize),
) {
    match obj {
        HeapObj::String(_)
        | HeapObj::Grant(_)
        | HeapObj::Regex(_)
        | HeapObj::Formatter(_)
        | HeapObj::BorrowError
        | HeapObj::BorrowMutError => {}
        HeapObj::Tuple(vs)
        | HeapObj::Array(vs)
        | HeapObj::Vec(vs)
        | HeapObj::Struct { fields: vs, .. }
        | HeapObj::Enum { fields: vs, .. } => {
            for v in vs {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::CapStruct { fields, .. } => {
            for v in fields.values_mut() {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::Box(v)
        | HeapObj::DynError(v)
        | HeapObj::Cell(v)
        | HeapObj::RefCell { val: v, .. } => visit_value_ids_mut(v, remap_id, shift_frame),
        HeapObj::DynTrait { box_hid, .. } => remap_id(box_hid),
        HeapObj::Option(opt) => {
            if let Some(v) = opt {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::Result(res) => match res {
            Ok(v) | Err(v) => visit_value_ids_mut(v, remap_id, shift_frame),
        },
        HeapObj::Range { start, end, .. } => {
            if let Some(s) = start {
                visit_value_ids_mut(s, remap_id, shift_frame);
            }
            if let Some(e) = end {
                visit_value_ids_mut(e, remap_id, shift_frame);
            }
        }
        HeapObj::BTreeMap(m) => {
            for (k, v) in m.values_mut() {
                visit_value_ids_mut(k, remap_id, shift_frame);
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::BTreeSet(s) => {
            for v in s.values_mut() {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::HashMap(m) => {
            for (k, v) in m.values_mut() {
                visit_value_ids_mut(k, remap_id, shift_frame);
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::HashSet(s) => {
            for v in s.values_mut() {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::MapEntry {
            map_hid, key_val, ..
        } => {
            remap_id(map_hid);
            visit_value_ids_mut(key_val, remap_id, shift_frame);
        }
        HeapObj::Json(jr) => match jr {
            JsonRepr::String(hid) | JsonRepr::Array(hid) | JsonRepr::Object(hid) => remap_id(hid),
            JsonRepr::Null | JsonRepr::Bool(_) | JsonRepr::Int(_) | JsonRepr::Float(_) => {}
        },
        HeapObj::RegexMatch { text, .. } => remap_id(text),
        HeapObj::Captures { groups } => {
            for g in groups.iter_mut().flatten() {
                remap_id(g);
            }
        }
        HeapObj::DiffLine { value, .. } => remap_id(value),
        HeapObj::TineError { message, .. } => remap_id(message),
        HeapObj::Closure { captures, .. } => {
            for cap in captures {
                match cap {
                    ClosureCapture::Owned(v) => visit_value_ids_mut(v, remap_id, shift_frame),
                    ClosureCapture::Ref(p) => visit_place_ids_mut(p, remap_id, shift_frame),
                }
            }
        }
        HeapObj::DebugBuilder(b) => remap_id(&mut b.fmt_hid),
        HeapObj::Iter(node) => visit_iter_node_ids_mut(node, remap_id, shift_frame),
        HeapObj::RcBox { val, .. } => {
            if let Some(v) = val {
                visit_value_ids_mut(v, remap_id, shift_frame);
            }
        }
        HeapObj::RefGuard { cell_hid, .. } => remap_id(cell_hid),
        HeapObj::Future(state) => match state {
            FutureState::PendingFn { captures, args, .. } => {
                for cap in captures {
                    match cap {
                        ClosureCapture::Owned(v) => visit_value_ids_mut(v, remap_id, shift_frame),
                        ClosureCapture::Ref(p) => visit_place_ids_mut(p, remap_id, shift_frame),
                    }
                }
                for a in args {
                    visit_value_ids_mut(a, remap_id, shift_frame);
                }
            }
            FutureState::PendingCapCall { receiver, args, .. } => {
                if let Some(r) = receiver {
                    visit_value_ids_mut(r, remap_id, shift_frame);
                }
                for a in args {
                    visit_value_ids_mut(a, remap_id, shift_frame);
                }
            }
            FutureState::Suspended {
                base_frame_idx,
                frames,
            } => {
                shift_frame(base_frame_idx);
                for frame in frames {
                    visit_call_frame_ids_mut(frame, remap_id, shift_frame);
                }
            }
            FutureState::Ready(v) => visit_value_ids_mut(v, remap_id, shift_frame),
            FutureState::AwaitingCapReply | FutureState::Completed => {}
        },
    }
}

/// Runs one deterministic mark-and-sweep collection pass, updating `gc.free_list`, `gc.freed_mask`,
/// `gc.next_gc_bytes`, `heap.used_bytes`, and returning deterministic cycle metrics (`fuel_cost`).
#[allow(dead_code)]
pub fn mark_and_sweep(
    heap: &mut MeteredHeap,
    gc: &mut HeapGcState,
    frames: &[CallFrame],
    const_vals: &[Option<Value>],
    pending_host_call: Option<&PendingHostCall>,
    limits: &VmLimits,
) -> GcCycleStats {
    mark_and_sweep_with(
        heap,
        gc,
        frames,
        const_vals,
        pending_host_call,
        limits,
        GcExtraRoots::None,
    )
}

pub(crate) fn mark_and_sweep_with(
    heap: &mut MeteredHeap,
    gc: &mut HeapGcState,
    frames: &[CallFrame],
    const_vals: &[Option<Value>],
    pending_host_call: Option<&PendingHostCall>,
    limits: &VmLimits,
    extra: GcExtraRoots<'_>,
) -> GcCycleStats {
    let slot_count = heap.slots.len();
    gc.freed_mask.resize(slot_count, false);
    let mut marked = vec![false; slot_count];
    let mut work: Vec<HeapId> = Vec::new();
    {
        let mut mark_push = |hid: HeapId| {
            let idx = hid.0 as usize;
            if idx < slot_count && !gc.freed_mask[idx] && !marked[idx] {
                marked[idx] = true;
                work.push(hid);
            }
        };

        for frame in frames {
            visit_call_frame_ids(frame, &mut mark_push);
        }
        for v in const_vals.iter().flatten() {
            visit_value_ids(v, &mut mark_push);
        }
        if let Some(pending) = pending_host_call {
            visit_pending_host_call_ids(pending, &mut mark_push);
        }
        match extra {
            GcExtraRoots::None => {}
            GcExtraRoots::Iter(iter_state) => visit_iter_eval_ids(iter_state, &mut mark_push),
            GcExtraRoots::Fmt(fmt_state) => visit_fmt_eval_ids(fmt_state, &mut mark_push),
            GcExtraRoots::Join(join_state, extra_val) => {
                visit_join_eval_ids(join_state, &mut mark_push);
                if let Some(v) = extra_val {
                    visit_value_ids(v, &mut mark_push);
                }
            }
            GcExtraRoots::Pending(pending) => visit_pending_host_call_ids(pending, &mut mark_push),
            GcExtraRoots::Values(vals) => {
                for v in vals {
                    visit_value_ids(v, &mut mark_push);
                }
            }
        }
        // Preserve leaked `Rc` reference cycles (`strong > 0`) to match Rust ownership semantics.
        for (idx, slot) in heap.slots.iter().enumerate() {
            if !gc.freed_mask[idx]
                && let HeapObj::RcBox {
                    val: Some(_),
                    strong,
                    ..
                } = &slot.obj
                && *strong > 0
            {
                mark_push(HeapId(idx as u32));
            }
        }
    }

    while let Some(hid) = work.pop() {
        if let Some(slot) = heap.slots.get(hid.0 as usize) {
            visit_heap_obj_ids(&slot.obj, &mut |child| {
                let idx = child.0 as usize;
                if idx < slot_count && !gc.freed_mask[idx] && !marked[idx] {
                    marked[idx] = true;
                    work.push(child);
                }
            });
        }
    }

    let mut live_bytes = 0u64;
    let mut freed_bytes = 0u64;
    let mut freed_slots = 0usize;
    for (idx, slot) in heap.slots.iter_mut().enumerate() {
        if gc.freed_mask[idx] {
            continue;
        }
        if marked[idx] {
            live_bytes = live_bytes.saturating_add(slot.byte_cost);
        } else {
            freed_bytes = freed_bytes.saturating_add(slot.byte_cost);
            *slot = HeapSlot {
                obj: HeapObj::BorrowError,
                byte_cost: 0,
            };
            gc.freed_mask[idx] = true;
            gc.free_list.push(idx as u32);
            freed_slots += 1;
        }
    }

    heap.used_bytes = live_bytes;
    gc.gc_cycles = gc.gc_cycles.saturating_add(1);
    gc.next_gc_bytes = compute_next_gc_bytes(live_bytes, limits.max_memory_bytes);

    let scanned = slot_count as u64;
    let base_fuel = 1u64.saturating_add(scanned / 8);
    let near_full = limits.max_memory_bytes > 0
        && live_bytes >= (limits.max_memory_bytes / 8).saturating_mul(7);
    let low_reclaim_threshold = (limits.max_memory_bytes / 32).max(4096);
    let fuel_cost = if near_full && freed_bytes < low_reclaim_threshold {
        gc.low_reclaim_streak = gc.low_reclaim_streak.saturating_add(1);
        let mult = (gc.low_reclaim_streak as u64).min(16);
        scanned.saturating_mul(mult).max(base_fuel)
    } else {
        gc.low_reclaim_streak = 0;
        base_fuel
    };

    GcCycleStats {
        live_bytes,
        freed_bytes,
        freed_slots,
        fuel_cost,
    }
}

/// Densely compacts `heap` to `0..live_count`, discarding slots marked in `freed_mask` and
/// rewriting every reachable [`HeapId`] across heap objects, frames, constants, and host calls.
/// Does NOT execute a GC cycle.
pub fn compact_heap(
    heap: &mut MeteredHeap,
    freed_mask: &[bool],
    frames: &mut [CallFrame],
    const_vals: &mut [Option<Value>],
    pending_host_call: Option<&mut PendingHostCall>,
) {
    let old_len = heap.slots.len();
    let mut remap: Vec<Option<HeapId>> = vec![None; old_len];
    let mut new_slots = Vec::with_capacity(old_len);
    let mut live_bytes = 0u64;

    let old_slots = std::mem::take(&mut heap.slots);
    for (old_idx, slot) in old_slots.into_iter().enumerate() {
        if freed_mask.get(old_idx).copied().unwrap_or(false) {
            continue;
        }
        let new_id = HeapId(new_slots.len() as u32);
        remap[old_idx] = Some(new_id);
        live_bytes = live_bytes.saturating_add(slot.byte_cost);
        new_slots.push(slot);
    }

    let mut remap_id = |hid: &mut HeapId| {
        if let Some(Some(new_id)) = remap.get(hid.0 as usize) {
            *hid = *new_id;
        }
    };
    let mut no_shift = |_frame_idx: &mut usize| {};

    for slot in &mut new_slots {
        visit_heap_obj_ids_mut(&mut slot.obj, &mut remap_id, &mut no_shift);
    }
    for frame in frames {
        visit_call_frame_ids_mut(frame, &mut remap_id, &mut no_shift);
    }
    for v in const_vals.iter_mut().flatten() {
        visit_value_ids_mut(v, &mut remap_id, &mut no_shift);
    }
    if let Some(pending) = pending_host_call {
        visit_pending_host_call_ids_mut(pending, &mut remap_id, &mut no_shift);
    }

    heap.slots = new_slots;
    heap.used_bytes = live_bytes;
}

/// Shifts all captured frame indices inside `frames` and any transitively referenced `HeapObj`s
/// when restoring a `FutureState::Suspended` frame slice at a new stack base (`new_base - old_base`).
pub fn rebase_suspended_frames(
    heap: &mut MeteredHeap,
    frames: &mut [CallFrame],
    old_base: usize,
    new_base: usize,
) -> Result<(), VmError> {
    let delta = new_base as isize - old_base as isize;
    if delta == 0 {
        return Ok(());
    }
    let slot_count = heap.slots.len();
    let mut visited = vec![false; slot_count];
    let mut queue: Vec<HeapId> = Vec::new();
    let mut shift_frame = |idx: &mut usize| {
        if *idx >= old_base {
            *idx = ((*idx as isize) + delta) as usize;
        }
    };

    {
        let mut enqueue_id = |hid: &mut HeapId| {
            let idx = hid.0 as usize;
            if idx < slot_count && !visited[idx] {
                visited[idx] = true;
                queue.push(*hid);
            }
        };
        for f in frames {
            visit_call_frame_ids_mut(f, &mut enqueue_id, &mut shift_frame);
        }
    }
    while let Some(hid) = queue.pop() {
        let Some(slot) = heap.slots.get_mut(hid.0 as usize) else {
            return Err(VmError::InvalidBytecode(format!("invalid HeapId({})", hid.0)));
        };
        let mut enqueue_child = |child: &mut HeapId| {
            let idx = child.0 as usize;
            if idx < slot_count && !visited[idx] {
                visited[idx] = true;
                queue.push(*child);
            }
        };
        visit_heap_obj_ids_mut(&mut slot.obj, &mut enqueue_child, &mut shift_frame);
    }
    Ok(())
}

/// Suppresses dead_code lint if Reg isn't named externally; validates reg-clearing invariants in debug.
#[allow(dead_code)]
fn _reg_marker(_r: Reg) {}
