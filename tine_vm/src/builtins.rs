use std::cmp::Ordering;
use std::collections::BTreeMap;

use tine_bc::{BcModule, FnIdx};
use tine_check::hir::{CapTyKind, CheckedTy, FormatMode, FormatSpec, IterKind};
use tine_std::collections::HashMap as DetHashMap;
use tine_std::error::TineError;
use tine_std::json::Value as JsonValue;

use crate::caps::{CapEntry, CapTable};
use crate::error::{LimitKind, VmError, VmPanic};
use crate::json_conv::{json_repr_to_std, std_json_to_heap_gc as std_json_to_heap, value_to_key};
use crate::format_and_traits::{
    FormatFinishTarget, LocalReader, LocalWriter, MutSliceTarget, ResolvedSlice, ResolvedStr,
    alloc_result_err_gc as alloc_result_err, alloc_result_ok_gc as alloc_result_ok,
    alloc_tine_error_gc as alloc_tine_error, borrow_resolved_str, format_debug,
    format_debug_pretty, format_display, format_pad_str, read_place_value, read_slice_elems,
    read_str, render_debug_builder, resolve_mut_heap_id, resolve_mut_slice, resolve_slice,
    resolve_str, tine_json_decode_gc as tine_json_decode,
    tine_json_decode_std_gc as tine_json_decode_std, tine_json_encode_gc as tine_json_encode,
    val_cmp, val_eq, val_partial_cmp, value_needs_vm_format, write_place_value,
};
use crate::heap::{
    BASE_OBJ_BYTES, CompiledRegex, DebugBuilderKind, DebugBuilderState, GcHeapMut, GrantVal,
    HeapObj, JsonRepr, MAP_ENTRY_BYTES, MeteredHeap, SLOT_BYTES,
};
use crate::iter::{
    IterNode, MapIntoKind, MapIterKind, SliceRootKind, StrPat, StrSliceRef,
};
use crate::value::{DiffTagVal, HeapId, OrderingVal, Place, PlaceRoot, Projection, Value, ValueKey};

/// Continuation returned by [`eval_method`] when a higher-order method requires guest closure calls.
#[derive(Debug, Clone)]
pub enum MethodAction {
    Done {
        val: Value,
        fuel: u64,
    },
    CallClosureThenReturnSelf {
        closure_val: Value,
        args: Vec<Value>,
        self_val: Value,
        fuel: u64,
    },
    CallClosureMapEntryInsert {
        closure_val: Value,
        args: Vec<Value>,
        map_hid: HeapId,
        key_val: Value,
        key: ValueKey,
        is_btree: bool,
        fuel: u64,
    },
    StartSortBy {
        target: MutSliceTarget,
        closure: Value,
        fuel: u64,
    },
    StartSortByKey {
        target: MutSliceTarget,
        closure: Value,
        fuel: u64,
    },
    StartFormatSingle {
        finish: FormatFinishTarget,
        val: Value,
        spec: FormatSpec,
        fuel: u64,
    },
    StartDebugEntries {
        builder_hid: HeapId,
        iter_hid: HeapId,
        is_map: bool,
        alternate: bool,
        ret_ref: Value,
        fuel: u64,
    },
    CallUserFn {
        fn_idx: FnIdx,
        args: Vec<Value>,
        fuel: u64,
    },
}

fn vm_panic(msg: impl Into<String>) -> VmError {
    VmError::Panic(VmPanic {
        message: msg.into(),
        fn_idx: None,
        pc: None,
    })
}

fn as_usize_arg(val: &Value, what: &str) -> Result<usize, VmError> {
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

fn peel_ref_or_box(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<Value, VmError> {
    let mut cur = val.clone();
    for _ in 0..16 {
        match &cur {
            Value::Ref(p) => {
                if p.proj.iter().any(|pr| {
                    matches!(pr, Projection::SliceRange { .. } | Projection::AsBytes)
                }) || matches!(
                    p.root,
                    PlaceRoot::StaticStr(_)
                        | PlaceRoot::StaticBytes(_)
                        | PlaceRoot::StaticJsonNull
                ) {
                    return Ok(cur);
                }
                let next = read_place_value(module, heap, locals, p)?;
                if next == cur {
                    return Ok(cur);
                }
                cur = next;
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

/// Converts a key argument (which may be a `&K` / `&str` reference or owned value) into [`ValueKey`].
pub fn lookup_value_to_key(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<ValueKey, VmError> {
    if let Ok(s) = read_str(module, heap, locals, val) {
        return Ok(ValueKey::String(s.to_string()));
    }
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    if let Ok(s) = read_str(module, heap, locals, &peeled) {
        return Ok(ValueKey::String(s.to_string()));
    }
    value_to_key(heap, &peeled)
}

fn read_str_pattern(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<StrPat, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    if let Value::Char(c) = peeled {
        return Ok(StrPat::Char(c));
    }
    let s = read_str(module, heap, locals, val)?;
    Ok(StrPat::Str(s.to_string()))
}

fn make_str_subslice_ref(rs: &ResolvedStr, rel_start: usize, rel_end: usize) -> Value {
    Value::Ref(Place {
        root: rs.root.clone(),
        proj: vec![Projection::SliceRange {
            start: rs.start + rel_start,
            end: rs.start + rel_end,
        }],
        is_mut: false,
    })
}

fn make_str_slice_from_resolved(rs: &ResolvedStr) -> StrSliceRef {
    StrSliceRef {
        root: rs.root.clone(),
        base_start: rs.start,
        base_end: rs.end,
    }
}

fn est_str_len(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: Option<&Value>,
) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    resolve_str(module, heap, locals, v)
        .map(|rs| rs.end.saturating_sub(rs.start) as u64)
        .unwrap_or(0)
}

fn est_slice_len(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: Option<&Value>,
) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    resolve_slice(module, heap, locals, v)
        .map(|rs| rs.len() as u64)
        .unwrap_or(0)
}

fn est_set_len(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: Option<&Value>,
) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    let Ok(peeled) = peel_ref_or_box(module, heap, locals, v) else {
        return 0;
    };
    let Value::Heap(hid) = peeled else {
        return 0;
    };
    match heap.get(hid) {
        Ok(HeapObj::BTreeSet(s)) => s.len() as u64,
        Ok(HeapObj::HashSet(s)) => s.len() as u64,
        _ => 0,
    }
}

fn est_val_work(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: Option<&Value>,
    max_steps: usize,
) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    let root = peel_ref_or_box(module, heap, locals, v).unwrap_or_else(|_| v.clone());
    let mut work = 0u64;
    let mut stack = vec![root];
    let mut steps = 0usize;
    while let Some(cur) = stack.pop() {
        steps += 1;
        if steps > max_steps {
            break;
        }
        match cur {
            Value::Heap(hid) => match heap.get(hid) {
                Ok(HeapObj::String(s)) => {
                    work = work.saturating_add((s.len() as u64).saturating_add(1));
                }
                Ok(HeapObj::Vec(v))
                | Ok(HeapObj::Array(v))
                | Ok(HeapObj::Tuple(v))
                | Ok(HeapObj::Struct { fields: v, .. })
                | Ok(HeapObj::Enum { fields: v, .. }) => {
                    work = work.saturating_add((v.len() as u64).saturating_mul(2).saturating_add(1));
                    for e in v {
                        if stack.len() >= max_steps {
                            break;
                        }
                        if matches!(e, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(e.clone());
                        }
                    }
                }
                Ok(HeapObj::BTreeMap(m)) => {
                    work = work.saturating_add((m.len() as u64).saturating_mul(4).saturating_add(1));
                    for (k, v) in m.values() {
                        if stack.len() >= max_steps {
                            break;
                        }
                        if matches!(k, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(k.clone());
                        }
                        if matches!(v, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(v.clone());
                        }
                    }
                }
                Ok(HeapObj::HashMap(m)) => {
                    work = work.saturating_add((m.len() as u64).saturating_mul(4).saturating_add(1));
                    for (k, v) in m.values() {
                        if stack.len() >= max_steps {
                            break;
                        }
                        if matches!(k, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(k.clone());
                        }
                        if matches!(v, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(v.clone());
                        }
                    }
                }
                Ok(HeapObj::BTreeSet(s)) => {
                    work = work.saturating_add((s.len() as u64).saturating_mul(2).saturating_add(1));
                    for elem in s.values() {
                        if stack.len() >= max_steps {
                            break;
                        }
                        if matches!(elem, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(elem.clone());
                        }
                    }
                }
                Ok(HeapObj::HashSet(s)) => {
                    work = work.saturating_add((s.len() as u64).saturating_mul(2).saturating_add(1));
                    for elem in s.values() {
                        if stack.len() >= max_steps {
                            break;
                        }
                        if matches!(elem, Value::Heap(_) | Value::Rc(_)) {
                            stack.push(elem.clone());
                        }
                    }
                }
                Ok(HeapObj::Json(jr)) => {
                    work = work.saturating_add(1);
                    match jr {
                        JsonRepr::String(h) | JsonRepr::Array(h) | JsonRepr::Object(h) => {
                            stack.push(Value::Heap(*h));
                        }
                        _ => {}
                    }
                }
                Ok(HeapObj::Box(inner))
                | Ok(HeapObj::Option(Some(inner)))
                | Ok(HeapObj::Result(Ok(inner) | Err(inner)))
                | Ok(HeapObj::Cell(inner))
                | Ok(HeapObj::RefCell { val: inner, .. }) => {
                    work = work.saturating_add(1);
                    if matches!(inner, Value::Heap(_) | Value::Rc(_)) {
                        stack.push(inner.clone());
                    }
                }
                _ => work = work.saturating_add(1),
            },
            Value::Rc(hid) => {
                if let Ok(HeapObj::RcBox { val: Some(inner), .. }) = heap.get(hid) {
                    work = work.saturating_add(1);
                    if matches!(inner, Value::Heap(_) | Value::Rc(_)) {
                        stack.push(inner.clone());
                    }
                }
            }
            _ => work = work.saturating_add(1),
        }
    }
    work
}

fn est_csv_work(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: Option<&Value>,
) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    let Ok(rs) = resolve_slice(module, heap, locals, v) else {
        return 0;
    };
    let row_count = rs.len() as u64;
    let Ok(row_vals) = read_slice_elems(module, heap, &rs) else {
        return row_count;
    };
    let mut total_bytes = 0u64;
    let mut visited_cells = 0usize;
    for rv in row_vals.iter().take(4096) {
        if let Ok(row_rs) = resolve_slice(module, heap, locals, rv)
            && let Ok(cell_vals) = read_slice_elems(module, heap, &row_rs)
        {
            for cv in &cell_vals {
                visited_cells += 1;
                total_bytes = total_bytes.saturating_add(est_str_len(module, heap, locals, Some(cv)));
                if visited_cells >= 16384 {
                    return total_bytes.max(row_count);
                }
            }
        }
    }
    total_bytes.max(row_count)
}

/// Estimates deterministic pre-execution fuel for an `Op::CallBuiltin` based on input sizes.
pub fn estimate_builtin_fuel(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    path: &str,
    args: &[Value],
) -> u64 {
    match path {
        "String::from" => 3 + est_str_len(module, heap, locals, args.first()) / 16,
        "Regex::new" => 10 + est_str_len(module, heap, locals, args.first()).saturating_mul(2),
        "Task::new" => 4 + est_str_len(module, heap, locals, args.first()) / 16,
        "Clone::clone" => 5 + est_val_work(module, heap, locals, args.first(), 4096) / 16,
        "From::from" => {
            let sl = est_str_len(module, heap, locals, args.first());
            if sl > 0 { 1 + sl / 16 } else { 1 }
        }
        "Default::default" => 4,
        "tine_std::json::parse" => 5 + est_str_len(module, heap, locals, args.first()) / 4,
        "tine_std::json::from_json_str" => 8 + est_str_len(module, heap, locals, args.first()) / 4,
        "tine_std::json::to_string" | "tine_std::json::to_string_pretty" => {
            4 + est_val_work(module, heap, locals, args.first(), 4096) / 16
        }
        "tine_std::json::to_json" => {
            8 + est_val_work(module, heap, locals, args.first(), 4096) / 16
        }
        "tine_std::json::from_json" => {
            6 + est_val_work(module, heap, locals, args.first(), 4096) / 16
        }
        "tine_std::json::to_json_string" => {
            8 + est_val_work(module, heap, locals, args.first(), 4096) / 16
        }
        "Report::from_json_value" => {
            4 + est_val_work(module, heap, locals, args.first(), 4096) / 16
        }
        "JudgeQuestion::noul" | "JudgeQuestion::score" | "TranscriptTurn::new" => {
            5 + est_str_len(module, heap, locals, args.first())
                .saturating_add(est_str_len(module, heap, locals, args.get(1)))
                / 16
        }
        "JudgeQuestion::choice" => {
            7 + est_str_len(module, heap, locals, args.first())
                .saturating_add(est_str_len(module, heap, locals, args.get(1)))
                / 16
        }
        "ExecOpts::new" | "ExecOpts::default" => 4,
        "tine_std::diff::diff_lines"
        | "tine_std::diff::unified_diff"
        | "tine_std::diff::unified_diff_file"
        | "tine_std::diff::unified_diff_bytes"
        | "tine_std::diff::apply_patch" => {
            let a = est_val_work(module, heap, locals, args.first(), 4096);
            let b = est_val_work(module, heap, locals, args.get(1), 4096);
            let c = est_str_len(module, heap, locals, args.get(2));
            10 + a.saturating_add(b).saturating_add(c) / 4
        }
        "tine_std::path::normalize" => 3 + est_str_len(module, heap, locals, args.first()) / 16,
        "tine_std::path::join" => {
            let a = est_str_len(module, heap, locals, args.first());
            let b = est_str_len(module, heap, locals, args.get(1));
            3 + a.saturating_add(b) / 16
        }
        "tine_std::path::parent_dir" => 2 + est_str_len(module, heap, locals, args.first()) / 32,
        "tine_std::path::glob_match" => {
            let a = est_str_len(module, heap, locals, args.first());
            let b = est_str_len(module, heap, locals, args.get(1));
            5 + a.saturating_add(b) / 4
        }
        "tine_std::csv::parse" | "tine_std::csv::parse_with_headers" => {
            5 + est_str_len(module, heap, locals, args.first()) / 4
        }
        "tine_std::csv::to_csv" => 5 + est_csv_work(module, heap, locals, args.first()) / 4,
        "tine_std::hash::sha256" => 10 + est_slice_len(module, heap, locals, args.first()) / 8,
        "tine_std::hash::sha256_str" => 10 + est_str_len(module, heap, locals, args.first()) / 8,
        "tine_std::hash::blake3" => 8 + est_slice_len(module, heap, locals, args.first()) / 8,
        "tine_std::hash::blake3_str" => 8 + est_str_len(module, heap, locals, args.first()) / 8,
        _ => 0,
    }
}

/// Estimates deterministic pre-execution fuel for an `Op::CallMethod` based on receiver and arg sizes.
pub fn estimate_method_fuel(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    owner: &str,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> u64 {
    match (owner, method) {
        ("ToString", "to_string") => {
            let sl = est_str_len(module, heap, locals, Some(receiver));
            if sl > 0 {
                4 + sl / 16
            } else {
                4 + est_val_work(module, heap, locals, Some(receiver), 4096) / 16
            }
        }
        ("Formatter", "write_str") => 2 + est_str_len(module, heap, locals, args.first()) / 16,
        ("Formatter", "write_char") => 2,
        ("Formatter", "pad") => {
            let s_len = est_str_len(module, heap, locals, args.first());
            let min_w = match peel_ref_or_box(module, heap, locals, receiver) {
                Ok(Value::Heap(hid)) => match heap.get(hid) {
                    Ok(HeapObj::Formatter(st)) => st.width.unwrap_or(0) as u64,
                    _ => 0,
                },
                _ => 0,
            };
            3 + s_len.max(min_w) / 16
        }
        (
            "Formatter",
            "debug_struct" | "debug_tuple" | "debug_list" | "debug_set" | "debug_map",
        ) => 3,
        (
            "DebugStruct" | "DebugTuple" | "DebugList" | "DebugSet" | "DebugMap",
            "field" | "entry" | "key" | "value",
        ) => {
            let a0 = est_val_work(module, heap, locals, args.first(), 4096);
            let a1 = est_val_work(module, heap, locals, args.get(1), 4096);
            4 + a0.saturating_add(a1) / 16
        }
        ("DebugList" | "DebugSet" | "DebugMap", "entries") => 4,
        (
            "DebugStruct" | "DebugTuple" | "DebugList" | "DebugSet" | "DebugMap",
            "finish" | "finish_non_exhaustive",
        ) => {
            let extra = match peel_ref_or_box(module, heap, locals, receiver) {
                Ok(Value::Heap(hid)) => match heap.get(hid) {
                    Ok(HeapObj::DebugBuilder(st)) => {
                        let sum: usize = st.entries.iter().map(|(k, v)| k.as_deref().map_or(0, str::len) + v.len() + 8).sum();
                        ((st.name.len() + sum) as u64) / 16 + 4
                    }
                    _ => 4,
                },
                _ => 4,
            };
            4 + extra
        }
        ("Ord", "cmp") | ("PartialOrd", "partial_cmp") => 4,
        ("Vec", "push" | "pop" | "clear" | "truncate" | "retain" | "as_slice" | "as_mut_slice")
        | ("String", "push" | "pop" | "clear" | "truncate")
        | ("Option", "take" | "replace")
        | ("BTreeMap" | "HashMap", "clear" | "entry")
        | ("BTreeSet" | "HashSet", "clear")
        | ("Weak", "clone" | "upgrade")
        | ("Rc", "clone")
        | ("RefCell", "borrow" | "borrow_mut" | "try_borrow" | "try_borrow_mut" | "replace")
        | ("Cell", "set" | "replace" | "swap" | "take") => 3,
        ("Vec", "swap_remove") => 2,
        ("BTreeMap" | "HashMap", "insert" | "remove")
        | ("BTreeSet" | "HashSet", "insert" | "remove")
        | ("MapEntry", "or_insert" | "or_insert_with" | "and_modify" | "or_default") => 3,
        ("String" | "str", "push_str") => 2 + est_str_len(module, heap, locals, args.first()) / 16,
        ("String", "into_bytes") => 3 + est_str_len(module, heap, locals, Some(receiver)) / 16,
        (
            "String" | "str",
            "to_owned" | "to_lowercase" | "to_uppercase" | "to_ascii_lowercase"
            | "to_ascii_uppercase" | "split_once" | "rsplit_once" | "trim_matches"
            | "trim_start_matches" | "trim_end_matches" | "find" | "rfind",
        ) => 2 + est_str_len(module, heap, locals, Some(receiver)) / 16,
        ("String" | "str", "trim" | "trim_start" | "trim_end" | "strip_prefix" | "strip_suffix") => {
            2 + est_str_len(module, heap, locals, Some(receiver)) / 32
        }
        ("String" | "str", "starts_with" | "ends_with" | "contains") => {
            1 + est_str_len(module, heap, locals, Some(receiver)) / 32
        }
        ("String" | "str", "replace" | "replacen") => {
            3 + est_str_len(module, heap, locals, Some(receiver)) / 8
        }
        ("String" | "str", "repeat") => {
            let s_len = est_str_len(module, heap, locals, Some(receiver));
            let n = args
                .first()
                .and_then(|v| as_usize_arg(v, "repeat").ok())
                .unwrap_or(0) as u64;
            2 + s_len.saturating_mul(n) / 16
        }
        ("String" | "str", "parse") => 3 + est_str_len(module, heap, locals, Some(receiver)) / 16,
        ("Vec" | "Slice", "insert" | "remove") => {
            let len = est_slice_len(module, heap, locals, Some(receiver));
            let idx = args
                .first()
                .and_then(|v| as_usize_arg(v, method).ok())
                .unwrap_or(0) as u64;
            2 + len.saturating_sub(idx) / 8
        }
        ("Vec" | "Slice", "dedup") => 2 + est_slice_len(module, heap, locals, Some(receiver)) / 4,
        ("Vec" | "Slice", "append") => 2 + est_slice_len(module, heap, locals, args.first()) / 8,
        ("Vec" | "Slice", "resize") => {
            let old_len = est_slice_len(module, heap, locals, Some(receiver));
            let new_len = args
                .first()
                .and_then(|v| as_usize_arg(v, "resize").ok())
                .unwrap_or(0) as u64;
            if new_len > old_len {
                2 + (new_len - old_len) / 4
            } else {
                2
            }
        }
        ("Vec" | "Slice", "contains" | "to_vec" | "to_owned") => {
            2 + est_slice_len(module, heap, locals, Some(receiver)) / 8
        }
        ("Vec" | "Slice", "starts_with" | "ends_with") => {
            2 + est_slice_len(module, heap, locals, args.first()) / 8
        }
        ("Vec" | "Slice", "join") => 2 + est_slice_len(module, heap, locals, Some(receiver)) / 16,
        ("Vec" | "Slice", "sort" | "sort_unstable") => {
            let n = est_slice_len(module, heap, locals, Some(receiver));
            if n <= 1 {
                2
            } else {
                2 + n.saturating_mul(n.ilog2() as u64 + 1) / 2
            }
        }
        (
            "Vec" | "Slice",
            "sort_by" | "sort_by_key" | "sort_unstable_by" | "sort_unstable_by_key",
        ) => {
            let n = est_slice_len(module, heap, locals, Some(receiver));
            4 + n / 8
        }
        ("Vec" | "Slice", "reverse") => 2 + est_slice_len(module, heap, locals, Some(receiver)) / 16,
        (
            "Regex",
            "is_match" | "find" | "find_all" | "captures" | "captures_all" | "replace"
            | "replace_all" | "split",
        ) => 5 + est_str_len(module, heap, locals, args.first()) / 8,
        ("BTreeSet" | "HashSet", "union" | "symmetric_difference") => {
            let a = est_set_len(module, heap, locals, Some(receiver));
            let b = est_set_len(module, heap, locals, args.first());
            3 + a.saturating_add(b) / 4
        }
        ("BTreeSet" | "HashSet", "intersection") => {
            let a = est_set_len(module, heap, locals, Some(receiver));
            let b = est_set_len(module, heap, locals, args.first());
            3 + a.min(b) / 4
        }
        ("BTreeSet" | "HashSet", "difference") => {
            let a = est_set_len(module, heap, locals, Some(receiver));
            3 + a / 4
        }
        _ => 0,
    }
}

/// Executes an `Op::CallBuiltin` synchronously, returning `(result_value, extra_fuel)`.
#[allow(clippy::too_many_arguments)]
pub fn eval_builtin<L: LocalWriter>(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &mut L,
    caps: &CapTable,
    path: &str,
    type_args: &[CheckedTy],
    args: &[Value],
) -> Result<(Value, u64), VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    eval_builtin_gc(module, &mut wrapped, locals, caps, path, type_args, args)
}

/// GC-aware variant of [`eval_builtin`].
#[allow(clippy::too_many_arguments)]
pub fn eval_builtin_gc<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    caps: &CapTable,
    path: &str,
    type_args: &[CheckedTy],
    args: &[Value],
) -> Result<(Value, u64), VmError> {
    let _ = caps;
    match path {
        "String::new" => {
            let hid = heap.alloc_string(String::new())?;
            Ok((Value::Heap(hid), 2))
        }
        "String::with_capacity" => {
            let cap = as_usize_arg(args.first().unwrap_or(&Value::Usize(0)), "with_capacity")?;
            let pre_bytes = (cap as u64)
                .checked_add(BASE_OBJ_BYTES)
                .ok_or(VmError::Limit(LimitKind::Memory))?;
            heap.precheck_bytes(pre_bytes)?;
            let hid = heap.alloc_with_cost(HeapObj::String(String::with_capacity(cap)), pre_bytes)?;
            Ok((Value::Heap(hid), 3))
        }
        "String::from" => {
            let s = read_str(module, heap, locals, args.first().ok_or_else(|| {
                VmError::InvalidBytecode("String::from expects 1 arg".into())
            })?)?
            .to_string();
            let fuel = 3 + (s.len() as u64) / 16;
            let hid = heap.alloc_string(s)?;
            Ok((Value::Heap(hid), fuel))
        }
        "Vec::new" => {
            let hid = heap.alloc(HeapObj::Vec(Vec::new()))?;
            Ok((Value::Heap(hid), 2))
        }
        "Vec::with_capacity" => {
            let cap = as_usize_arg(args.first().unwrap_or(&Value::Usize(0)), "Vec::with_capacity")?;
            let reserved = heap.precheck_array_bytes(cap, SLOT_BYTES)?;
            let hid = heap.alloc_with_cost(HeapObj::Vec(Vec::with_capacity(cap)), reserved)?;
            Ok((Value::Heap(hid), 3))
        }
        "BTreeMap::new" => {
            let hid = heap.alloc(HeapObj::BTreeMap(BTreeMap::new()))?;
            Ok((Value::Heap(hid), 2))
        }
        "BTreeSet::new" => {
            let hid = heap.alloc(HeapObj::BTreeSet(BTreeMap::new()))?;
            Ok((Value::Heap(hid), 2))
        }
        "HashMap::new" => {
            let hid = heap.alloc(HeapObj::HashMap(DetHashMap::new()))?;
            Ok((Value::Heap(hid), 2))
        }
        "HashMap::with_capacity" => {
            let cap =
                as_usize_arg(args.first().unwrap_or(&Value::Usize(0)), "HashMap::with_capacity")?;
            let reserved = heap.precheck_array_bytes(cap, 56)?;
            let hid =
                heap.alloc_with_cost(HeapObj::HashMap(DetHashMap::with_capacity(cap)), reserved)?;
            Ok((Value::Heap(hid), 3))
        }
        "HashSet::new" => {
            let hid = heap.alloc(HeapObj::HashSet(DetHashMap::new()))?;
            Ok((Value::Heap(hid), 2))
        }
        "HashSet::with_capacity" => {
            let cap =
                as_usize_arg(args.first().unwrap_or(&Value::Usize(0)), "HashSet::with_capacity")?;
            let reserved = heap.precheck_array_bytes(cap, 40)?;
            let hid =
                heap.alloc_with_cost(HeapObj::HashSet(DetHashMap::with_capacity(cap)), reserved)?;
            Ok((Value::Heap(hid), 3))
        }
        "Box::new" => {
            let val = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Box::new expects 1 arg".into()))?;
            let hid = heap.alloc(HeapObj::Box(val))?;
            Ok((Value::Heap(hid), 2))
        }
        "Rc::new" => {
            let val = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::new expects 1 arg".into()))?;
            let hid = heap.alloc(HeapObj::RcBox {
                val: Some(val),
                strong: 1,
                weak: 0,
            })?;
            Ok((Value::Rc(hid), 2))
        }
        "Rc::clone" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::clone expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Rc(hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Rc::clone on {rv:?}")));
            };
            let HeapObj::RcBox { strong, .. } = heap.get_mut(hid)? else {
                return Err(VmError::InvalidBytecode("Rc::clone target not RcBox".into()));
            };
            *strong = strong.saturating_add(1);
            Ok((Value::Rc(hid), 2))
        }
        "Rc::strong_count" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::strong_count expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Rc(hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Rc::strong_count on {rv:?}")));
            };
            let HeapObj::RcBox { strong, .. } = heap.get(hid)? else {
                return Err(VmError::InvalidBytecode("Rc::strong_count target not RcBox".into()));
            };
            Ok((Value::Usize(*strong as u64), 1))
        }
        "Rc::weak_count" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::weak_count expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Rc(hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Rc::weak_count on {rv:?}")));
            };
            let HeapObj::RcBox { weak, .. } = heap.get(hid)? else {
                return Err(VmError::InvalidBytecode("Rc::weak_count target not RcBox".into()));
            };
            Ok((Value::Usize(*weak as u64), 1))
        }
        "Rc::ptr_eq" => {
            let a = peel_ref_or_box(module, heap, locals, &args[0])?;
            let b = peel_ref_or_box(module, heap, locals, &args[1])?;
            let (Value::Rc(ha), Value::Rc(hb)) = (a, b) else {
                return Err(VmError::InvalidBytecode("Rc::ptr_eq expects two Rc".into()));
            };
            Ok((Value::Bool(ha == hb), 1))
        }
        "Rc::downgrade" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::downgrade expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Rc(hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Rc::downgrade on {rv:?}")));
            };
            let HeapObj::RcBox { weak, .. } = heap.get_mut(hid)? else {
                return Err(VmError::InvalidBytecode("Rc::downgrade target not RcBox".into()));
            };
            *weak = weak.saturating_add(1);
            Ok((Value::Weak(Some(hid)), 2))
        }
        "Rc::try_unwrap" => {
            let arg = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::try_unwrap expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, &arg)?;
            let Value::Rc(hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Rc::try_unwrap on {rv:?}")));
            };
            let unwrap_res = match heap.get_mut(hid)? {
                HeapObj::RcBox { val, strong, .. } => {
                    if *strong == 1 {
                        let inner = val.take().ok_or_else(|| {
                            VmError::InvalidBytecode("Rc::try_unwrap on empty RcBox".into())
                        })?;
                        *strong = 0;
                        Ok(inner)
                    } else {
                        Err(Value::Rc(hid))
                    }
                }
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "Rc::try_unwrap target not RcBox".into(),
                    ));
                }
            };
            let rhid = heap.alloc(HeapObj::Result(unwrap_res))?;
            Ok((Value::Heap(rhid), 2))
        }
        "Rc::get_mut" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Rc::get_mut expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Rc(hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Rc::get_mut on {rv:?}")));
            };
            let eligible = match heap.get(hid)? {
                HeapObj::RcBox { strong, weak, .. } => *strong == 1 && *weak == 0,
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "Rc::get_mut target not RcBox".into(),
                    ));
                }
            };
            let opt = if eligible {
                Some(Value::Ref(Place {
                    root: PlaceRoot::Heap(hid),
                    proj: vec![Projection::Deref],
                    is_mut: true,
                }))
            } else {
                None
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Ok((Value::Heap(ohid), 2))
        }
        "Rc::make_mut" => {
            let mut cur_place = match args.first() {
                Some(Value::Ref(p)) => p.clone(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Rc::make_mut expects &mut Rc, got {other:?}"
                    )));
                }
            };
            let cur_rc = loop {
                let v = read_place_value(module, heap, locals, &cur_place)?;
                match v {
                    Value::Ref(next_p) => cur_place = next_p,
                    other => break other,
                }
            };
            let Value::Rc(old_hid) = cur_rc else {
                return Err(VmError::InvalidBytecode(format!(
                    "Rc::make_mut target not Rc: {cur_rc:?}"
                )));
            };
            let (strong, weak) = match heap.get(old_hid)? {
                HeapObj::RcBox { strong, weak, .. } => (*strong, *weak),
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "Rc::make_mut target not RcBox".into(),
                    ));
                }
            };
            if strong == 1 && weak == 0 {
                return Ok((
                    Value::Ref(Place {
                        root: PlaceRoot::Heap(old_hid),
                        proj: vec![Projection::Deref],
                        is_mut: true,
                    }),
                    2,
                ));
            }
            let new_inner = if strong == 1 {
                let HeapObj::RcBox { val, strong, .. } = heap.get_mut(old_hid)? else {
                    unreachable!();
                };
                *strong = 0;
                val.take().ok_or_else(|| {
                    VmError::InvalidBytecode("Rc::make_mut on empty RcBox".into())
                })?
            } else {
                let inner = match heap.get(old_hid)? {
                    HeapObj::RcBox {
                        val: Some(inner), ..
                    } => inner.clone(),
                    _ => {
                        return Err(VmError::InvalidBytecode(
                            "Rc::make_mut on empty RcBox".into(),
                        ));
                    }
                };
                heap.deep_clone_value(&inner)?
            };
            let new_hid = heap.alloc(HeapObj::RcBox {
                val: Some(new_inner),
                strong: 1,
                weak: 0,
            })?;
            write_place_value(module, heap, locals, &cur_place, Value::Rc(new_hid))?;
            Ok((
                Value::Ref(Place {
                    root: PlaceRoot::Heap(new_hid),
                    proj: vec![Projection::Deref],
                    is_mut: true,
                }),
                4,
            ))
        }
        "Weak::new" => Ok((Value::Weak(None), 1)),
        "Weak::clone" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Weak::clone expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Weak(opt_hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Weak::clone on {rv:?}")));
            };
            if let Some(hid) = opt_hid {
                let HeapObj::RcBox { weak, .. } = heap.get_mut(hid)? else {
                    return Err(VmError::InvalidBytecode("Weak::clone target not RcBox".into()));
                };
                *weak = weak.saturating_add(1);
            }
            Ok((Value::Weak(opt_hid), 2))
        }
        "Weak::upgrade" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Weak::upgrade expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Weak(opt_hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Weak::upgrade on {rv:?}")));
            };
            let upgraded = if let Some(hid) = opt_hid {
                let HeapObj::RcBox { strong, .. } = heap.get_mut(hid)? else {
                    return Err(VmError::InvalidBytecode("Weak::upgrade target not RcBox".into()));
                };
                if *strong > 0 {
                    *strong = strong.saturating_add(1);
                    Some(Value::Rc(hid))
                } else {
                    None
                }
            } else {
                None
            };
            let ohid = heap.alloc(HeapObj::Option(upgraded))?;
            Ok((Value::Heap(ohid), 2))
        }
        "Weak::strong_count" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Weak::strong_count expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Weak(opt_hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Weak::strong_count on {rv:?}")));
            };
            let count = match opt_hid {
                Some(hid) => match heap.get(hid)? {
                    HeapObj::RcBox { strong, .. } => *strong as u64,
                    _ => 0,
                },
                None => 0,
            };
            Ok((Value::Usize(count), 1))
        }
        "Weak::weak_count" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Weak::weak_count expects 1 arg".into()))?;
            let rv = peel_ref_or_box(module, heap, locals, arg)?;
            let Value::Weak(opt_hid) = rv else {
                return Err(VmError::InvalidBytecode(format!("Weak::weak_count on {rv:?}")));
            };
            let count = match opt_hid {
                Some(hid) => match heap.get(hid)? {
                    HeapObj::RcBox { strong, weak, .. } if *strong > 0 => *weak as u64,
                    _ => 0,
                },
                None => 0,
            };
            Ok((Value::Usize(count), 1))
        }
        "RefCell::new" => {
            let val = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("RefCell::new expects 1 arg".into()))?;
            let hid = heap.alloc(HeapObj::RefCell {
                val,
                borrow_state: 0,
            })?;
            Ok((Value::Heap(hid), 2))
        }
        "Cell::new" => {
            let val = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Cell::new expects 1 arg".into()))?;
            let hid = heap.alloc(HeapObj::Cell(val))?;
            Ok((Value::Heap(hid), 2))
        }
        "Regex::new" => {
            let pat = read_str(
                module,
                heap,
                locals,
                args.first()
                    .ok_or_else(|| VmError::InvalidBytecode("Regex::new expects 1 arg".into()))?,
            )?
            .to_string();
            let fuel = 10 + (pat.len() as u64) * 2;
            heap.precheck_bytes(256 + pat.len() as u64)?;
            match regex::Regex::new(&pat) {
                Ok(inner) => {
                    let rhid = heap.alloc(HeapObj::Regex(CompiledRegex { pattern: pat, inner }))?;
                    let res = alloc_result_ok(heap, Value::Heap(rhid))?;
                    Ok((res, fuel))
                }
                Err(e) => {
                    let res = alloc_result_err(heap, &TineError::Regex(e.to_string()))?;
                    Ok((res, fuel))
                }
            }
        }
        "Task::new" => {
            let prompt = read_str(
                module,
                heap,
                locals,
                args.first()
                    .ok_or_else(|| VmError::InvalidBytecode("Task::new expects 1 arg".into()))?,
            )?
            .to_string();
            let fuel = 4 + (prompt.len() as u64) / 16;
            let phid = heap.alloc_string(prompt)?;
            let budget_hid = heap.alloc(HeapObj::Option(None))?;
            let grants_hid = heap.alloc(HeapObj::Vec(Vec::new()))?;
            let profile_hid = heap.alloc(HeapObj::Option(None))?;
            let mut fields = BTreeMap::new();
            fields.insert("prompt".to_string(), Value::Heap(phid));
            fields.insert("budget_microusd".to_string(), Value::Heap(budget_hid));
            fields.insert("grants".to_string(), Value::Heap(grants_hid));
            fields.insert("profile".to_string(), Value::Heap(profile_hid));
            let thid = heap.alloc(HeapObj::CapStruct {
                kind: CapTyKind::Task,
                fields,
            })?;
            Ok((Value::Heap(thid), fuel))
        }
        "Report::from_json_value" => {
            let arg = args.first().ok_or_else(|| {
                VmError::InvalidBytecode("Report::from_json_value expects 1 arg".into())
            })?;
            let jv = read_json_arg(module, heap, locals, arg)?;
            match tine_std::cx::Report::from_json_value(&jv) {
                Ok(rep) => {
                    let rval = alloc_report_value_gc(heap, &rep)?;
                    Ok((alloc_result_ok(heap, rval)?, 8))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, 4)),
            }
        }
        "JudgeQuestion::noul" | "JudgeQuestion::score" => {
            let id = read_str(
                module,
                heap,
                locals,
                args.first().ok_or_else(|| {
                    VmError::InvalidBytecode("JudgeQuestion ctor expects 2 args".into())
                })?,
            )?
            .to_string();
            let prompt = read_str(
                module,
                heap,
                locals,
                args.get(1).ok_or_else(|| {
                    VmError::InvalidBytecode("JudgeQuestion ctor expects 2 args".into())
                })?,
            )?
            .to_string();
            let kind = if path.ends_with("score") {
                "score".to_string()
            } else {
                "noul".to_string()
            };
            let fuel = 5 + ((id.len() + prompt.len()) as u64) / 16;
            let id_hid = heap.alloc_string(id)?;
            let kind_hid = heap.alloc_string(kind)?;
            let prompt_hid = heap.alloc_string(prompt)?;
            let opt_hid = heap.alloc(HeapObj::Option(None))?;
            let mut fields = BTreeMap::new();
            fields.insert("id".to_string(), Value::Heap(id_hid));
            fields.insert("kind".to_string(), Value::Heap(kind_hid));
            fields.insert("prompt".to_string(), Value::Heap(prompt_hid));
            fields.insert("options".to_string(), Value::Heap(opt_hid));
            let hid = heap.alloc(HeapObj::CapStruct {
                kind: CapTyKind::JudgeQuestion,
                fields,
            })?;
            Ok((Value::Heap(hid), fuel))
        }
        "JudgeQuestion::choice" => {
            let id = read_str(
                module,
                heap,
                locals,
                args.first().ok_or_else(|| {
                    VmError::InvalidBytecode("JudgeQuestion::choice expects 3 args".into())
                })?,
            )?
            .to_string();
            let prompt = read_str(
                module,
                heap,
                locals,
                args.get(1).ok_or_else(|| {
                    VmError::InvalidBytecode("JudgeQuestion::choice expects 3 args".into())
                })?,
            )?
            .to_string();
            let opts_arg = args.get(2).ok_or_else(|| {
                VmError::InvalidBytecode("JudgeQuestion::choice expects 3 args".into())
            })?;
            let fuel = 7 + ((id.len() + prompt.len()) as u64) / 16;
            let id_hid = heap.alloc_string(id)?;
            let kind_hid = heap.alloc_string("choice".to_string())?;
            let prompt_hid = heap.alloc_string(prompt)?;
            let opt_hid = heap.alloc(HeapObj::Option(Some(opts_arg.clone())))?;
            let mut fields = BTreeMap::new();
            fields.insert("id".to_string(), Value::Heap(id_hid));
            fields.insert("kind".to_string(), Value::Heap(kind_hid));
            fields.insert("prompt".to_string(), Value::Heap(prompt_hid));
            fields.insert("options".to_string(), Value::Heap(opt_hid));
            let hid = heap.alloc(HeapObj::CapStruct {
                kind: CapTyKind::JudgeQuestion,
                fields,
            })?;
            Ok((Value::Heap(hid), fuel))
        }
        "ExecOpts::new" | "ExecOpts::default" => {
            let v = alloc_empty_exec_opts_gc(heap)?;
            Ok((v, 4))
        }
        "TranscriptTurn::new" => {
            let id = read_str(
                module,
                heap,
                locals,
                args.first().ok_or_else(|| {
                    VmError::InvalidBytecode("TranscriptTurn::new expects 3 args".into())
                })?,
            )?
            .to_string();
            let role = read_str(
                module,
                heap,
                locals,
                args.get(1).ok_or_else(|| {
                    VmError::InvalidBytecode("TranscriptTurn::new expects 3 args".into())
                })?,
            )?
            .to_string();
            let parts = args
                .get(2)
                .ok_or_else(|| {
                    VmError::InvalidBytecode("TranscriptTurn::new expects 3 args".into())
                })?
                .clone();
            let fuel = 5 + ((id.len() + role.len()) as u64) / 16;
            let id_hid = heap.alloc_string(id)?;
            let role_hid = heap.alloc_string(role)?;
            let mut fields = BTreeMap::new();
            fields.insert("id".to_string(), Value::Heap(id_hid));
            fields.insert("role".to_string(), Value::Heap(role_hid));
            fields.insert("parts".to_string(), parts);
            let hid = heap.alloc(HeapObj::CapStruct {
                kind: CapTyKind::TranscriptTurn,
                fields,
            })?;
            Ok((Value::Heap(hid), fuel))
        }
        "std::mem::drop" => Ok((Value::Unit, 1)),
        "Clone::clone" => {
            let arg = args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("Clone::clone expects 1 arg".into()))?;
            let inner = peel_ref_or_box(module, heap, locals, arg)?;
            let cloned = heap.deep_clone_value(&inner)?;
            Ok((cloned, 5))
        }
        "From::from" => eval_from_builtin(module, heap, locals, caps, type_args, args),
        "Default::default" => {
            let ty = type_args.first().ok_or_else(|| {
                VmError::InvalidBytecode("Default::default missing target type_arg".into())
            })?;
            let v = construct_default_value(module, heap, ty, 0)?;
            Ok((v, 4))
        }
        // ── std::iter constructors & Error::to_dyn (B2) ──────────────────────────
        "std::iter::once" => {
            let item = args.first().cloned().ok_or_else(|| {
                VmError::InvalidBytecode("std::iter::once expects 1 arg".into())
            })?;
            let hid = heap.alloc(HeapObj::Iter(IterNode::Once { item: Some(item) }))?;
            Ok((Value::Heap(hid), 2))
        }
        "std::iter::repeat" => {
            let item = args.first().cloned().ok_or_else(|| {
                VmError::InvalidBytecode("std::iter::repeat expects 1 arg".into())
            })?;
            let hid = heap.alloc(HeapObj::Iter(IterNode::Repeat { item }))?;
            Ok((Value::Heap(hid), 2))
        }
        "std::iter::empty" => {
            let hid = heap.alloc(HeapObj::Iter(IterNode::Empty))?;
            Ok((Value::Heap(hid), 2))
        }
        "std::iter::from_fn" => {
            let closure = args.first().cloned().ok_or_else(|| {
                VmError::InvalidBytecode("std::iter::from_fn expects 1 arg".into())
            })?;
            let hid = heap.alloc(HeapObj::Iter(IterNode::FromFn { closure }))?;
            Ok((Value::Heap(hid), 2))
        }
        "std::iter::successors" => {
            if args.len() < 2 {
                return Err(VmError::InvalidBytecode(
                    "std::iter::successors expects 2 args".into(),
                ));
            }
            let opt_val = peel_ref_or_box(module, heap, locals, &args[0])?;
            let next = match opt_val {
                Value::Heap(hid) => match heap.get(hid)? {
                    HeapObj::Option(opt) => opt.clone(),
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "std::iter::successors expects Option, got {other:?}"
                        )));
                    }
                },
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "std::iter::successors expects Option, got {other:?}"
                    )));
                }
            };
            let node = IterNode::Successors {
                next,
                cur_item: None,
                func: args[1].clone(),
            };
            let hid = heap.alloc(HeapObj::Iter(node))?;
            Ok((Value::Heap(hid), 3))
        }
        "Error::to_dyn" => {
            let arg = args.first().ok_or_else(|| {
                VmError::InvalidBytecode("Error::to_dyn expects 1 arg".into())
            })?;
            let is_box_target = matches!(type_args.first(), Some(CheckedTy::Box(_)));
            if is_box_target {
                let inner = match arg {
                    Value::Heap(hid) => match heap.get(*hid)? {
                        HeapObj::Box(v) => v.clone(),
                        _ => arg.clone(),
                    },
                    _ => arg.clone(),
                };
                let peeled_inner = peel_ref_or_box(module, heap, locals, &inner)?;
                let already_dyn = matches!(
                    peeled_inner,
                    Value::Heap(hid) if matches!(heap.get(hid)?, HeapObj::DynError(_))
                );
                let pre_bytes = if already_dyn { 32u64 } else { 80u64 };
                heap.precheck_bytes(pre_bytes)?;
                let dyn_val = if already_dyn {
                    peeled_inner
                } else {
                    let dyn_hid = heap.alloc(HeapObj::DynError(inner))?;
                    Value::Heap(dyn_hid)
                };
                let box_hid = heap.alloc(HeapObj::Box(dyn_val))?;
                if let Value::Heap(old_hid) = arg
                    && matches!(heap.get(*old_hid)?, HeapObj::Box(_))
                {
                    *heap.get_mut(*old_hid)? = HeapObj::Box(Value::Unit);
                }
                Ok((Value::Heap(box_hid), 2))
            } else {
                let inner = peel_ref_or_box(module, heap, locals, arg)?;
                if let Value::Heap(hid) = inner
                    && matches!(heap.get(hid)?, HeapObj::DynError(_))
                {
                    return Ok((Value::Ref(Place::heap(hid, false)), 1));
                }
                let dyn_hid = heap.alloc(HeapObj::DynError(inner))?;
                Ok((Value::Ref(Place::heap(dyn_hid, false)), 2))
            }
        }
        // ── tine_std::json ───────────────────────────────────────────────────────
        "tine_std::json::parse" => {
            let s = read_str(module, heap, locals, &args[0])?;
            let len = s.len() as u64;
            heap.precheck_bytes(len.saturating_mul(4).saturating_add(64))?;
            let fuel = 5 + len / 4;
            match tine_std::json::parse(s) {
                Ok(jv) => {
                    let jval = std_json_to_heap(heap, &jv, 0)?;
                    Ok((alloc_result_ok(heap, jval)?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        "tine_std::json::to_string" | "tine_std::json::to_string_pretty" => {
            let jv = read_json_arg(module, heap, locals, &args[0])?;
            let s = if path.ends_with("_pretty") {
                tine_std::json::to_string_pretty(&jv)
            } else {
                tine_std::json::to_string(&jv)
            };
            let fuel = 4 + (s.len() as u64) / 8;
            let hid = heap.alloc_string(s)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::json::to_json" => {
            let ty = type_args.first().ok_or_else(|| {
                VmError::InvalidBytecode("to_json missing type arg".into())
            })?;
            let jval = tine_json_encode(module, heap, locals, ty, &args[0])?;
            Ok((jval, 8))
        }
        "tine_std::json::from_json" => {
            let ty = type_args.first().ok_or_else(|| {
                VmError::InvalidBytecode("from_json missing type arg".into())
            })?;
            match tine_json_decode(module, heap, locals, ty, &args[0])? {
                Ok(val) => Ok((alloc_result_ok(heap, val)?, 8)),
                Err(e) => Ok((alloc_result_err(heap, &e)?, 6)),
            }
        }
        "tine_std::json::to_json_string" => {
            let ty = type_args.first().ok_or_else(|| {
                VmError::InvalidBytecode("to_json_string missing type arg".into())
            })?;
            let jval = tine_json_encode(module, heap, locals, ty, &args[0])?;
            let std_jv = read_json_arg(module, heap, locals, &jval)?;
            let s = tine_std::json::to_string(&std_jv);
            let fuel = 8 + (s.len() as u64) / 8;
            let hid = heap.alloc_string(s)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::json::from_json_str" => {
            let ty = type_args.first().ok_or_else(|| {
                VmError::InvalidBytecode("from_json_str missing type arg".into())
            })?;
            let s = read_str(module, heap, locals, &args[0])?;
            let len = s.len() as u64;
            heap.precheck_bytes(len.saturating_mul(4).saturating_add(64))?;
            let fuel = 8 + len / 4;
            match tine_std::json::parse(s) {
                Ok(jv) => match tine_json_decode_std(module, heap, ty, &jv, 0)? {
                    Ok(val) => Ok((alloc_result_ok(heap, val)?, fuel)),
                    Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
                },
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        // ── tine_std::diff ───────────────────────────────────────────────────────
        "tine_std::diff::diff_lines" => {
            let old_s = read_str(module, heap, locals, &args[0])?.to_string();
            let new_s = read_str(module, heap, locals, &args[1])?.to_string();
            let fuel = 10 + ((old_s.len() + new_s.len()) as u64) / 4;
            let diffs = tine_std::diff::diff_lines(&old_s, &new_s);
            let _ = heap.precheck_array_bytes(diffs.len(), 64)?;
            let mut items = Vec::with_capacity(diffs.len());
            for dl in diffs {
                let vhid = heap.alloc_string(dl.value)?;
                let dh = heap.alloc(HeapObj::DiffLine {
                    tag: DiffTagVal::from(dl.tag),
                    value: vhid,
                })?;
                items.push(Value::Heap(dh));
            }
            let vhid = heap.alloc(HeapObj::Vec(items))?;
            Ok((Value::Heap(vhid), fuel))
        }
        "tine_std::diff::unified_diff" => {
            let old_s = read_str(module, heap, locals, &args[0])?.to_string();
            let new_s = read_str(module, heap, locals, &args[1])?.to_string();
            let old_label = read_str(module, heap, locals, &args[2])?.to_string();
            let new_label = read_str(module, heap, locals, &args[3])?.to_string();
            let fuel = 10 + ((old_s.len() + new_s.len()) as u64) / 4;
            let out = tine_std::diff::unified_diff(&old_s, &new_s, &old_label, &new_label);
            let hid = heap.alloc_string(out)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::diff::unified_diff_file" => {
            let old_s = read_opt_str_arg(module, heap, locals, &args[0])?;
            let new_s = read_opt_str_arg(module, heap, locals, &args[1])?;
            let path_s = read_str(module, heap, locals, &args[2])?.to_string();
            let total_in = old_s.as_deref().map_or(0, str::len)
                + new_s.as_deref().map_or(0, str::len)
                + path_s.len();
            let fuel = 10 + (total_in as u64) / 4;
            let out = tine_std::diff::unified_diff_file(
                old_s.as_deref(),
                new_s.as_deref(),
                &path_s,
            );
            let hid = heap.alloc_string(out)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::diff::unified_diff_bytes" => {
            let old_b = read_opt_bytes_arg(module, heap, locals, &args[0])?;
            let new_b = read_opt_bytes_arg(module, heap, locals, &args[1])?;
            let path_s = read_str(module, heap, locals, &args[2])?.to_string();
            let total_in = old_b.as_deref().map_or(0, <[u8]>::len)
                + new_b.as_deref().map_or(0, <[u8]>::len)
                + path_s.len();
            let fuel = 10 + (total_in as u64) / 4;
            let out = tine_std::diff::unified_diff_bytes(
                old_b.as_deref(),
                new_b.as_deref(),
                &path_s,
            );
            let hid = heap.alloc_string(out)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::diff::apply_patch" => {
            let original = read_str(module, heap, locals, &args[0])?.to_string();
            let patch = read_str(module, heap, locals, &args[1])?.to_string();
            let fuel = 10 + ((original.len() + patch.len()) as u64) / 4;
            match tine_std::diff::apply_patch(&original, &patch) {
                Ok(out) => {
                    let shid = heap.alloc_string(out)?;
                    Ok((alloc_result_ok(heap, Value::Heap(shid))?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        // ── tine_std::path ───────────────────────────────────────────────────────
        "tine_std::path::normalize" => {
            let p = read_str(module, heap, locals, &args[0])?.to_string();
            let fuel = 3 + (p.len() as u64) / 16;
            match tine_std::path::normalize(&p) {
                Ok(s) => {
                    let shid = heap.alloc_string(s)?;
                    Ok((alloc_result_ok(heap, Value::Heap(shid))?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        "tine_std::path::join" => {
            let a = read_str(module, heap, locals, &args[0])?.to_string();
            let b = read_str(module, heap, locals, &args[1])?.to_string();
            let fuel = 3 + ((a.len() + b.len()) as u64) / 16;
            match tine_std::path::join(&a, &b) {
                Ok(s) => {
                    let shid = heap.alloc_string(s)?;
                    Ok((alloc_result_ok(heap, Value::Heap(shid))?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        "tine_std::path::parent" => {
            let rs = resolve_str(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let opt = tine_std::path::parent(s).map(|sub| make_str_subslice_ref(&rs, 0, sub.len()));
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok((Value::Heap(hid), 2))
        }
        "tine_std::path::parent_dir" => {
            let s = read_str(module, heap, locals, &args[0])?.to_string();
            let fuel = 2 + (s.len() as u64) / 32;
            let shid = heap.alloc_string(tine_std::path::parent_dir(&s))?;
            Ok((Value::Heap(shid), fuel))
        }
        "tine_std::path::file_name" => {
            let rs = resolve_str(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let trimmed = s.trim_end_matches('/');
            let opt = if trimmed.is_empty() || trimmed == "." {
                None
            } else {
                let off = trimmed.rfind('/').map_or(0, |i| i + 1);
                Some(make_str_subslice_ref(&rs, off, trimmed.len()))
            };
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok((Value::Heap(hid), 2))
        }
        "tine_std::path::extension" => {
            let rs = resolve_str(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let trimmed = s.trim_end_matches('/');
            let opt = if trimmed.is_empty() || trimmed == "." {
                None
            } else {
                let name_off = trimmed.rfind('/').map_or(0, |i| i + 1);
                let name = &trimmed[name_off..];
                name.rfind('.').and_then(|dot| {
                    if dot == 0 {
                        None
                    } else {
                        Some(make_str_subslice_ref(
                            &rs,
                            name_off + dot + 1,
                            trimmed.len(),
                        ))
                    }
                })
            };
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok((Value::Heap(hid), 2))
        }
        "tine_std::path::file_stem" => {
            let rs = resolve_str(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let trimmed = s.trim_end_matches('/');
            let opt = if trimmed.is_empty() || trimmed == "." {
                None
            } else {
                let name_off = trimmed.rfind('/').map_or(0, |i| i + 1);
                let name = &trimmed[name_off..];
                let end = match name.rfind('.') {
                    Some(dot) if dot > 0 => name_off + dot,
                    _ => trimmed.len(),
                };
                Some(make_str_subslice_ref(&rs, name_off, end))
            };
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok((Value::Heap(hid), 2))
        }
        "tine_std::path::glob_match" => {
            let pat = read_str(module, heap, locals, &args[0])?.to_string();
            let p = read_str(module, heap, locals, &args[1])?.to_string();
            let fuel = 5 + ((pat.len() + p.len()) as u64) / 4;
            match tine_std::path::glob_match(&pat, &p) {
                Ok(b) => Ok((alloc_result_ok(heap, Value::Bool(b))?, fuel)),
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        // ── tine_std::csv ────────────────────────────────────────────────────────
        "tine_std::csv::parse" => {
            let input = read_str(module, heap, locals, &args[0])?.to_string();
            let len = input.len() as u64;
            heap.precheck_bytes(len.saturating_mul(4).saturating_add(64))?;
            let fuel = 5 + len / 4;
            match tine_std::csv::parse(&input) {
                Ok(rows) => {
                    let mut row_vals = Vec::with_capacity(rows.len());
                    for row in rows {
                        let mut cell_vals = Vec::with_capacity(row.len());
                        for cell in row {
                            let chid = heap.alloc_string(cell)?;
                            cell_vals.push(Value::Heap(chid));
                        }
                        let rhid = heap.alloc(HeapObj::Vec(cell_vals))?;
                        row_vals.push(Value::Heap(rhid));
                    }
                    let outer_hid = heap.alloc(HeapObj::Vec(row_vals))?;
                    Ok((alloc_result_ok(heap, Value::Heap(outer_hid))?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        "tine_std::csv::parse_with_headers" => {
            let input = read_str(module, heap, locals, &args[0])?.to_string();
            let len = input.len() as u64;
            heap.precheck_bytes(len.saturating_mul(4).saturating_add(64))?;
            let fuel = 5 + len / 4;
            match tine_std::csv::parse_with_headers(&input) {
                Ok(rows) => {
                    let mut row_vals = Vec::with_capacity(rows.len());
                    for row in rows {
                        let mut map = BTreeMap::new();
                        for (k, v) in row {
                            let khid = heap.alloc_string(k.clone())?;
                            let vhid = heap.alloc_string(v)?;
                            map.insert(
                                ValueKey::String(k),
                                (Value::Heap(khid), Value::Heap(vhid)),
                            );
                        }
                        let mhid = heap.alloc(HeapObj::BTreeMap(map))?;
                        row_vals.push(Value::Heap(mhid));
                    }
                    let outer_hid = heap.alloc(HeapObj::Vec(row_vals))?;
                    Ok((alloc_result_ok(heap, Value::Heap(outer_hid))?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        "tine_std::csv::to_csv" => {
            let rs = resolve_slice(module, heap, locals, &args[0])?;
            let row_vals = read_slice_elems(module, heap, &rs)?;
            let mut rows = Vec::with_capacity(row_vals.len());
            let mut total_bytes = 0u64;
            for rv in &row_vals {
                let row_rs = resolve_slice(module, heap, locals, rv)?;
                let cell_vals = read_slice_elems(module, heap, &row_rs)?;
                let mut row = Vec::with_capacity(cell_vals.len());
                for cv in &cell_vals {
                    let s = read_str(module, heap, locals, cv)?;
                    total_bytes += s.len() as u64;
                    row.push(s.to_string());
                }
                rows.push(row);
            }
            heap.precheck_bytes(total_bytes.saturating_mul(2).saturating_add(64))?;
            let fuel = 5 + total_bytes.max(row_vals.len() as u64) / 4;
            match tine_std::csv::to_csv(&rows) {
                Ok(out) => {
                    let shid = heap.alloc_string(out)?;
                    Ok((alloc_result_ok(heap, Value::Heap(shid))?, fuel))
                }
                Err(e) => Ok((alloc_result_err(heap, &e)?, fuel)),
            }
        }
        // ── tine_std::hash ───────────────────────────────────────────────────────
        "tine_std::hash::sha256" => {
            let bytes = read_bytes_arg(module, heap, locals, &args[0])?;
            let fuel = 10 + (bytes.len() as u64) / 8;
            let hex = tine_std::hash::sha256(&bytes);
            let hid = heap.alloc_string(hex)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::hash::sha256_str" => {
            let s = read_str(module, heap, locals, &args[0])?;
            let fuel = 10 + (s.len() as u64) / 8;
            let hex = tine_std::hash::sha256_str(s);
            let hid = heap.alloc_string(hex)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::hash::blake3" => {
            let bytes = read_bytes_arg(module, heap, locals, &args[0])?;
            let fuel = 8 + (bytes.len() as u64) / 8;
            let hex = tine_std::hash::blake3(&bytes);
            let hid = heap.alloc_string(hex)?;
            Ok((Value::Heap(hid), fuel))
        }
        "tine_std::hash::blake3_str" => {
            let s = read_str(module, heap, locals, &args[0])?;
            let fuel = 8 + (s.len() as u64) / 8;
            let hex = tine_std::hash::blake3_str(s);
            let hid = heap.alloc_string(hex)?;
            Ok((Value::Heap(hid), fuel))
        }
        other => {
            if let Some(res) = eval_numeric_assoc_fn(module, heap, locals, caps, other, args)? {
                return Ok(res);
            }
            Err(VmError::InvalidBytecode(format!("unknown builtin `{path}`")))
        }
    }
}

fn read_byte_array_arg<const N: usize>(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<[u8; N], VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    let Value::Heap(hid) = peeled else {
        return Err(VmError::InvalidBytecode("expected byte array arg".into()));
    };
    let HeapObj::Array(elems) = heap.get(hid)? else {
        return Err(VmError::InvalidBytecode("expected HeapObj::Array".into()));
    };
    if elems.len() != N {
        return Err(VmError::InvalidBytecode(format!(
            "expected [u8; {N}], got len {}",
            elems.len()
        )));
    }
    let mut buf = [0u8; N];
    for (i, ev) in elems.iter().enumerate() {
        let Value::U8(b) = *ev else {
            return Err(VmError::InvalidBytecode("expected u8 in byte array".into()));
        };
        buf[i] = b;
    }
    Ok(buf)
}

fn eval_numeric_assoc_fn(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    caps: &CapTable,
    path: &str,
    args: &[Value],
) -> Result<Option<(Value, u64)>, VmError> {
    let Some((ty_name, fname)) = path.split_once("::") else {
        return Ok(None);
    };
    if fname == "from" {
        let dst = match ty_name {
            "i8" => CheckedTy::I8,
            "i16" => CheckedTy::I16,
            "i32" => CheckedTy::I32,
            "i64" => CheckedTy::I64,
            "i128" => CheckedTy::I128,
            "isize" => CheckedTy::Isize,
            "u8" => CheckedTy::U8,
            "u16" => CheckedTy::U16,
            "u32" => CheckedTy::U32,
            "u64" => CheckedTy::U64,
            "u128" => CheckedTy::U128,
            "usize" => CheckedTy::Usize,
            "f32" => CheckedTy::F32,
            "f64" => CheckedTy::F64,
            _ => return Ok(None),
        };
        return eval_from_builtin(module, heap, locals, caps, &[dst], args).map(Some);
    }

    match (ty_name, fname) {
        ("f32", "from_bits") => {
            let Value::U32(b) = args[0] else {
                return Err(VmError::InvalidBytecode("f32::from_bits expects u32".into()));
            };
            return Ok(Some((Value::F32(f32::from_bits(b)), 1)));
        }
        ("f64", "from_bits") => {
            let Value::U64(b) = args[0] else {
                return Err(VmError::InvalidBytecode("f64::from_bits expects u64".into()));
            };
            return Ok(Some((Value::F64(f64::from_bits(b)), 1)));
        }
        ("f32", "from_le_bytes") => {
            let b = read_byte_array_arg::<4>(module, heap, locals, &args[0])?;
            return Ok(Some((Value::F32(f32::from_le_bytes(b)), 1)));
        }
        ("f32", "from_be_bytes") => {
            let b = read_byte_array_arg::<4>(module, heap, locals, &args[0])?;
            return Ok(Some((Value::F32(f32::from_be_bytes(b)), 1)));
        }
        ("f32", "from_ne_bytes") => {
            let b = read_byte_array_arg::<4>(module, heap, locals, &args[0])?;
            return Ok(Some((Value::F32(f32::from_ne_bytes(b)), 1)));
        }
        ("f64", "from_le_bytes") => {
            let b = read_byte_array_arg::<8>(module, heap, locals, &args[0])?;
            return Ok(Some((Value::F64(f64::from_le_bytes(b)), 1)));
        }
        ("f64", "from_be_bytes") => {
            let b = read_byte_array_arg::<8>(module, heap, locals, &args[0])?;
            return Ok(Some((Value::F64(f64::from_be_bytes(b)), 1)));
        }
        ("f64", "from_ne_bytes") => {
            let b = read_byte_array_arg::<8>(module, heap, locals, &args[0])?;
            return Ok(Some((Value::F64(f64::from_ne_bytes(b)), 1)));
        }
        _ => {}
    }

    macro_rules! int_assoc {
        ($t:ty, $wrap:path, $n:expr) => {
            match fname {
                "from_le_bytes" => {
                    let b = read_byte_array_arg::<$n>(module, heap, locals, &args[0])?;
                    Ok(Some(($wrap(<$t>::from_le_bytes(b)), 1)))
                }
                "from_be_bytes" => {
                    let b = read_byte_array_arg::<$n>(module, heap, locals, &args[0])?;
                    Ok(Some(($wrap(<$t>::from_be_bytes(b)), 1)))
                }
                "from_ne_bytes" => {
                    let b = read_byte_array_arg::<$n>(module, heap, locals, &args[0])?;
                    Ok(Some(($wrap(<$t>::from_ne_bytes(b)), 1)))
                }
                "from_str_radix" => {
                    let s = read_str(module, heap, locals, &args[0])?;
                    let Value::U32(radix) = args[1] else {
                        return Err(VmError::InvalidBytecode("from_str_radix expects u32".into()));
                    };
                    if !(2..=36).contains(&radix) {
                        return Err(vm_panic(format!(
                            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found {radix}"
                        )));
                    }
                    let fuel = 2 + (s.len() as u64) / 8;
                    let val = match <$t>::from_str_radix(s, radix) {
                        Ok(v) => alloc_result_ok(heap, $wrap(v))?,
                        Err(e) => alloc_result_err(heap, &TineError::InvalidInput(e.to_string()))?,
                    };
                    Ok(Some((val, fuel)))
                }
                _ => Ok(None),
            }
        };
    }

    match ty_name {
        "i8" => int_assoc!(i8, Value::I8, 1),
        "i16" => int_assoc!(i16, Value::I16, 2),
        "i32" => int_assoc!(i32, Value::I32, 4),
        "i64" => int_assoc!(i64, Value::I64, 8),
        "i128" => int_assoc!(i128, Value::I128, 16),
        "isize" => int_assoc!(i64, Value::Isize, 8),
        "u8" => int_assoc!(u8, Value::U8, 1),
        "u16" => int_assoc!(u16, Value::U16, 2),
        "u32" => int_assoc!(u32, Value::U32, 4),
        "u64" => int_assoc!(u64, Value::U64, 8),
        "u128" => int_assoc!(u128, Value::U128, 16),
        "usize" => int_assoc!(u64, Value::Usize, 8),
        _ => Ok(None),
    }
}

fn eval_from_builtin(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    caps: &CapTable,
    type_args: &[CheckedTy],
    args: &[Value],
) -> Result<(Value, u64), VmError> {
    let arg = args
        .first()
        .ok_or_else(|| VmError::InvalidBytecode("From::from expects 1 arg".into()))?;
    let dst_ty = type_args.last();
    match dst_ty {
        Some(CheckedTy::TineError) => {
            let peeled = peel_ref_or_box(module, heap, locals, arg)?;
            if let Value::Heap(hid) = peeled
                && matches!(heap.get(hid)?, HeapObj::TineError { .. })
            {
                return Ok((Value::Heap(hid), 1));
            }
            if let Ok(s) = read_str(module, heap, locals, arg) {
                let ev = alloc_tine_error(heap, &TineError::Custom(s.to_string()))?;
                return Ok((ev, 3));
            }
            let msg = format_display(module, heap, locals, arg)?;
            Ok((alloc_tine_error(heap, &TineError::Custom(msg))?, 3))
        }
        Some(CheckedTy::String) => {
            let s = read_str(module, heap, locals, arg)?.to_string();
            let hid = heap.alloc_string(s)?;
            Ok((Value::Heap(hid), 3))
        }
        Some(CheckedTy::Cap(CapTyKind::Grant)) => {
            let g = value_to_grant(heap, caps, arg)?;
            let hid = heap.alloc(HeapObj::Grant(g))?;
            Ok((Value::Heap(hid), 2))
        }
        Some(CheckedTy::I8) => match arg {
            Value::I8(v) => Ok((Value::I8(*v), 1)),
            Value::Bool(b) => Ok((Value::I8(i8::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for i8: {other:?}"))),
        },
        Some(CheckedTy::I16) => match arg {
            Value::I16(v) => Ok((Value::I16(*v), 1)),
            Value::I8(v) => Ok((Value::I16(*v as i16), 1)),
            Value::U8(v) => Ok((Value::I16(*v as i16), 1)),
            Value::Bool(b) => Ok((Value::I16(i16::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for i16: {other:?}"))),
        },
        Some(CheckedTy::I32) => match arg {
            Value::I32(v) => Ok((Value::I32(*v), 1)),
            Value::I8(v) => Ok((Value::I32(*v as i32), 1)),
            Value::I16(v) => Ok((Value::I32(*v as i32), 1)),
            Value::U8(v) => Ok((Value::I32(*v as i32), 1)),
            Value::U16(v) => Ok((Value::I32(*v as i32), 1)),
            Value::Bool(b) => Ok((Value::I32(i32::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for i32: {other:?}"))),
        },
        Some(CheckedTy::I64) => match arg {
            Value::I8(v) => Ok((Value::I64(*v as i64), 1)),
            Value::I16(v) => Ok((Value::I64(*v as i64), 1)),
            Value::I32(v) => Ok((Value::I64(*v as i64), 1)),
            Value::U8(v) => Ok((Value::I64(*v as i64), 1)),
            Value::U16(v) => Ok((Value::I64(*v as i64), 1)),
            Value::U32(v) => Ok((Value::I64(*v as i64), 1)),
            Value::I64(v) => Ok((Value::I64(*v), 1)),
            Value::Bool(b) => Ok((Value::I64(i64::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for i64: {other:?}"))),
        },
        Some(CheckedTy::I128) => match arg {
            Value::I8(v) => Ok((Value::I128(*v as i128), 1)),
            Value::I16(v) => Ok((Value::I128(*v as i128), 1)),
            Value::I32(v) => Ok((Value::I128(*v as i128), 1)),
            Value::I64(v) => Ok((Value::I128(*v as i128), 1)),
            Value::I128(v) => Ok((Value::I128(*v), 1)),
            Value::U8(v) => Ok((Value::I128(*v as i128), 1)),
            Value::U16(v) => Ok((Value::I128(*v as i128), 1)),
            Value::U32(v) => Ok((Value::I128(*v as i128), 1)),
            Value::U64(v) => Ok((Value::I128(*v as i128), 1)),
            Value::Bool(b) => Ok((Value::I128(i128::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for i128: {other:?}"))),
        },
        Some(CheckedTy::Isize) => match arg {
            Value::Isize(v) => Ok((Value::Isize(*v), 1)),
            Value::I8(v) => Ok((Value::Isize(*v as i64), 1)),
            Value::I16(v) => Ok((Value::Isize(*v as i64), 1)),
            Value::U8(v) => Ok((Value::Isize(*v as i64), 1)),
            Value::Bool(b) => Ok((Value::Isize(i64::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for isize: {other:?}"))),
        },
        Some(CheckedTy::U8) => match arg {
            Value::U8(v) => Ok((Value::U8(*v), 1)),
            Value::Bool(b) => Ok((Value::U8(u8::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for u8: {other:?}"))),
        },
        Some(CheckedTy::U16) => match arg {
            Value::U16(v) => Ok((Value::U16(*v), 1)),
            Value::U8(v) => Ok((Value::U16(*v as u16), 1)),
            Value::Bool(b) => Ok((Value::U16(u16::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for u16: {other:?}"))),
        },
        Some(CheckedTy::U32) => match arg {
            Value::U32(v) => Ok((Value::U32(*v), 1)),
            Value::U8(v) => Ok((Value::U32(*v as u32), 1)),
            Value::U16(v) => Ok((Value::U32(*v as u32), 1)),
            Value::Char(c) => Ok((Value::U32(*c as u32), 1)),
            Value::Bool(b) => Ok((Value::U32(u32::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for u32: {other:?}"))),
        },
        Some(CheckedTy::U64) => match arg {
            Value::U64(v) => Ok((Value::U64(*v), 1)),
            Value::U8(v) => Ok((Value::U64(*v as u64), 1)),
            Value::U16(v) => Ok((Value::U64(*v as u64), 1)),
            Value::U32(v) => Ok((Value::U64(*v as u64), 1)),
            Value::Char(c) => Ok((Value::U64((*c as u32) as u64), 1)),
            Value::Bool(b) => Ok((Value::U64(u64::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for u64: {other:?}"))),
        },
        Some(CheckedTy::U128) => match arg {
            Value::U128(v) => Ok((Value::U128(*v), 1)),
            Value::U8(v) => Ok((Value::U128(*v as u128), 1)),
            Value::U16(v) => Ok((Value::U128(*v as u128), 1)),
            Value::U32(v) => Ok((Value::U128(*v as u128), 1)),
            Value::U64(v) => Ok((Value::U128(*v as u128), 1)),
            Value::Char(c) => Ok((Value::U128((*c as u32) as u128), 1)),
            Value::Bool(b) => Ok((Value::U128(u128::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for u128: {other:?}"))),
        },
        Some(CheckedTy::Usize) => match arg {
            Value::Usize(v) => Ok((Value::Usize(*v), 1)),
            Value::U8(v) => Ok((Value::Usize(*v as u64), 1)),
            Value::U16(v) => Ok((Value::Usize(*v as u64), 1)),
            Value::Bool(b) => Ok((Value::Usize(u64::from(*b)), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for usize: {other:?}"))),
        },
        Some(CheckedTy::F32) => match arg {
            Value::I8(v) => Ok((Value::F32(*v as f32), 1)),
            Value::I16(v) => Ok((Value::F32(*v as f32), 1)),
            Value::U8(v) => Ok((Value::F32(*v as f32), 1)),
            Value::U16(v) => Ok((Value::F32(*v as f32), 1)),
            Value::F32(v) => Ok((Value::F32(*v), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for f32: {other:?}"))),
        },
        Some(CheckedTy::F64) => match arg {
            Value::I8(v) => Ok((Value::F64(*v as f64), 1)),
            Value::I16(v) => Ok((Value::F64(*v as f64), 1)),
            Value::I32(v) => Ok((Value::F64(*v as f64), 1)),
            Value::U8(v) => Ok((Value::F64(*v as f64), 1)),
            Value::U16(v) => Ok((Value::F64(*v as f64), 1)),
            Value::U32(v) => Ok((Value::F64(*v as f64), 1)),
            Value::F32(v) => Ok((Value::F64(*v as f64), 1)),
            Value::F64(v) => Ok((Value::F64(*v), 1)),
            other => Err(VmError::InvalidBytecode(format!("From<..> for f64: {other:?}"))),
        },
        _ => Ok((arg.clone(), 1)),
    }
}

pub fn value_to_grant(
    heap: &MeteredHeap,
    caps: &CapTable,
    val: &Value,
) -> Result<GrantVal, VmError> {
    match val {
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::Grant(g) => Ok(g.clone()),
            HeapObj::Box(inner) => value_to_grant(heap, caps, inner),
            other => Err(VmError::InvalidBytecode(format!(
                "expected Grant or Dir/FileCap, found {other:?}"
            ))),
        },
        Value::Cap(cid) => match caps.get(*cid)? {
            CapEntry::Dir {
                capability,
                root,
                writable,
                ..
            } => Ok(GrantVal::Dir {
                capability: capability.clone(),
                root: root.clone(),
                writable: *writable,
            }),
            CapEntry::FileCap {
                capability,
                path,
                writable,
                ..
            } => Ok(GrantVal::File {
                capability: capability.clone(),
                path: path.clone(),
                writable: *writable,
            }),
            CapEntry::VcRepo {
                repo,
                writable,
                ..
            } => Ok(GrantVal::Vc {
                repo: repo.clone(),
                rev: None,
                root: ".".to_string(),
                writable: *writable,
            }),
            CapEntry::VcTree {
                repo,
                rev,
                root,
                writable,
                ..
            } => Ok(GrantVal::Vc {
                repo: repo.clone(),
                rev: Some(rev.clone()),
                root: root.clone(),
                writable: *writable,
            }),
            other => Err(VmError::InvalidBytecode(format!(
                "capability {other:?} cannot convert to Grant"
            ))),
        },
        other => Err(VmError::InvalidBytecode(format!(
            "expected Grant or capability handle, found {other:?}"
        ))),
    }
}

fn read_opt_str_arg(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<Option<String>, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    let Value::Heap(hid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "expected Option<&str>, got {peeled:?}"
        )));
    };
    match heap.get(hid)? {
        HeapObj::Option(None) => Ok(None),
        HeapObj::Option(Some(inner)) => Ok(Some(read_str(module, heap, locals, inner)?.to_string())),
        other => Err(VmError::InvalidBytecode(format!(
            "expected Option<&str>, got {other:?}"
        ))),
    }
}

fn read_opt_bytes_arg(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<Option<Vec<u8>>, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    let Value::Heap(hid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "expected Option<&[u8]>, got {peeled:?}"
        )));
    };
    match heap.get(hid)? {
        HeapObj::Option(None) => Ok(None),
        HeapObj::Option(Some(inner)) => Ok(Some(read_bytes_arg(module, heap, locals, inner)?)),
        other => Err(VmError::InvalidBytecode(format!(
            "expected Option<&[u8]>, got {other:?}"
        ))),
    }
}

fn read_bytes_arg(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<Vec<u8>, VmError> {
    let rs = resolve_slice(module, heap, locals, val)?;
    let elems = read_slice_elems(module, heap, &rs)?;
    let mut out = Vec::with_capacity(elems.len());
    for e in elems {
        match e {
            Value::U8(b) => out.push(b),
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "expected byte u8 element, found {other:?}"
                )));
            }
        }
    }
    Ok(out)
}

pub fn read_json_arg(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<JsonValue, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    match peeled {
        Value::Heap(hid) => match heap.get(hid)? {
            HeapObj::Json(jr) => json_repr_to_std(heap, jr, 0),
            other => Err(VmError::InvalidBytecode(format!(
                "expected JsonValue, found {other:?}"
            ))),
        },
        Value::Ref(p) if matches!(p.root, PlaceRoot::StaticJsonNull) => Ok(JsonValue::Null),
        other => Err(VmError::InvalidBytecode(format!(
            "expected JsonValue, found {other:?}"
        ))),
    }
}

pub fn alloc_empty_exec_opts_gc(heap: &mut GcHeapMut<'_>) -> Result<Value, VmError> {
    let cwd_hid = heap.alloc(HeapObj::Option(None))?;
    let timeout_hid = heap.alloc(HeapObj::Option(None))?;
    let env_hid = heap.alloc(HeapObj::Option(None))?;
    let mut fields = BTreeMap::new();
    fields.insert("cwd".to_string(), Value::Heap(cwd_hid));
    fields.insert("timeout_ms".to_string(), Value::Heap(timeout_hid));
    fields.insert("env".to_string(), Value::Heap(env_hid));
    Ok(Value::Heap(heap.alloc(HeapObj::CapStruct {
        kind: CapTyKind::ExecOpts,
        fields,
    })?))
}

pub fn alloc_report_value(
    heap: &mut MeteredHeap,
    rep: &tine_std::cx::Report,
) -> Result<Value, VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    alloc_report_value_gc(&mut wrapped, rep)
}

pub fn alloc_report_value_gc(
    heap: &mut GcHeapMut<'_>,
    rep: &tine_std::cx::Report,
) -> Result<Value, VmError> {
    let sum_hid = heap.alloc_string(rep.summary.clone())?;
    let txt_hid = heap.alloc_string(rep.text.clone())?;
    let st_hid = heap.alloc_string(rep.status.clone())?;
    let data_val = std_json_to_heap(heap, &rep.data, 0)?;
    let mut fields = BTreeMap::new();
    fields.insert("found".to_string(), Value::Bool(rep.found));
    fields.insert("summary".to_string(), Value::Heap(sum_hid));
    fields.insert("text".to_string(), Value::Heap(txt_hid));
    fields.insert("status".to_string(), Value::Heap(st_hid));
    fields.insert("ok".to_string(), Value::Bool(rep.ok));
    fields.insert("data".to_string(), data_val);
    let hid = heap.alloc(HeapObj::CapStruct {
        kind: CapTyKind::Report,
        fields,
    })?;
    Ok(Value::Heap(hid))
}

/// Recursively builds a `Default::default()` value for any [`CheckedTy`].
pub fn construct_default_value(
    module: &BcModule,
    heap: &mut MeteredHeap,
    ty: &CheckedTy,
    depth: usize,
) -> Result<Value, VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    construct_default_value_gc(module, &mut wrapped, ty, depth)
}

/// GC-aware variant of [`construct_default_value`].
pub fn construct_default_value_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    ty: &CheckedTy,
    depth: usize,
) -> Result<Value, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match ty {
        CheckedTy::Unit => Ok(Value::Unit),
        CheckedTy::Bool => Ok(Value::Bool(false)),
        CheckedTy::Char => Ok(Value::Char('\0')),
        CheckedTy::I8 => Ok(Value::I8(0)),
        CheckedTy::I16 => Ok(Value::I16(0)),
        CheckedTy::I32 => Ok(Value::I32(0)),
        CheckedTy::I64 => Ok(Value::I64(0)),
        CheckedTy::I128 => Ok(Value::I128(0)),
        CheckedTy::Isize => Ok(Value::Isize(0)),
        CheckedTy::U8 => Ok(Value::U8(0)),
        CheckedTy::U16 => Ok(Value::U16(0)),
        CheckedTy::U32 => Ok(Value::U32(0)),
        CheckedTy::U64 => Ok(Value::U64(0)),
        CheckedTy::U128 => Ok(Value::U128(0)),
        CheckedTy::Usize => Ok(Value::Usize(0)),
        CheckedTy::F32 => Ok(Value::F32(0.0)),
        CheckedTy::F64 => Ok(Value::F64(0.0)),
        CheckedTy::String => Ok(Value::Heap(heap.alloc_string(String::new())?)),
        CheckedTy::Vec(_) => Ok(Value::Heap(heap.alloc(HeapObj::Vec(Vec::new()))?)),
        CheckedTy::Option(_) => Ok(Value::Heap(heap.alloc(HeapObj::Option(None))?)),
        CheckedTy::BTreeMap { .. } => Ok(Value::Heap(heap.alloc(HeapObj::BTreeMap(BTreeMap::new()))?)),
        CheckedTy::BTreeSet(_) => Ok(Value::Heap(heap.alloc(HeapObj::BTreeSet(BTreeMap::new()))?)),
        CheckedTy::HashMap { .. } => Ok(Value::Heap(heap.alloc(HeapObj::HashMap(DetHashMap::new()))?)),
        CheckedTy::HashSet(_) => Ok(Value::Heap(heap.alloc(HeapObj::HashSet(DetHashMap::new()))?)),
        CheckedTy::JsonValue => Ok(Value::Heap(heap.alloc(HeapObj::Json(JsonRepr::Null))?)),
        CheckedTy::FmtError => Ok(Value::FmtError),
        CheckedTy::Box(inner) => {
            let iv = construct_default_value(module, heap, inner, depth + 1)?;
            Ok(Value::Heap(heap.alloc(HeapObj::Box(iv))?))
        }
        CheckedTy::Rc(inner) => {
            let iv = construct_default_value(module, heap, inner, depth + 1)?;
            Ok(Value::Rc(heap.alloc(HeapObj::RcBox {
                val: Some(iv),
                strong: 1,
                weak: 0,
            })?))
        }
        CheckedTy::Weak(_) => Ok(Value::Weak(None)),
        CheckedTy::RefCell(inner) => {
            let iv = construct_default_value(module, heap, inner, depth + 1)?;
            Ok(Value::Heap(heap.alloc(HeapObj::RefCell {
                val: iv,
                borrow_state: 0,
            })?))
        }
        CheckedTy::Cell(inner) => {
            let iv = construct_default_value(module, heap, inner, depth + 1)?;
            Ok(Value::Heap(heap.alloc(HeapObj::Cell(iv))?))
        }
        CheckedTy::Tuple(elems) => {
            let mut vals = Vec::with_capacity(elems.len());
            for e in elems {
                vals.push(construct_default_value(module, heap, e, depth + 1)?);
            }
            Ok(Value::Heap(heap.alloc(HeapObj::Tuple(vals))?))
        }
        CheckedTy::Array { elem, len } => {
            let _ = heap.precheck_array_bytes(*len, SLOT_BYTES)?;
            let mut vals = Vec::with_capacity(*len);
            for _ in 0..*len {
                match construct_default_value_gc(module, heap, elem, depth + 1) {
                    Ok(v) => vals.push(v),
                    Err(e) => {
                        for v in vals {
                            let _ = heap.drop_value(v);
                        }
                        return Err(e);
                    }
                }
            }
            let hid = heap.alloc(HeapObj::Array(vals))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Struct(sid) => {
            let desc = module.structs.get(sid.0).ok_or_else(|| {
                VmError::InvalidBytecode(format!("invalid struct id {}", sid.0))
            })?;
            let mut vals = Vec::with_capacity(desc.field_tys.len());
            for fty in &desc.field_tys {
                vals.push(construct_default_value(module, heap, fty, depth + 1)?);
            }
            Ok(Value::Heap(heap.alloc(HeapObj::Struct {
                struct_id: sid.0 as u32,
                fields: vals,
            })?))
        }
        CheckedTy::Cap(CapTyKind::ExecOpts) => alloc_empty_exec_opts_gc(heap),
        other => Err(VmError::InvalidBytecode(format!(
            "cannot construct Default::default for {other:?}"
        ))),
    }
}

/// Allocates a source iterator node for `Op::IterMake`.
pub fn make_source_iter(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &dyn LocalReader,
    kind: &IterKind,
    src: &Value,
    extra: Option<&Value>,
) -> Result<(Value, u64), VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    make_source_iter_gc(module, &mut wrapped, locals, kind, src, extra)
}

/// GC-aware variant of [`make_source_iter`].
pub fn make_source_iter_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    kind: &IterKind,
    src: &Value,
    extra: Option<&Value>,
) -> Result<(Value, u64), VmError> {
    let node = match kind {
        IterKind::StrChars => {
            let rs = resolve_str(module, heap, locals, src)?;
            IterNode::StrChars {
                front: rs.start,
                back: rs.end,
                src: make_str_slice_from_resolved(&rs),
            }
        }
        IterKind::StrBytes => {
            let rs = resolve_str(module, heap, locals, src)?;
            IterNode::StrBytes {
                front: rs.start,
                back: rs.end,
                src: make_str_slice_from_resolved(&rs),
            }
        }
        IterKind::StrLines => {
            let rs = resolve_str(module, heap, locals, src)?;
            IterNode::StrLines {
                front: rs.start,
                back: rs.end,
                src: make_str_slice_from_resolved(&rs),
            }
        }
        IterKind::StrSplit => {
            let rs = resolve_str(module, heap, locals, src)?;
            let pat_val = extra.ok_or_else(|| {
                VmError::InvalidBytecode("StrSplit missing pattern register".into())
            })?;
            let pat = read_str_pattern(module, heap, locals, pat_val)?;
            IterNode::StrSplit {
                pos: rs.start,
                src: make_str_slice_from_resolved(&rs),
                pat,
                finished: false,
                empty_stage: 0,
            }
        }
        IterKind::StrSplitWhitespace => {
            let rs = resolve_str(module, heap, locals, src)?;
            IterNode::StrSplitWhitespace {
                front: rs.start,
                back: rs.end,
                src: make_str_slice_from_resolved(&rs),
            }
        }
        IterKind::VecIntoIter | IterKind::ArrayIntoIter => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            match peeled {
                Value::Heap(hid) => match heap.get(hid)? {
                    HeapObj::Vec(v) => {
                        let len = v.len();
                        let need = 32u64.saturating_add((len as u64).saturating_mul(SLOT_BYTES));
                        let iter_hid =
                            heap.alloc_with_cost(HeapObj::Iter(IterNode::Empty), need)?;
                        let items = match heap.get_mut(hid)? {
                            HeapObj::Vec(v) => std::mem::take(v),
                            _ => unreachable!(),
                        };
                        heap.shrink_slot_cost(hid)?;
                        *heap.get_mut(iter_hid)? = HeapObj::Iter(IterNode::VecIntoIter {
                            items,
                            front: 0,
                            back: len,
                        });
                        heap.sync_slot_cost(iter_hid)?;
                        return Ok((Value::Heap(iter_hid), 3));
                    }
                    HeapObj::Array(a) => {
                        let items = a.clone();
                        let len = items.len();
                        IterNode::VecIntoIter {
                            items,
                            front: 0,
                            back: len,
                        }
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "Vec/ArrayIntoIter on {other:?}"
                        )));
                    }
                },
                Value::Ref(ref p)
                    if *kind == IterKind::ArrayIntoIter
                        && matches!(p.root, PlaceRoot::StaticBytes(_)) =>
                {
                    let rs = resolve_slice(module, heap, locals, &peeled)?;
                    let items = read_slice_elems(module, heap, &rs)?;
                    let len = items.len();
                    IterNode::VecIntoIter {
                        items,
                        front: 0,
                        back: len,
                    }
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Vec/ArrayIntoIter on non-heap {other:?}"
                    )));
                }
            }
        }
        IterKind::SliceIter | IterKind::SliceIterMut => {
            let is_mut = *kind == IterKind::SliceIterMut;
            let rs = resolve_slice(module, heap, locals, src)?;
            let (source, start, end) = match rs {
                ResolvedSlice::HeapVec { hid, start, end, .. } => {
                    (SliceRootKind::HeapVec(hid), start, end)
                }
                ResolvedSlice::HeapArray { hid, start, end, .. } => {
                    (SliceRootKind::HeapArray(hid), start, end)
                }
                ResolvedSlice::StaticBytes {
                    pool_idx,
                    start,
                    end,
                } => (SliceRootKind::StaticBytes(pool_idx), start, end),
                ResolvedSlice::HeapStrBytes { hid, start, end } => {
                    (SliceRootKind::HeapStrBytes(hid), start, end)
                }
                ResolvedSlice::StaticStrBytes {
                    pool_idx,
                    start,
                    end,
                } => (SliceRootKind::StaticStrBytes(pool_idx), start, end),
            };
            IterNode::SliceIter {
                source,
                base_start: start,
                front: start,
                back: end,
                is_mut,
            }
        }
        IterKind::MapIter
        | IterKind::MapIterMut
        | IterKind::MapKeys
        | IterKind::MapValues
        | IterKind::MapValuesMut => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(map_hid) = peeled else {
                return Err(VmError::InvalidBytecode("MapIter on non-heap".into()));
            };
            let (keys, is_btree) = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => (m.keys().cloned().collect::<Vec<_>>(), true),
                HeapObj::HashMap(m) => (m.keys().cloned().collect::<Vec<_>>(), false),
                other => {
                    return Err(VmError::InvalidBytecode(format!("MapIter on {other:?}")));
                }
            };
            let mkind = match kind {
                IterKind::MapIter => MapIterKind::Iter,
                IterKind::MapIterMut => MapIterKind::IterMut,
                IterKind::MapKeys => MapIterKind::Keys,
                IterKind::MapValues => MapIterKind::Values,
                IterKind::MapValuesMut => MapIterKind::ValuesMut,
                _ => unreachable!(),
            };
            let len = keys.len();
            IterNode::MapIter {
                map_hid,
                keys,
                front: 0,
                back: len,
                is_btree,
                kind: mkind,
            }
        }
        IterKind::MapIntoIter | IterKind::MapIntoKeys | IterKind::MapIntoValues => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(map_hid) = peeled else {
                return Err(VmError::InvalidBytecode("MapIntoIter on non-heap".into()));
            };
            let len = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.len(),
                HeapObj::HashMap(m) => m.len(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "MapIntoIter on {other:?}"
                    )));
                }
            };
            let need = 32u64.saturating_add((len as u64).saturating_mul(MAP_ENTRY_BYTES));
            let iter_hid = heap.alloc_with_cost(HeapObj::Iter(IterNode::Empty), need)?;
            let entries: Vec<(Value, Value)> = match heap.get_mut(map_hid)? {
                HeapObj::BTreeMap(m) => std::mem::take(m).into_values().collect(),
                HeapObj::HashMap(m) => std::mem::take(m).into_iter().map(|(_, pair)| pair).collect(),
                _ => unreachable!(),
            };
            heap.shrink_slot_cost(map_hid)?;
            let mkind = match kind {
                IterKind::MapIntoIter => MapIntoKind::Entries,
                IterKind::MapIntoKeys => MapIntoKind::Keys,
                IterKind::MapIntoValues => MapIntoKind::Values,
                _ => unreachable!(),
            };
            let actual_len = entries.len();
            *heap.get_mut(iter_hid)? = HeapObj::Iter(IterNode::MapIntoIter {
                entries,
                front: 0,
                back: actual_len,
                kind: mkind,
            });
            heap.sync_slot_cost(iter_hid)?;
            return Ok((Value::Heap(iter_hid), 3));
        }
        IterKind::SetIter => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(set_hid) = peeled else {
                return Err(VmError::InvalidBytecode("SetIter on non-heap".into()));
            };
            let (keys, is_btree) = match heap.get(set_hid)? {
                HeapObj::BTreeSet(s) => (s.keys().cloned().collect::<Vec<_>>(), true),
                HeapObj::HashSet(s) => (s.keys().cloned().collect::<Vec<_>>(), false),
                other => {
                    return Err(VmError::InvalidBytecode(format!("SetIter on {other:?}")));
                }
            };
            let len = keys.len();
            IterNode::SetIter {
                set_hid,
                keys,
                front: 0,
                back: len,
                is_btree,
            }
        }
        IterKind::SetIntoIter => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(set_hid) = peeled else {
                return Err(VmError::InvalidBytecode("SetIntoIter on non-heap".into()));
            };
            let len = match heap.get(set_hid)? {
                HeapObj::BTreeSet(s) => s.len(),
                HeapObj::HashSet(s) => s.len(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "SetIntoIter on {other:?}"
                    )));
                }
            };
            let need = 32u64.saturating_add((len as u64).saturating_mul(SLOT_BYTES));
            let iter_hid = heap.alloc_with_cost(HeapObj::Iter(IterNode::Empty), need)?;
            let items: Vec<Value> = match heap.get_mut(set_hid)? {
                HeapObj::BTreeSet(s) => std::mem::take(s).into_values().collect(),
                HeapObj::HashSet(s) => std::mem::take(s).into_iter().map(|(_, v)| v).collect(),
                _ => unreachable!(),
            };
            heap.shrink_slot_cost(set_hid)?;
            let actual_len = items.len();
            *heap.get_mut(iter_hid)? = HeapObj::Iter(IterNode::SetIntoIter {
                items,
                front: 0,
                back: actual_len,
            });
            heap.sync_slot_cost(iter_hid)?;
            return Ok((Value::Heap(iter_hid), 3));
        }
        IterKind::OptionIter => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(opt_hid) = peeled else {
                return Err(VmError::InvalidBytecode("OptionIter on non-heap".into()));
            };
            let is_mut = matches!(src, Value::Ref(p) if p.is_mut);
            IterNode::OptionIter {
                opt_hid,
                yielded: false,
                is_mut,
            }
        }
        IterKind::OptionIntoIter => {
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(opt_hid) = peeled else {
                return Err(VmError::InvalidBytecode("OptionIntoIter on non-heap".into()));
            };
            let item = match heap.get(opt_hid)? {
                HeapObj::Option(o) => o.clone(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "OptionIntoIter on {other:?}"
                    )));
                }
            };
            IterNode::OptionIntoIter { item }
        }
        IterKind::Range | IterKind::RangeInclusive => {
            let inclusive = *kind == IterKind::RangeInclusive;
            let peeled = peel_ref_or_box(module, heap, locals, src)?;
            let Value::Heap(rhid) = peeled else {
                return Err(VmError::InvalidBytecode("Range iter on non-heap".into()));
            };
            let (start_v, end_v) = match heap.get(rhid)? {
                HeapObj::Range { start, end, .. } => (start.clone(), end.clone()),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Range iter on {other:?}"
                    )));
                }
            };
            let Some(sv) = start_v else {
                return Err(VmError::InvalidBytecode("open-start range not iterable".into()));
            };
            let Some(ev) = end_v else {
                return Err(VmError::InvalidBytecode("open-end range not iterable".into()));
            };
            let (cur_front, ty) = scalar_int_val(&sv)?;
            let (raw_end, _) = scalar_int_val(&ev)?;
            if ty == tine_bc::ScalarTy::U128 {
                let fu = cur_front as u128;
                let eu = raw_end as u128;
                if !inclusive {
                    let empty = fu >= eu;
                    let cur_back = if empty { fu } else { eu - 1 } as i128;
                    IterNode::Range {
                        cur_front,
                        cur_back,
                        ty,
                        empty,
                    }
                } else {
                    let empty = fu > eu;
                    IterNode::Range {
                        cur_front,
                        cur_back: raw_end,
                        ty,
                        empty,
                    }
                }
            } else if !inclusive {
                let empty = cur_front >= raw_end;
                let cur_back = if empty { cur_front } else { raw_end - 1 };
                IterNode::Range {
                    cur_front,
                    cur_back,
                    ty,
                    empty,
                }
            } else {
                let empty = cur_front > raw_end;
                IterNode::Range {
                    cur_front,
                    cur_back: raw_end,
                    ty,
                    empty,
                }
            }
        }
        IterKind::UserIter => {
            let state = peel_ref_or_box(module, heap, locals, src)?;
            let (next_fn, next_back_fn, len_fn) = match &state {
                Value::Heap(hid) => match heap.get(*hid)? {
                    HeapObj::Struct { struct_id, .. } => {
                        let s = &module.structs[*struct_id as usize];
                        (s.iter_next_fn, s.iter_next_back_fn, s.iter_len_fn)
                    }
                    HeapObj::Enum { enum_id, .. } => {
                        let e = &module.enums[*enum_id as usize];
                        (e.iter_next_fn, e.iter_next_back_fn, e.iter_len_fn)
                    }
                    other => {
                        return Err(VmError::InvalidBytecode(format!(
                            "UserIter on non-struct/enum {other:?}"
                        )));
                    }
                },
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "UserIter on non-heap {other:?}"
                    )));
                }
            };
            let next_fn = next_fn.ok_or_else(|| {
                VmError::InvalidBytecode("UserIter target lacks iter_next_fn".into())
            })?;
            IterNode::UserIter {
                state,
                next_fn,
                next_back_fn,
                len_fn,
            }
        }
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "unsupported IterMake kind {other:?}"
            )));
        }
    };
    let hid = heap.alloc(HeapObj::Iter(node))?;
    Ok((Value::Heap(hid), 3))
}

fn scalar_int_val(val: &Value) -> Result<(i128, tine_bc::ScalarTy), VmError> {
    use tine_bc::ScalarTy;
    match val {
        Value::I8(v) => Ok((*v as i128, ScalarTy::I8)),
        Value::I16(v) => Ok((*v as i128, ScalarTy::I16)),
        Value::I32(v) => Ok((*v as i128, ScalarTy::I32)),
        Value::I64(v) => Ok((*v as i128, ScalarTy::I64)),
        Value::I128(v) => Ok((*v, ScalarTy::I128)),
        Value::Isize(v) => Ok((*v as i128, ScalarTy::Isize)),
        Value::U8(v) => Ok((*v as i128, ScalarTy::U8)),
        Value::U16(v) => Ok((*v as i128, ScalarTy::U16)),
        Value::U32(v) => Ok((*v as i128, ScalarTy::U32)),
        Value::U64(v) => Ok((*v as i128, ScalarTy::U64)),
        Value::U128(v) => Ok((*v as i128, ScalarTy::U128)),
        Value::Usize(v) => Ok((*v as i128, ScalarTy::Usize)),
        Value::Char(c) => Ok(((*c as u32) as i128, ScalarTy::Char)),
        other => Err(VmError::InvalidBytecode(format!(
            "expected scalar integer for range bound, got {other:?}"
        ))),
    }
}

/// Allocates an adapter iterator node for `Op::IterAdapt`.
pub fn make_adapt_iter(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &dyn LocalReader,
    kind: &IterKind,
    inner_val: &Value,
    arg_val: Option<&Value>,
) -> Result<(Value, u64), VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    make_adapt_iter_gc(module, &mut wrapped, locals, kind, inner_val, arg_val)
}

/// GC-aware variant of [`make_adapt_iter`].
pub fn make_adapt_iter_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    kind: &IterKind,
    inner_val: &Value,
    arg_val: Option<&Value>,
) -> Result<(Value, u64), VmError> {
    let inner_hid = extract_iter_hid(module, heap, locals, inner_val)?;
    let node = match kind {
        IterKind::Map => IterNode::Map {
            inner: inner_hid,
            func: arg_val
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Map adapter missing closure".into()))?,
        },
        IterKind::Filter => IterNode::Filter {
            inner: inner_hid,
            pred: arg_val
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Filter adapter missing closure".into()))?,
            pending_item: None,
        },
        IterKind::FilterMap => IterNode::FilterMap {
            inner: inner_hid,
            func: arg_val.cloned().ok_or_else(|| {
                VmError::InvalidBytecode("FilterMap adapter missing closure".into())
            })?,
        },
        IterKind::FlatMap => IterNode::FlatMap {
            inner: inner_hid,
            func: arg_val.cloned().ok_or_else(|| {
                VmError::InvalidBytecode("FlatMap adapter missing closure".into())
            })?,
            current_sub: None,
        },
        IterKind::Flatten => IterNode::Flatten {
            inner: inner_hid,
            current_sub: None,
        },
        IterKind::Enumerate => IterNode::Enumerate {
            inner: inner_hid,
            count: 0,
        },
        IterKind::Zip => {
            let right_val = arg_val
                .ok_or_else(|| VmError::InvalidBytecode("Zip adapter missing right iter".into()))?;
            let right_hid = extract_iter_hid(module, heap, locals, right_val)?;
            IterNode::Zip {
                left: inner_hid,
                right: right_hid,
            }
        }
        IterKind::Chain => {
            let second_val = arg_val.ok_or_else(|| {
                VmError::InvalidBytecode("Chain adapter missing second iter".into())
            })?;
            let second_hid = extract_iter_hid(module, heap, locals, second_val)?;
            IterNode::Chain {
                first: inner_hid,
                second: second_hid,
                first_done: false,
                second_done: false,
            }
        }
        IterKind::Take => {
            let rem = as_usize_arg(
                arg_val.ok_or_else(|| VmError::InvalidBytecode("Take missing count".into()))?,
                "take",
            )?;
            IterNode::Take {
                inner: inner_hid,
                remaining: rem,
            }
        }
        IterKind::Skip => {
            let rem = as_usize_arg(
                arg_val.ok_or_else(|| VmError::InvalidBytecode("Skip missing count".into()))?,
                "skip",
            )?;
            IterNode::Skip {
                inner: inner_hid,
                remaining: rem,
            }
        }
        IterKind::Rev => IterNode::Rev { inner: inner_hid },
        IterKind::Peekable => IterNode::Peekable {
            inner: inner_hid,
            peeked: None,
        },
        IterKind::Copied => IterNode::Copied { inner: inner_hid },
        IterKind::Cloned => IterNode::Cloned { inner: inner_hid },
        IterKind::Inspect => IterNode::Inspect {
            inner: inner_hid,
            func: arg_val.cloned().ok_or_else(|| {
                VmError::InvalidBytecode("Inspect adapter missing closure".into())
            })?,
            pending_item: None,
        },
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "unsupported IterAdapt kind {other:?}"
            )));
        }
    };
    let hid = heap.alloc(HeapObj::Iter(node))?;
    Ok((Value::Heap(hid), 2))
}

fn extract_iter_hid(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<HeapId, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    match peeled {
        Value::Heap(hid) if matches!(heap.get(hid)?, HeapObj::Iter(_)) => Ok(hid),
        other => Err(VmError::InvalidBytecode(format!(
            "expected Iter heap object, got {other:?}"
        ))),
    }
}

/// Evaluates `Op::CallMethod` synchronously or returns a continuation action for closures/sorting.
#[allow(clippy::too_many_arguments)]
pub fn eval_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut MeteredHeap,
    locals: &mut L,
    caps: &CapTable,
    owner: &str,
    method: &str,
    type_args: &[CheckedTy],
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    eval_method_gc(
        module,
        &mut wrapped,
        locals,
        caps,
        owner,
        method,
        type_args,
        receiver,
        args,
    )
}

/// GC-aware variant of [`eval_method`].
#[allow(clippy::too_many_arguments)]
pub fn eval_method_gc<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    caps: &CapTable,
    owner: &str,
    method: &str,
    type_args: &[CheckedTy],
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    match owner {
        "ToString" if method == "to_string" => {
            if value_needs_vm_format(module, heap, locals, receiver, true, 0)? {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::WriteStringReg { dst: 0 },
                    val: receiver.clone(),
                    spec: FormatSpec {
                        mode: FormatMode::Display,
                        raw_spec: String::new(),
                    },
                    fuel: 4,
                });
            }
            let s = format_display(module, heap, locals, receiver)?;
            let fuel = 3 + (s.len() as u64) / 16;
            let hid = heap.alloc_string(s)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "Formatter" => eval_formatter_method(module, heap, locals, method, receiver, args),
        "DebugStruct" | "DebugTuple" | "DebugList" | "DebugSet" | "DebugMap" => {
            eval_debug_builder_method(module, heap, locals, owner, method, receiver, args)
        }
        "Error" if method == "source" => {
            eval_error_source_method(module, heap, locals, receiver)
        }
        "Ord" if method == "cmp" => {
            let ord = val_cmp(module, heap, locals, receiver, &args[0])?;
            Ok(MethodAction::Done {
                val: Value::Ordering(OrderingVal::from(ord)),
                fuel: 4,
            })
        }
        "PartialOrd" if method == "partial_cmp" => {
            let ord = val_partial_cmp(module, heap, locals, receiver, &args[0], 0)?;
            let hid = heap.alloc(HeapObj::Option(
                ord.map(|o| Value::Ordering(OrderingVal::from(o))),
            ))?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel: 4,
            })
        }
        "String" => eval_string_method(module, heap, locals, method, type_args, receiver, args),
        "str" => eval_str_method(module, heap, locals, method, type_args, receiver, args),
        "Vec" => eval_vec_method(module, heap, locals, method, receiver, args),
        "Slice" => eval_slice_method(module, heap, locals, method, receiver, args),
        "Option" => eval_option_method(module, heap, locals, method, receiver, args),
        "Result" => eval_result_method(module, heap, locals, method, receiver, args),
        "BTreeMap" | "HashMap" => {
            eval_map_method(module, heap, locals, owner == "BTreeMap", method, receiver, args)
        }
        "MapEntry" => eval_map_entry_method(module, heap, locals, method, type_args, receiver, args),
        "BTreeSet" | "HashSet" => {
            eval_set_method(module, heap, locals, owner == "BTreeSet", method, receiver, args)
        }
        "JsonValue" => eval_json_method(module, heap, locals, method, receiver, args),
        "Regex" => eval_regex_method(module, heap, locals, method, receiver, args),
        "Captures" => eval_captures_method(module, heap, locals, method, receiver, args),
        "Range" => eval_range_method(module, heap, locals, method, receiver, args),
        "Ordering" => eval_ordering_method(module, heap, locals, method, receiver, args),
        "bool" => eval_bool_method(module, heap, locals, method, receiver, args),
        "char" => eval_char_method(module, heap, locals, method, receiver, args),
        "f32" => eval_f32_method(module, heap, locals, method, receiver, args),
        "f64" => eval_f64_method(module, heap, locals, method, receiver, args),
        "int" => eval_int_method(module, heap, locals, method, receiver, args),
        "Rc" => eval_rc_method(module, heap, locals, method, receiver),
        "Weak" => eval_weak_method(module, heap, locals, method, receiver),
        "RefCell" => eval_refcell_method(module, heap, locals, method, receiver, args),
        "Cell" => eval_cell_method(module, heap, locals, method, receiver, args),
        "BorrowError" => eval_borrow_error_method(module, heap, locals, method, receiver),
        "Grant" => {
            // Ensure Caps unused warning is not triggered
            let _ = caps;
            Err(VmError::InvalidBytecode(format!(
                "unsupported Grant method `{method}`"
            )))
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown builtin method `{owner}::{method}`"
        ))),
    }
}

fn debug_spec(alternate: bool) -> FormatSpec {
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

fn append_to_fmt_buf_ok(
    heap: &mut GcHeapMut<'_>,
    fmt_hid: HeapId,
    add: &str,
) -> Result<Value, VmError> {
    let slot_info = heap.slots.get(fmt_hid.0 as usize).ok_or_else(|| {
        VmError::InvalidBytecode(format!("invalid HeapId({})", fmt_hid.0))
    })?;
    if !matches!(slot_info.obj, HeapObj::Formatter(_)) {
        return Err(VmError::InvalidBytecode(format!(
            "expected Formatter, got {:?}",
            slot_info.obj
        )));
    }
    let add_bytes = add.len() as u64;
    let new_actual = slot_info.obj.estimated_bytes().saturating_add(add_bytes);
    let growth_delta = new_actual.saturating_sub(slot_info.byte_cost);
    heap.precheck_bytes(
        growth_delta
            .saturating_add(BASE_OBJ_BYTES)
            .saturating_add(SLOT_BYTES),
    )?;
    if !add.is_empty() {
        heap.ensure_growth(fmt_hid, add_bytes)?;
    }
    let ok_res = alloc_result_ok(heap, Value::Unit)?;
    let HeapObj::Formatter(st) = heap.get_mut(fmt_hid)? else {
        unreachable!();
    };
    st.buf.push_str(add);
    heap.sync_slot_cost(fmt_hid)?;
    Ok(ok_res)
}

fn eval_formatter_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let fmt_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
    match method {
        "write_str" => {
            let s = read_str(module, heap, locals, &args[0])?.to_string();
            let fuel = 2 + (s.len() as u64) / 16;
            let ok_res = append_to_fmt_buf_ok(heap, fmt_hid, &s)?;
            Ok(MethodAction::Done {
                val: ok_res,
                fuel,
            })
        }
        "write_char" => {
            let Value::Char(c) = args[0] else {
                return Err(VmError::InvalidBytecode(
                    "Formatter::write_char expects char".into(),
                ));
            };
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf);
            let ok_res = append_to_fmt_buf_ok(heap, fmt_hid, s)?;
            Ok(MethodAction::Done {
                val: ok_res,
                fuel: 2,
            })
        }
        "pad" => {
            let s = read_str(module, heap, locals, &args[0])?.to_string();
            let padded = {
                let HeapObj::Formatter(st) = heap.get(fmt_hid)? else {
                    return Err(VmError::InvalidBytecode("expected Formatter".into()));
                };
                format_pad_str(&s, st)
            };
            let fuel = 3 + (padded.len() as u64) / 16;
            let ok_res = append_to_fmt_buf_ok(heap, fmt_hid, &padded)?;
            Ok(MethodAction::Done {
                val: ok_res,
                fuel,
            })
        }
        "width" => {
            let w = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.width.map(|v| Value::Usize(v as u64)),
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            let hid = heap.alloc(HeapObj::Option(w))?;
            Ok(MethodAction::Done { val: Value::Heap(hid), fuel: 1 })
        }
        "precision" => {
            let p = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.precision.map(|v| Value::Usize(v as u64)),
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            let hid = heap.alloc(HeapObj::Option(p))?;
            Ok(MethodAction::Done { val: Value::Heap(hid), fuel: 1 })
        }
        "fill" => {
            let c = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.fill,
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            Ok(MethodAction::Done { val: Value::Char(c), fuel: 1 })
        }
        "align" => {
            let al = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.align.map(Value::FmtAlignment),
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            let hid = heap.alloc(HeapObj::Option(al))?;
            Ok(MethodAction::Done { val: Value::Heap(hid), fuel: 1 })
        }
        "alternate" => {
            let b = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.alternate,
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            Ok(MethodAction::Done { val: Value::Bool(b), fuel: 1 })
        }
        "sign_plus" => {
            let b = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.sign_plus,
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            Ok(MethodAction::Done { val: Value::Bool(b), fuel: 1 })
        }
        "sign_aware_zero_pad" => {
            let b = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.sign_zero,
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            Ok(MethodAction::Done { val: Value::Bool(b), fuel: 1 })
        }
        "debug_struct" | "debug_tuple" | "debug_list" | "debug_set" | "debug_map" => {
            let (kind, name) = match method {
                "debug_struct" => (
                    DebugBuilderKind::Struct,
                    read_str(module, heap, locals, &args[0])?.to_string(),
                ),
                "debug_tuple" => (
                    DebugBuilderKind::Tuple,
                    read_str(module, heap, locals, &args[0])?.to_string(),
                ),
                "debug_list" => (DebugBuilderKind::List, String::new()),
                "debug_set" => (DebugBuilderKind::Set, String::new()),
                "debug_map" => (DebugBuilderKind::Map, String::new()),
                _ => unreachable!(),
            };
            let alternate = match heap.get(fmt_hid)? {
                HeapObj::Formatter(st) => st.alternate,
                other => return Err(VmError::InvalidBytecode(format!("expected Formatter, got {other:?}"))),
            };
            let bhid = heap.alloc(HeapObj::DebugBuilder(DebugBuilderState {
                kind,
                fmt_hid,
                name,
                entries: Vec::new(),
                pending_key: None,
                non_exhaustive: false,
                alternate,
            }))?;
            Ok(MethodAction::Done {
                val: Value::Heap(bhid),
                fuel: 3,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unsupported Formatter method `{method}`"
        ))),
    }
}

fn format_debug_sync(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    val: &Value,
    alternate: bool,
) -> Result<String, VmError> {
    if alternate {
        format_debug_pretty(module, heap, locals, val)
    } else {
        format_debug(module, heap, locals, val)
    }
}

fn ensure_iter_hid_from_val(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    val: &Value,
) -> Result<HeapId, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, val)?;
    match peeled {
        Value::Heap(hid) => match heap.get(hid)? {
            HeapObj::Iter(_) => Ok(hid),
            HeapObj::Struct { .. } | HeapObj::Enum { .. } => {
                let (iv, _) = make_source_iter(module, heap, locals, &IterKind::UserIter, val, None)?;
                extract_iter_hid(module, heap, locals, &iv)
            }
            HeapObj::Vec(_) => {
                let (iv, _) = make_source_iter(module, heap, locals, &IterKind::VecIntoIter, val, None)?;
                extract_iter_hid(module, heap, locals, &iv)
            }
            HeapObj::Array(_) => {
                let (iv, _) = make_source_iter(module, heap, locals, &IterKind::ArrayIntoIter, val, None)?;
                extract_iter_hid(module, heap, locals, &iv)
            }
            HeapObj::BTreeMap(_) | HeapObj::HashMap(_) => {
                let (iv, _) = make_source_iter(module, heap, locals, &IterKind::MapIntoIter, val, None)?;
                extract_iter_hid(module, heap, locals, &iv)
            }
            HeapObj::BTreeSet(_) | HeapObj::HashSet(_) => {
                let (iv, _) = make_source_iter(module, heap, locals, &IterKind::SetIntoIter, val, None)?;
                extract_iter_hid(module, heap, locals, &iv)
            }
            other => Err(VmError::InvalidBytecode(format!(
                "expected iterator for Debug::entries, got {other:?}"
            ))),
        },
        other => Err(VmError::InvalidBytecode(format!(
            "expected iterator for Debug::entries, got {other:?}"
        ))),
    }
}

fn eval_debug_builder_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    owner: &str,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let builder_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
    let alternate = match heap.get(builder_hid)? {
        HeapObj::DebugBuilder(st) => st.alternate,
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "expected DebugBuilder, got {other:?}"
            )));
        }
    };
    match (owner, method) {
        ("DebugStruct", "field") => {
            let name = read_str(module, heap, locals, &args[0])?.to_string();
            if value_needs_vm_format(module, heap, locals, &args[1], false, 0)? {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugStructField {
                        builder_hid,
                        field_name: name,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[1].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let val_str = format_debug_sync(module, heap, locals, &args[1], alternate)?;
            let fuel = 3 + (val_str.len() as u64) / 16;
            let add_bytes = (name.len() + val_str.len() + 32) as u64;
            heap.ensure_growth(builder_hid, add_bytes)?;
            match heap.get_mut(builder_hid)? {
                HeapObj::DebugBuilder(st) => st.entries.push((Some(name), val_str)),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(builder_hid)?;
            Ok(MethodAction::Done {
                val: receiver.clone(),
                fuel,
            })
        }
        ("DebugTuple", "field") => {
            if value_needs_vm_format(module, heap, locals, &args[0], false, 0)? {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugTupleField {
                        builder_hid,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[0].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let val_str = format_debug_sync(module, heap, locals, &args[0], alternate)?;
            let fuel = 3 + (val_str.len() as u64) / 16;
            heap.ensure_growth(builder_hid, (val_str.len() + 32) as u64)?;
            match heap.get_mut(builder_hid)? {
                HeapObj::DebugBuilder(st) => st.entries.push((None, val_str)),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(builder_hid)?;
            Ok(MethodAction::Done {
                val: receiver.clone(),
                fuel,
            })
        }
        ("DebugList" | "DebugSet", "entry") => {
            if value_needs_vm_format(module, heap, locals, &args[0], false, 0)? {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugListOrSetEntry {
                        builder_hid,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[0].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let val_str = format_debug_sync(module, heap, locals, &args[0], alternate)?;
            let fuel = 3 + (val_str.len() as u64) / 16;
            heap.ensure_growth(builder_hid, (val_str.len() + 32) as u64)?;
            match heap.get_mut(builder_hid)? {
                HeapObj::DebugBuilder(st) => st.entries.push((None, val_str)),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(builder_hid)?;
            Ok(MethodAction::Done {
                val: receiver.clone(),
                fuel,
            })
        }
        ("DebugList" | "DebugSet" | "DebugMap", "entries") => {
            let iter_hid = ensure_iter_hid_from_val(module, heap, locals, &args[0])?;
            Ok(MethodAction::StartDebugEntries {
                builder_hid,
                iter_hid,
                is_map: owner == "DebugMap",
                alternate,
                ret_ref: receiver.clone(),
                fuel: 4,
            })
        }
        ("DebugMap", "key") => {
            if value_needs_vm_format(module, heap, locals, &args[0], false, 0)? {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugMapKey {
                        builder_hid,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[0].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let key_str = format_debug_sync(module, heap, locals, &args[0], alternate)?;
            let fuel = 3 + (key_str.len() as u64) / 16;
            heap.ensure_growth(builder_hid, (key_str.len() + 16) as u64)?;
            match heap.get_mut(builder_hid)? {
                HeapObj::DebugBuilder(st) => st.pending_key = Some(key_str),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(builder_hid)?;
            Ok(MethodAction::Done {
                val: receiver.clone(),
                fuel,
            })
        }
        ("DebugMap", "value") => {
            if value_needs_vm_format(module, heap, locals, &args[0], false, 0)? {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugMapValue {
                        builder_hid,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[0].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let val_str = format_debug_sync(module, heap, locals, &args[0], alternate)?;
            let fuel = 3 + (val_str.len() as u64) / 16;
            heap.ensure_growth(builder_hid, (val_str.len() + 32) as u64)?;
            match heap.get_mut(builder_hid)? {
                HeapObj::DebugBuilder(st) => {
                    let k = st.pending_key.take();
                    st.entries.push((k, val_str));
                }
                _ => unreachable!(),
            }
            heap.sync_slot_cost(builder_hid)?;
            Ok(MethodAction::Done {
                val: receiver.clone(),
                fuel,
            })
        }
        ("DebugMap", "entry") => {
            let k_needs = value_needs_vm_format(module, heap, locals, &args[0], false, 0)?;
            let v_needs = value_needs_vm_format(module, heap, locals, &args[1], false, 0)?;
            if k_needs {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugMapEntry {
                        builder_hid,
                        key_str: None,
                        val_v: args[1].clone(),
                        alternate,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[0].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let key_str = format_debug_sync(module, heap, locals, &args[0], alternate)?;
            if v_needs {
                return Ok(MethodAction::StartFormatSingle {
                    finish: FormatFinishTarget::DebugMapEntry {
                        builder_hid,
                        key_str: Some(key_str),
                        val_v: args[1].clone(),
                        alternate,
                        ret_ref: receiver.clone(),
                        dst: 0,
                    },
                    val: args[1].clone(),
                    spec: debug_spec(alternate),
                    fuel: 4,
                });
            }
            let val_str = format_debug_sync(module, heap, locals, &args[1], alternate)?;
            let fuel = 4 + ((key_str.len() + val_str.len()) as u64) / 16;
            heap.ensure_growth(builder_hid, (key_str.len() + val_str.len() + 32) as u64)?;
            match heap.get_mut(builder_hid)? {
                HeapObj::DebugBuilder(st) => st.entries.push((Some(key_str), val_str)),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(builder_hid)?;
            Ok(MethodAction::Done {
                val: receiver.clone(),
                fuel,
            })
        }
        (_, "finish" | "finish_non_exhaustive") => {
            let non_exhaustive_call = method == "finish_non_exhaustive";
            let (kind, fmt_hid, rendered) = match heap.get(builder_hid)? {
                HeapObj::DebugBuilder(st) => {
                    let s = render_debug_builder(
                        st.kind,
                        &st.name,
                        &st.entries,
                        st.non_exhaustive || non_exhaustive_call,
                        st.alternate,
                    );
                    (st.kind, st.fmt_hid, s)
                }
                _ => unreachable!(),
            };
            let _ = kind;
            let fuel = 4 + (rendered.len() as u64) / 16;
            let ok_res = append_to_fmt_buf_ok(heap, fmt_hid, &rendered)?;
            Ok(MethodAction::Done {
                val: ok_res,
                fuel,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unsupported `{owner}::{method}`"
        ))),
    }
}

fn eval_error_source_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    receiver: &Value,
) -> Result<MethodAction, VmError> {
    let mut cur = receiver.clone();
    for _ in 0..32 {
        match cur {
            Value::Ref(p) => cur = read_place_value(module, heap, locals, &p)?,
            Value::Heap(hid) => match heap.get(hid)? {
                HeapObj::Box(inner) | HeapObj::DynError(inner) => cur = inner.clone(),
                HeapObj::DynTrait { box_hid, .. } => cur = Value::Heap(*box_hid),
                HeapObj::Struct { struct_id, .. } => {
                    if let Some(fn_idx) = module
                        .structs
                        .get(*struct_id as usize)
                        .and_then(|s| s.error_source_fn)
                    {
                        return Ok(MethodAction::CallUserFn {
                            fn_idx,
                            args: vec![Value::Ref(Place::heap(hid, false))],
                            fuel: 3,
                        });
                    }
                    break;
                }
                HeapObj::Enum { enum_id, .. } => {
                    if let Some(fn_idx) = module
                        .enums
                        .get(*enum_id as usize)
                        .and_then(|e| e.error_source_fn)
                    {
                        return Ok(MethodAction::CallUserFn {
                            fn_idx,
                            args: vec![Value::Ref(Place::heap(hid, false))],
                            fuel: 3,
                        });
                    }
                    break;
                }
                _ => break,
            },
            _ => break,
        }
    }
    let none_hid = heap.alloc(HeapObj::Option(None))?;
    Ok(MethodAction::Done {
        val: Value::Heap(none_hid),
        fuel: 2,
    })
}

fn eval_string_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    type_args: &[CheckedTy],
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    match method {
        "push" => {
            let Value::Char(c) = args[0] else {
                return Err(VmError::InvalidBytecode("String::push expects char".into()));
            };
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            heap.ensure_growth(hid, c.len_utf8() as u64)?;
            match heap.get_mut(hid)? {
                HeapObj::String(s) => s.push(c),
                other => return Err(VmError::InvalidBytecode(format!("expected String, got {other:?}"))),
            }
            heap.sync_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "push_str" => {
            let add_str = read_str(module, heap, locals, &args[0])?.to_string();
            let add_len = add_str.len() as u64;
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            heap.ensure_growth(hid, add_len)?;
            match heap.get_mut(hid)? {
                HeapObj::String(s) => s.push_str(&add_str),
                other => return Err(VmError::InvalidBytecode(format!("expected String, got {other:?}"))),
            }
            heap.sync_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2 + add_len / 16,
            })
        }
        "pop" => {
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            if !matches!(heap.get(hid)?, HeapObj::String(_)) {
                return Err(VmError::InvalidBytecode("expected String".into()));
            }
            let ohid = heap.alloc(HeapObj::Option(None))?;
            let ch = match heap.get_mut(hid)? {
                HeapObj::String(s) => s.pop(),
                _ => unreachable!(),
            };
            *heap.get_mut(ohid)? = HeapObj::Option(ch.map(Value::Char));
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel: 2,
            })
        }
        "clear" => {
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            match heap.get_mut(hid)? {
                HeapObj::String(s) => s.clear(),
                other => return Err(VmError::InvalidBytecode(format!("expected String, got {other:?}"))),
            }
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "truncate" => {
            let new_len = as_usize_arg(&args[0], "String::truncate")?;
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            match heap.get_mut(hid)? {
                HeapObj::String(s) => {
                    if new_len < s.len() {
                        if !s.is_char_boundary(new_len) {
                            return Err(vm_panic("assertion failed: self.is_char_boundary(new_len)"));
                        }
                        s.truncate(new_len);
                    }
                }
                other => return Err(VmError::InvalidBytecode(format!("expected String, got {other:?}"))),
            }
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "as_str" | "as_mut_str" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            Ok(MethodAction::Done {
                val: Value::Ref(Place {
                    root: rs.root,
                    proj: if rs.start == 0 {
                        Vec::new()
                    } else {
                        vec![Projection::SliceRange {
                            start: rs.start,
                            end: rs.end,
                        }]
                    },
                    is_mut: method == "as_mut_str",
                }),
                fuel: 1,
            })
        }
        "into_bytes" => {
            let bytes: Vec<u8> = read_str(module, heap, locals, receiver)?.as_bytes().to_vec();
            let _ = heap.precheck_array_bytes(bytes.len(), SLOT_BYTES)?;
            let fuel = 3 + (bytes.len() as u64) / 16;
            let vals: Vec<Value> = bytes.into_iter().map(Value::U8).collect();
            let vhid = heap.alloc(HeapObj::Vec(vals))?;
            Ok(MethodAction::Done {
                val: Value::Heap(vhid),
                fuel,
            })
        }
        "to_owned" => {
            let s = read_str(module, heap, locals, receiver)?.to_string();
            let fuel = 2 + (s.len() as u64) / 16;
            let hid = heap.alloc_string(s)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        _ => eval_str_method(module, heap, locals, method, type_args, receiver, args),
    }
}

fn eval_str_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    method: &str,
    type_args: &[CheckedTy],
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    match method {
        "len" => {
            let s = read_str(module, heap, locals, receiver)?;
            Ok(MethodAction::Done {
                val: Value::Usize(s.len() as u64),
                fuel: 1,
            })
        }
        "is_empty" => {
            let s = read_str(module, heap, locals, receiver)?;
            Ok(MethodAction::Done {
                val: Value::Bool(s.is_empty()),
                fuel: 1,
            })
        }
        "as_bytes" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            let mut proj = Vec::new();
            if rs.start != 0 || match &rs.root {
                PlaceRoot::Heap(hid) => matches!(heap.get(*hid)?, HeapObj::String(s) if rs.end != s.len()),
                PlaceRoot::StaticStr(idx) => {
                    module.strings.get(*idx as usize).is_some_and(|s| rs.end != s.len())
                }
                _ => false,
            } {
                proj.push(Projection::SliceRange {
                    start: rs.start,
                    end: rs.end,
                });
            }
            proj.push(Projection::AsBytes);
            Ok(MethodAction::Done {
                val: Value::Ref(Place {
                    root: rs.root,
                    proj,
                    is_mut: false,
                }),
                fuel: 1,
            })
        }
        "rsplit" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            let pat = read_str_pattern(module, heap, locals, &args[0])?;
            let end = rs.end;
            let ihid = heap.alloc(HeapObj::Iter(IterNode::StrRsplit {
                src: make_str_slice_from_resolved(&rs),
                pat,
                end,
                finished: false,
                empty_stage: 0,
            }))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ihid),
                fuel: 3,
            })
        }
        "split_once" | "rsplit_once" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            let pat = read_str_pattern(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let hit = match (&pat, method == "split_once") {
                (StrPat::Char(c), true) => s.find(*c).map(|p| (p, c.len_utf8())),
                (StrPat::Char(c), false) => s.rfind(*c).map(|p| (p, c.len_utf8())),
                (StrPat::Str(p), true) => s.find(p.as_str()).map(|p_idx| (p_idx, p.len())),
                (StrPat::Str(p), false) => s.rfind(p.as_str()).map(|p_idx| (p_idx, p.len())),
            };
            let fuel = 2 + (s.len() as u64) / 16;
            let opt = match hit {
                Some((pos, sep_len)) => {
                    let left = make_str_subslice_ref(&rs, 0, pos);
                    let right = make_str_subslice_ref(&rs, pos + sep_len, s.len());
                    let thid = heap.alloc(HeapObj::Tuple(vec![left, right]))?;
                    Some(Value::Heap(thid))
                }
                None => None,
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel,
            })
        }
        "trim" | "trim_start" | "trim_end" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let (rel_start, rel_end) = match method {
                "trim" => {
                    let ts = s.trim_start();
                    let lead = s.len() - ts.len();
                    let t = ts.trim_end();
                    (lead, lead + t.len())
                }
                "trim_start" => {
                    let t = s.trim_start();
                    (s.len() - t.len(), s.len())
                }
                _ => (0, s.trim_end().len()),
            };
            let fuel = 2 + (s.len() as u64) / 32;
            Ok(MethodAction::Done {
                val: make_str_subslice_ref(&rs, rel_start, rel_end),
                fuel,
            })
        }
        "trim_matches" | "trim_start_matches" | "trim_end_matches" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            let pat = read_str_pattern(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let (rel_start, rel_end) = match (&pat, method) {
                (StrPat::Char(c), "trim_matches") => {
                    let ts = s.trim_start_matches(*c);
                    let lead = s.len() - ts.len();
                    let t = ts.trim_end_matches(*c);
                    (lead, lead + t.len())
                }
                (StrPat::Char(c), "trim_start_matches") => {
                    let t = s.trim_start_matches(*c);
                    (s.len() - t.len(), s.len())
                }
                (StrPat::Char(c), _) => (0, s.trim_end_matches(*c).len()),
                (StrPat::Str(p), "trim_matches") => {
                    let ts = s.trim_start_matches(p.as_str());
                    let lead = s.len() - ts.len();
                    let t = ts.trim_end_matches(p.as_str());
                    (lead, lead + t.len())
                }
                (StrPat::Str(p), "trim_start_matches") => {
                    let t = s.trim_start_matches(p.as_str());
                    (s.len() - t.len(), s.len())
                }
                (StrPat::Str(p), _) => (0, s.trim_end_matches(p.as_str()).len()),
            };
            let fuel = 2 + (s.len() as u64) / 16;
            Ok(MethodAction::Done {
                val: make_str_subslice_ref(&rs, rel_start, rel_end),
                fuel,
            })
        }
        "starts_with" | "ends_with" | "contains" => {
            let s = read_str(module, heap, locals, receiver)?;
            let pat = read_str_pattern(module, heap, locals, &args[0])?;
            let res = match (&pat, method) {
                (StrPat::Char(c), "starts_with") => s.starts_with(*c),
                (StrPat::Char(c), "ends_with") => s.ends_with(*c),
                (StrPat::Char(c), _) => s.contains(*c),
                (StrPat::Str(p), "starts_with") => s.starts_with(p.as_str()),
                (StrPat::Str(p), "ends_with") => s.ends_with(p.as_str()),
                (StrPat::Str(p), _) => s.contains(p.as_str()),
            };
            let fuel = 1 + (s.len() as u64) / 32;
            Ok(MethodAction::Done {
                val: Value::Bool(res),
                fuel,
            })
        }
        "find" | "rfind" => {
            let s = read_str(module, heap, locals, receiver)?;
            let pat = read_str_pattern(module, heap, locals, &args[0])?;
            let pos = match (&pat, method == "find") {
                (StrPat::Char(c), true) => s.find(*c),
                (StrPat::Char(c), false) => s.rfind(*c),
                (StrPat::Str(p), true) => s.find(p.as_str()),
                (StrPat::Str(p), false) => s.rfind(p.as_str()),
            };
            let fuel = 2 + (s.len() as u64) / 16;
            let ohid = heap.alloc(HeapObj::Option(pos.map(|u| Value::Usize(u as u64))))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel,
            })
        }
        "strip_prefix" | "strip_suffix" => {
            let rs = resolve_str(module, heap, locals, receiver)?;
            let pat = read_str_pattern(module, heap, locals, &args[0])?;
            let s = borrow_resolved_str(module, heap, &rs)?;
            let opt = match (&pat, method == "strip_prefix") {
                (StrPat::Char(c), true) => {
                    s.strip_prefix(*c).map(|_| make_str_subslice_ref(&rs, c.len_utf8(), s.len()))
                }
                (StrPat::Char(c), false) => {
                    s.strip_suffix(*c).map(|rest| make_str_subslice_ref(&rs, 0, rest.len()))
                }
                (StrPat::Str(p), true) => {
                    s.strip_prefix(p.as_str()).map(|_| make_str_subslice_ref(&rs, p.len(), s.len()))
                }
                (StrPat::Str(p), false) => {
                    s.strip_suffix(p.as_str()).map(|rest| make_str_subslice_ref(&rs, 0, rest.len()))
                }
            };
            let fuel = 2 + (s.len() as u64) / 32;
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel,
            })
        }
        "replace" => {
            let s = read_str(module, heap, locals, receiver)?.to_string();
            let from = read_str(module, heap, locals, &args[0])?.to_string();
            let to = read_str(module, heap, locals, &args[1])?.to_string();
            let worst_matches = if from.is_empty() {
                s.chars().count() + 1
            } else {
                s.len() / from.len().max(1)
            };
            let est_growth = worst_matches.saturating_mul(to.len());
            heap.precheck_bytes((s.len() as u64).saturating_add(est_growth as u64).saturating_add(32))?;
            let out = s.replace(&from, &to);
            let fuel = 3 + ((s.len() + out.len()) as u64) / 8;
            let hid = heap.alloc_string(out)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "replacen" => {
            let s = read_str(module, heap, locals, receiver)?.to_string();
            let from = read_str(module, heap, locals, &args[0])?.to_string();
            let to = read_str(module, heap, locals, &args[1])?.to_string();
            let count = as_usize_arg(&args[2], "replacen")?;
            let est_growth = count.min(s.len().saturating_add(1)).saturating_mul(to.len());
            heap.precheck_bytes((s.len() as u64).saturating_add(est_growth as u64).saturating_add(32))?;
            let out = s.replacen(&from, &to, count);
            let fuel = 3 + ((s.len() + out.len()) as u64) / 8;
            let hid = heap.alloc_string(out)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "to_lowercase" | "to_uppercase" | "to_ascii_lowercase" | "to_ascii_uppercase"
        | "to_owned" => {
            let s = read_str(module, heap, locals, receiver)?;
            heap.precheck_bytes((s.len() as u64).saturating_mul(2).saturating_add(32))?;
            let out = match method {
                "to_lowercase" => s.to_lowercase(),
                "to_uppercase" => s.to_uppercase(),
                "to_ascii_lowercase" => s.to_ascii_lowercase(),
                "to_ascii_uppercase" => s.to_ascii_uppercase(),
                _ => s.to_string(),
            };
            let fuel = 2 + (out.len() as u64) / 16;
            let hid = heap.alloc_string(out)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "repeat" => {
            let s = read_str(module, heap, locals, receiver)?.to_string();
            let n = as_usize_arg(&args[0], "str::repeat")?;
            let out_len = (s.len() as u64)
                .checked_mul(n as u64)
                .ok_or(VmError::Limit(LimitKind::Memory))?;
            heap.precheck_bytes(out_len.saturating_add(BASE_OBJ_BYTES))?;
            let out = s.repeat(n);
            let fuel = 2 + out_len / 16;
            let hid = heap.alloc_string(out)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "parse" => {
            let s = read_str(module, heap, locals, receiver)?.to_string();
            let target = type_args
                .first()
                .ok_or_else(|| VmError::InvalidBytecode("str::parse missing target type_arg".into()))?;
            let fuel = 3 + (s.len() as u64) / 16;
            let res = parse_str_to_ty(heap, &s, target)?;
            Ok(MethodAction::Done { val: res, fuel })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown str method `{method}`"
        ))),
    }
}

fn parse_str_to_ty(
    heap: &mut GcHeapMut<'_>,
    s: &str,
    ty: &CheckedTy,
) -> Result<Value, VmError> {
    let ok_val: Result<Value, String> = match ty {
        CheckedTy::I8 => s.parse::<i8>().map(Value::I8).map_err(|e| e.to_string()),
        CheckedTy::I16 => s.parse::<i16>().map(Value::I16).map_err(|e| e.to_string()),
        CheckedTy::I32 => s.parse::<i32>().map(Value::I32).map_err(|e| e.to_string()),
        CheckedTy::I64 => s.parse::<i64>().map(Value::I64).map_err(|e| e.to_string()),
        CheckedTy::I128 => s.parse::<i128>().map(Value::I128).map_err(|e| e.to_string()),
        CheckedTy::Isize => s
            .parse::<i64>()
            .map(Value::Isize)
            .map_err(|e| e.to_string()),
        CheckedTy::U8 => s.parse::<u8>().map(Value::U8).map_err(|e| e.to_string()),
        CheckedTy::U16 => s.parse::<u16>().map(Value::U16).map_err(|e| e.to_string()),
        CheckedTy::U32 => s.parse::<u32>().map(Value::U32).map_err(|e| e.to_string()),
        CheckedTy::U64 => s.parse::<u64>().map(Value::U64).map_err(|e| e.to_string()),
        CheckedTy::U128 => s.parse::<u128>().map(Value::U128).map_err(|e| e.to_string()),
        CheckedTy::Usize => s
            .parse::<usize>()
            .map(|u| Value::Usize(u as u64))
            .map_err(|e| e.to_string()),
        CheckedTy::F32 => s.parse::<f32>().map(Value::F32).map_err(|e| e.to_string()),
        CheckedTy::F64 => s.parse::<f64>().map(Value::F64).map_err(|e| e.to_string()),
        CheckedTy::Bool => s.parse::<bool>().map(Value::Bool).map_err(|e| e.to_string()),
        CheckedTy::Char => {
            let mut cs = s.chars();
            match (cs.next(), cs.next()) {
                (Some(c), None) => Ok(Value::Char(c)),
                _ => Err("cannot parse string to char".to_string()),
            }
        }
        CheckedTy::String => {
            let hid = heap.alloc_string(s.to_string())?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::JsonValue => match tine_std::json::parse(s) {
            Ok(jv) => Ok(std_json_to_heap(heap, &jv, 0)?),
            Err(e) => return alloc_result_err(heap, &e),
        },
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "unsupported str::parse target {other:?}"
            )));
        }
    };
    match ok_val {
        Ok(v) => alloc_result_ok(heap, v),
        Err(msg) => alloc_result_err(heap, &TineError::InvalidInput(msg)),
    }
}

fn eval_vec_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    match method {
        "push" => {
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let item = args[0].clone();
            heap.ensure_growth(hid, SLOT_BYTES)?;
            match heap.get_mut(hid)? {
                HeapObj::Vec(v) => v.push(item),
                other => return Err(VmError::InvalidBytecode(format!("Vec::push on {other:?}"))),
            }
            heap.sync_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "pop" => {
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            if !matches!(heap.get(hid)?, HeapObj::Vec(_)) {
                return Err(VmError::InvalidBytecode("Vec::pop on non-Vec".into()));
            }
            let ohid = heap.alloc(HeapObj::Option(None))?;
            let item = match heap.get_mut(hid)? {
                HeapObj::Vec(v) => v.pop(),
                _ => unreachable!(),
            };
            *heap.get_mut(ohid)? = HeapObj::Option(item);
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel: 2,
            })
        }
        "insert" => {
            let idx = as_usize_arg(&args[0], "Vec::insert")?;
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let len = match heap.get(hid)? {
                HeapObj::Vec(v) => v.len(),
                other => return Err(VmError::InvalidBytecode(format!("Vec::insert on {other:?}"))),
            };
            if idx > len {
                return Err(vm_panic(format!(
                    "insertion index (is {idx}) should be <= len (is {len})"
                )));
            }
            heap.ensure_growth(hid, SLOT_BYTES)?;
            match heap.get_mut(hid)? {
                HeapObj::Vec(v) => v.insert(idx, args[1].clone()),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2 + ((len - idx) as u64) / 8,
            })
        }
        "remove" | "swap_remove" => {
            let idx = as_usize_arg(&args[0], "Vec::remove")?;
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let len = match heap.get(hid)? {
                HeapObj::Vec(v) => v.len(),
                other => return Err(VmError::InvalidBytecode(format!("Vec::remove on {other:?}"))),
            };
            if idx >= len {
                return Err(vm_panic(format!(
                    "{method} index (is {idx}) should be < len (is {len})"
                )));
            }
            let removed = match heap.get_mut(hid)? {
                HeapObj::Vec(v) => {
                    if method == "remove" {
                        v.remove(idx)
                    } else {
                        v.swap_remove(idx)
                    }
                }
                _ => unreachable!(),
            };
            heap.shrink_slot_cost(hid)?;
            let fuel = if method == "remove" {
                2 + ((len - idx) as u64) / 8
            } else {
                2
            };
            Ok(MethodAction::Done { val: removed, fuel })
        }
        "clear" => {
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let drained = match heap.get_mut(hid)? {
                HeapObj::Vec(v) => std::mem::take(v),
                other => return Err(VmError::InvalidBytecode(format!("Vec::clear on {other:?}"))),
            };
            for item in drained.into_iter().rev() {
                heap.drop_value(item)?;
            }
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "truncate" => {
            let new_len = as_usize_arg(&args[0], "Vec::truncate")?;
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let drained = match heap.get_mut(hid)? {
                HeapObj::Vec(v) => {
                    if new_len < v.len() {
                        v.drain(new_len..).collect()
                    } else {
                        Vec::new()
                    }
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Vec::truncate on {other:?}"
                    )));
                }
            };
            for item in drained.into_iter().rev() {
                heap.drop_value(item)?;
            }
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "dedup" => {
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let elems = match heap.get(hid)? {
                HeapObj::Vec(v) => v.clone(),
                other => return Err(VmError::InvalidBytecode(format!("Vec::dedup on {other:?}"))),
            };
            let orig_len = elems.len();
            let mut kept: Vec<Value> = Vec::with_capacity(orig_len);
            for item in elems {
                if let Some(prev) = kept.last()
                    && val_eq(module, heap, locals, &item, prev, 0)?
                {
                    heap.drop_value(item)?;
                    continue;
                }
                kept.push(item);
            }
            match heap.get_mut(hid)? {
                HeapObj::Vec(v) => *v = kept,
                _ => unreachable!(),
            }
            heap.shrink_slot_cost(hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2 + (orig_len as u64) / 4,
            })
        }
        "append" => {
            let dst_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let src_hid = resolve_mut_heap_id(module, heap, locals, &args[0])?;
            if dst_hid == src_hid {
                return Ok(MethodAction::Done {
                    val: Value::Unit,
                    fuel: 2,
                });
            }
            if !matches!(heap.get(dst_hid)?, HeapObj::Vec(_)) {
                return Err(VmError::InvalidBytecode(format!(
                    "Vec::append dst {:?}",
                    heap.get(dst_hid)?
                )));
            }
            let src_len = match heap.get(src_hid)? {
                HeapObj::Vec(v) => v.len(),
                other => return Err(VmError::InvalidBytecode(format!("Vec::append arg {other:?}"))),
            };
            let extra = (src_len as u64)
                .checked_mul(SLOT_BYTES)
                .ok_or(VmError::Limit(LimitKind::Memory))?;
            heap.ensure_growth(dst_hid, extra)?;
            let moved = match heap.get_mut(src_hid)? {
                HeapObj::Vec(v) => std::mem::take(v),
                _ => unreachable!(),
            };
            heap.shrink_slot_cost(src_hid)?;
            match heap.get_mut(dst_hid)? {
                HeapObj::Vec(v) => v.extend(moved),
                _ => unreachable!(),
            }
            heap.sync_slot_cost(dst_hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2 + (src_len as u64) / 8,
            })
        }
        "resize" => {
            let new_len = as_usize_arg(&args[0], "Vec::resize")?;
            let fill_val = args[1].clone();
            let hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let old_len = match heap.get(hid)? {
                HeapObj::Vec(v) => v.len(),
                other => return Err(VmError::InvalidBytecode(format!("Vec::resize on {other:?}"))),
            };
            let fuel = if new_len <= old_len {
                let drained: Vec<Value> = match heap.get_mut(hid)? {
                    HeapObj::Vec(v) => v.drain(new_len..).collect(),
                    _ => Vec::new(),
                };
                for item in drained.into_iter().rev() {
                    heap.drop_value(item)?;
                }
                heap.drop_value(fill_val)?;
                heap.shrink_slot_cost(hid)?;
                2
            } else {
                let extra_count = new_len - old_len;
                let extra_bytes = (extra_count as u64)
                    .checked_mul(SLOT_BYTES)
                    .ok_or(VmError::Limit(LimitKind::Memory))?;
                heap.ensure_growth(hid, extra_bytes)?;
                let mut cloned = Vec::with_capacity(extra_count);
                for _ in 0..(extra_count - 1) {
                    match heap.deep_clone_value(&fill_val) {
                        Ok(v) => cloned.push(v),
                        Err(e) => {
                            for item in cloned {
                                let _ = heap.drop_value(item);
                            }
                            return Err(e);
                        }
                    }
                }
                cloned.push(fill_val);
                if let HeapObj::Vec(v) = heap.get_mut(hid)? {
                    v.extend(cloned);
                }
                heap.sync_slot_cost(hid)?;
                2 + (extra_count as u64) / 4
            };
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel,
            })
        }
        "as_slice" | "as_mut_slice" => {
            let is_mut = method == "as_mut_slice";
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let hid = match rs {
                ResolvedSlice::HeapVec { hid, .. } | ResolvedSlice::HeapArray { hid, .. } => hid,
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Vec::{method} on {other:?}"
                    )));
                }
            };
            Ok(MethodAction::Done {
                val: Value::Ref(Place::heap(hid, is_mut)),
                fuel: 1,
            })
        }
        _ => eval_slice_method(module, heap, locals, method, receiver, args),
    }
}

fn eval_slice_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    match method {
        "len" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            Ok(MethodAction::Done {
                val: Value::Usize(rs.len() as u64),
                fuel: 1,
            })
        }
        "is_empty" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            Ok(MethodAction::Done {
                val: Value::Bool(rs.is_empty()),
                fuel: 1,
            })
        }
        "first" | "last" | "get" | "get_mut" => {
            let is_mut = method == "get_mut";
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let len = rs.len();
            let target_idx = match method {
                "first" => (len > 0).then_some(0),
                "last" => len.checked_sub(1),
                _ => {
                    let i = as_usize_arg(&args[0], method)?;
                    (i < len).then_some(i)
                }
            };
            let opt = target_idx.map(|i| Value::Ref(slice_elem_place(&rs, i, is_mut)));
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel: 2,
            })
        }
        "contains" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let elems = read_slice_elems(module, heap, &rs)?;
            let needle = &args[0];
            let mut found = false;
            for e in &elems {
                if val_eq(module, heap, locals, e, needle, 0)? {
                    found = true;
                    break;
                }
            }
            Ok(MethodAction::Done {
                val: Value::Bool(found),
                fuel: 2 + (elems.len() as u64) / 8,
            })
        }
        "starts_with" | "ends_with" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let nrs = resolve_slice(module, heap, locals, &args[0])?;
            let elems = read_slice_elems(module, heap, &rs)?;
            let needle = read_slice_elems(module, heap, &nrs)?;
            let ok = if needle.len() > elems.len() {
                false
            } else if method == "starts_with" {
                let mut m = true;
                for (a, b) in elems.iter().zip(needle.iter()) {
                    if !val_eq(module, heap, locals, a, b, 0)? {
                        m = false;
                        break;
                    }
                }
                m
            } else {
                let off = elems.len() - needle.len();
                let mut m = true;
                for (a, b) in elems[off..].iter().zip(needle.iter()) {
                    if !val_eq(module, heap, locals, a, b, 0)? {
                        m = false;
                        break;
                    }
                }
                m
            };
            Ok(MethodAction::Done {
                val: Value::Bool(ok),
                fuel: 2 + (needle.len() as u64) / 8,
            })
        }
        "to_vec" | "to_owned" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let elems = read_slice_elems(module, heap, &rs)?;
            let _ = heap.precheck_array_bytes(elems.len(), SLOT_BYTES)?;
            let mut out = Vec::with_capacity(elems.len());
            for e in &elems {
                match heap.deep_clone_value(e) {
                    Ok(v) => out.push(v),
                    Err(err) => {
                        for item in out {
                            let _ = heap.drop_value(item);
                        }
                        return Err(err);
                    }
                }
            }
            let fuel = 2 + (out.len() as u64) / 8;
            let hid = heap.alloc(HeapObj::Vec(out))?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "join" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let sep = read_str(module, heap, locals, &args[0])?.to_string();
            let elems = read_slice_elems(module, heap, &rs)?;
            let mut parts = Vec::with_capacity(elems.len());
            let mut total_bytes = if elems.len() > 1 {
                ((elems.len() - 1) as u64).saturating_mul(sep.len() as u64)
            } else {
                0
            };
            for e in &elems {
                let s = read_str(module, heap, locals, e)?;
                total_bytes = total_bytes.saturating_add(s.len() as u64);
                parts.push(s.to_string());
            }
            heap.precheck_bytes(total_bytes.saturating_add(BASE_OBJ_BYTES))?;
            let joined = parts.join(&sep);
            let fuel = 2 + (elems.len() as u64) / 16 + (joined.len() as u64) / 16;
            let hid = heap.alloc_string(joined)?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel,
            })
        }
        "sort" | "sort_unstable" => {
            let target = resolve_mut_slice(module, heap, locals, receiver)?;
            let window = match heap.get(target.hid)? {
                HeapObj::Vec(v) | HeapObj::Array(v) => v[target.start..target.end].to_vec(),
                other => return Err(VmError::InvalidBytecode(format!("Slice::sort on {other:?}"))),
            };
            let n = window.len();
            if n > 1 {
                let _ = heap.precheck_array_bytes(n, SLOT_BYTES)?;
            }
            let fuel = if n <= 1 {
                2
            } else {
                2 + ((n as u64) * ((n as u64).ilog2() as u64 + 1)) / 2
            };
            let sorted = fallible_sort_values(module, heap, locals, window)?;
            match heap.get_mut(target.hid)? {
                HeapObj::Vec(v) | HeapObj::Array(v) => {
                    for (slot, val) in v[target.start..target.end].iter_mut().zip(sorted) {
                        *slot = val;
                    }
                }
                _ => unreachable!(),
            }
            heap.sync_slot_cost(target.hid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel,
            })
        }
        "sort_by" | "sort_unstable_by" => {
            let target = resolve_mut_slice(module, heap, locals, receiver)?;
            let len = target.end.saturating_sub(target.start) as u64;
            Ok(MethodAction::StartSortBy {
                target,
                closure: args[0].clone(),
                fuel: 4 + len / 8,
            })
        }
        "sort_by_key" | "sort_unstable_by_key" => {
            let target = resolve_mut_slice(module, heap, locals, receiver)?;
            let len = target.end.saturating_sub(target.start) as u64;
            Ok(MethodAction::StartSortByKey {
                target,
                closure: args[0].clone(),
                fuel: 4 + len / 8,
            })
        }
        "reverse" => {
            let target = resolve_mut_slice(module, heap, locals, receiver)?;
            let n = target.end.saturating_sub(target.start);
            match heap.get_mut(target.hid)? {
                HeapObj::Vec(v) | HeapObj::Array(v) => v[target.start..target.end].reverse(),
                other => return Err(VmError::InvalidBytecode(format!("Slice::reverse on {other:?}"))),
            }
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2 + (n as u64) / 16,
            })
        }
        "swap" => {
            let a = as_usize_arg(&args[0], "Slice::swap")?;
            let b = as_usize_arg(&args[1], "Slice::swap")?;
            let target = resolve_mut_slice(module, heap, locals, receiver)?;
            let len = target.end.saturating_sub(target.start);
            if a >= len {
                return Err(vm_panic(format!(
                    "index out of bounds: the len is {len} but the index is {a}"
                )));
            }
            if b >= len {
                return Err(vm_panic(format!(
                    "index out of bounds: the len is {len} but the index is {b}"
                )));
            }
            match heap.get_mut(target.hid)? {
                HeapObj::Vec(v) | HeapObj::Array(v) => {
                    v.swap(target.start + a, target.start + b);
                }
                other => return Err(VmError::InvalidBytecode(format!("Slice::swap on {other:?}"))),
            }
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "windows" | "chunks" => {
            let size = as_usize_arg(&args[0], method)?;
            if size == 0 {
                let msg = if method == "windows" {
                    "window size must be non-zero"
                } else {
                    "chunk size must be non-zero"
                };
                return Err(vm_panic(msg));
            }
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let (source, start, end) = match rs {
                ResolvedSlice::HeapVec { hid, start, end, .. } => {
                    (SliceRootKind::HeapVec(hid), start, end)
                }
                ResolvedSlice::HeapArray { hid, start, end, .. } => {
                    (SliceRootKind::HeapArray(hid), start, end)
                }
                ResolvedSlice::StaticBytes {
                    pool_idx,
                    start,
                    end,
                } => (SliceRootKind::StaticBytes(pool_idx), start, end),
                ResolvedSlice::HeapStrBytes { hid, start, end } => {
                    (SliceRootKind::HeapStrBytes(hid), start, end)
                }
                ResolvedSlice::StaticStrBytes {
                    pool_idx,
                    start,
                    end,
                } => (SliceRootKind::StaticStrBytes(pool_idx), start, end),
            };
            let len = end.saturating_sub(start);
            let node = if method == "windows" {
                let num_windows = if len < size { 0 } else { len - size + 1 };
                IterNode::SliceWindows {
                    source,
                    base_start: start,
                    len,
                    size,
                    front: 0,
                    back: num_windows,
                }
            } else {
                let num_chunks = len.div_ceil(size);
                IterNode::SliceChunks {
                    source,
                    base_start: start,
                    len,
                    size,
                    front: 0,
                    back: num_chunks,
                }
            };
            let ihid = heap.alloc(HeapObj::Iter(node))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ihid),
                fuel: 3,
            })
        }
        "binary_search" => {
            let rs = resolve_slice(module, heap, locals, receiver)?;
            let elems = read_slice_elems(module, heap, &rs)?;
            let needle = &args[0];
            let mut left = 0usize;
            let mut right = elems.len();
            let mut found_idx = None;
            let mut comps = 0u64;
            while left < right {
                let mid = left + (right - left) / 2;
                comps += 1;
                match val_cmp(module, heap, locals, &elems[mid], needle)? {
                    Ordering::Less => left = mid + 1,
                    Ordering::Greater => right = mid,
                    Ordering::Equal => {
                        found_idx = Some(mid);
                        break;
                    }
                }
            }
            let rhid = match found_idx {
                Some(idx) => heap.alloc(HeapObj::Result(Ok(Value::Usize(idx as u64))))?,
                None => heap.alloc(HeapObj::Result(Err(Value::Usize(left as u64))))?,
            };
            Ok(MethodAction::Done {
                val: Value::Heap(rhid),
                fuel: 2 + comps * 2,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown Slice method `{method}`"
        ))),
    }
}

fn slice_elem_place(rs: &ResolvedSlice, idx: usize, is_mut: bool) -> Place {
    match rs {
        ResolvedSlice::HeapVec { hid, start, .. } | ResolvedSlice::HeapArray { hid, start, .. } => {
            Place {
                root: PlaceRoot::Heap(*hid),
                proj: vec![Projection::Index(start + idx)],
                is_mut,
            }
        }
        ResolvedSlice::StaticBytes {
            pool_idx, start, ..
        } => Place {
            root: PlaceRoot::StaticBytes(*pool_idx),
            proj: vec![Projection::Index(start + idx)],
            is_mut: false,
        },
        ResolvedSlice::HeapStrBytes { hid, start, .. } => Place {
            root: PlaceRoot::Heap(*hid),
            proj: vec![Projection::AsBytes, Projection::Index(start + idx)],
            is_mut: false,
        },
        ResolvedSlice::StaticStrBytes {
            pool_idx, start, ..
        } => Place {
            root: PlaceRoot::StaticStr(*pool_idx),
            proj: vec![Projection::AsBytes, Projection::Index(start + idx)],
            is_mut: false,
        },
    }
}

/// Non-host-panicking iterative bottom-up merge sort for synchronous `Slice::sort()`.
fn fallible_sort_values(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    mut a: Vec<Value>,
) -> Result<Vec<Value>, VmError> {
    let n = a.len();
    if n <= 1 {
        return Ok(a);
    }
    let _ = heap.precheck_array_bytes(n, SLOT_BYTES)?;
    let mut b = a.clone();
    let mut width = 1usize;
    let mut from_a = true;
    while width < n {
        let (src, dst) = if from_a { (&a, &mut b) } else { (&b, &mut a) };
        let mut start = 0usize;
        while start < n {
            let mid = (start + width).min(n);
            let end = (start + width * 2).min(n);
            let mut i = start;
            let mut j = mid;
            let mut k = start;
            while i < mid && j < end {
                let ord = val_cmp(module, heap, locals, &src[i], &src[j])?;
                if ord != Ordering::Greater {
                    dst[k] = src[i].clone();
                    i += 1;
                } else {
                    dst[k] = src[j].clone();
                    j += 1;
                }
                k += 1;
            }
            while i < mid {
                dst[k] = src[i].clone();
                i += 1;
                k += 1;
            }
            while j < end {
                dst[k] = src[j].clone();
                j += 1;
                k += 1;
            }
            start = end;
        }
        from_a = !from_a;
        width *= 2;
    }
    Ok(if from_a { a } else { b })
}

fn eval_option_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(opt_hid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "Option::{method} on non-heap {peeled:?}"
        )));
    };
    let val = match method {
        "is_some" => match heap.get(opt_hid)? {
            HeapObj::Option(o) => Value::Bool(o.is_some()),
            other => return Err(VmError::InvalidBytecode(format!("expected Option, got {other:?}"))),
        },
        "is_none" => match heap.get(opt_hid)? {
            HeapObj::Option(o) => Value::Bool(o.is_none()),
            other => return Err(VmError::InvalidBytecode(format!("expected Option, got {other:?}"))),
        },
        "unwrap" => match heap.get(opt_hid)? {
            HeapObj::Option(Some(v)) => v.clone(),
            HeapObj::Option(None) => {
                return Err(vm_panic("called `Option::unwrap()` on a `None` value"));
            }
            other => return Err(VmError::InvalidBytecode(format!("expected Option, got {other:?}"))),
        },
        "expect" => {
            let msg = read_str(module, heap, locals, &args[0])?.to_string();
            match heap.get(opt_hid)? {
                HeapObj::Option(Some(v)) => v.clone(),
                HeapObj::Option(None) => return Err(vm_panic(msg)),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "expected Option, got {other:?}"
                    )));
                }
            }
        }
        "unwrap_or" => match heap.get(opt_hid)?.clone() {
            HeapObj::Option(Some(v)) => {
                heap.drop_value(args[0].clone())?;
                v
            }
            HeapObj::Option(None) => args[0].clone(),
            other => return Err(VmError::InvalidBytecode(format!("expected Option, got {other:?}"))),
        },
        "or" => match heap.get(opt_hid)?.clone() {
            HeapObj::Option(Some(_)) => {
                heap.drop_value(args[0].clone())?;
                Value::Heap(opt_hid)
            }
            HeapObj::Option(None) => args[0].clone(),
            other => return Err(VmError::InvalidBytecode(format!("expected Option, got {other:?}"))),
        },
        "ok_or" => match heap.get(opt_hid)?.clone() {
            HeapObj::Option(Some(v)) => {
                heap.drop_value(args[0].clone())?;
                let rhid = heap.alloc(HeapObj::Result(Ok(v)))?;
                Value::Heap(rhid)
            }
            HeapObj::Option(None) => {
                let rhid = heap.alloc(HeapObj::Result(Err(args[0].clone())))?;
                Value::Heap(rhid)
            }
            other => return Err(VmError::InvalidBytecode(format!("expected Option, got {other:?}"))),
        },
        "as_ref" | "as_mut" => {
            let is_mut = method == "as_mut";
            let is_some = match heap.get(opt_hid)? {
                HeapObj::Option(o) => o.is_some(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "expected Option, got {other:?}"
                    )));
                }
            };
            let opt = if is_some {
                Some(Value::Ref(Place {
                    root: PlaceRoot::Heap(opt_hid),
                    proj: vec![Projection::Field(0)],
                    is_mut,
                }))
            } else {
                None
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Value::Heap(ohid)
        }
        "as_deref" => {
            let inner_opt = match heap.get(opt_hid)? {
                HeapObj::Option(o) => o.clone(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "expected Option, got {other:?}"
                    )));
                }
            };
            let mapped = match inner_opt {
                None => None,
                Some(inner) => match peel_ref_or_box(module, heap, locals, &inner)? {
                    Value::Heap(ihid) => match heap.get(ihid)? {
                        HeapObj::String(_) | HeapObj::Vec(_) => Some(Value::Ref(Place::heap(ihid, false))),
                        _ => Some(Value::Ref(Place {
                            root: PlaceRoot::Heap(opt_hid),
                            proj: vec![Projection::Field(0), Projection::Deref],
                            is_mut: false,
                        })),
                    },
                    Value::Ref(p) => Some(Value::Ref(p)),
                    _ => Some(Value::Ref(Place {
                        root: PlaceRoot::Heap(opt_hid),
                        proj: vec![Projection::Field(0)],
                        is_mut: false,
                    })),
                },
            };
            let ohid = heap.alloc(HeapObj::Option(mapped))?;
            Value::Heap(ohid)
        }
        "copied" | "cloned" => {
            let inner_opt = match heap.get(opt_hid)? {
                HeapObj::Option(o) => o.clone(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "expected Option, got {other:?}"
                    )));
                }
            };
            let mapped = match inner_opt {
                None => None,
                Some(ref r) => {
                    let v = peel_ref_or_box(module, heap, locals, r)?;
                    Some(heap.deep_clone_value(&v)?)
                }
            };
            let ohid = heap.alloc(HeapObj::Option(mapped))?;
            Value::Heap(ohid)
        }
        "take" => {
            let mut_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            if !matches!(heap.get(mut_hid)?, HeapObj::Option(_)) {
                return Err(VmError::InvalidBytecode("expected Option".into()));
            }
            let ohid = heap.alloc(HeapObj::Option(None))?;
            let old = match heap.get_mut(mut_hid)? {
                HeapObj::Option(o) => std::mem::take(o),
                _ => unreachable!(),
            };
            *heap.get_mut(ohid)? = HeapObj::Option(old);
            heap.shrink_slot_cost(mut_hid)?;
            Value::Heap(ohid)
        }
        "replace" => {
            let mut_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let is_some = match heap.get(mut_hid)? {
                HeapObj::Option(o) => o.is_some(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "expected Option, got {other:?}"
                    )));
                }
            };
            let ret_cost = BASE_OBJ_BYTES + SLOT_BYTES;
            heap.precheck_bytes((if !is_some { SLOT_BYTES } else { 0 }).saturating_add(ret_cost))?;
            if !is_some {
                heap.ensure_growth(mut_hid, SLOT_BYTES)?;
            }
            let ohid = heap.alloc(HeapObj::Option(None))?;
            let old = match heap.get_mut(mut_hid)? {
                HeapObj::Option(o) => o.replace(args[0].clone()),
                _ => unreachable!(),
            };
            *heap.get_mut(ohid)? = HeapObj::Option(old);
            heap.sync_slot_cost(mut_hid)?;
            Value::Heap(ohid)
        }
        _ => {
            return Err(VmError::InvalidBytecode(format!(
                "unknown Option method `{method}`"
            )));
        }
    };
    Ok(MethodAction::Done { val, fuel: 2 })
}

fn eval_result_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(res_hid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "Result::{method} on non-heap {peeled:?}"
        )));
    };
    let val = match method {
        "is_ok" => match heap.get(res_hid)? {
            HeapObj::Result(r) => Value::Bool(r.is_ok()),
            other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
        },
        "is_err" => match heap.get(res_hid)? {
            HeapObj::Result(r) => Value::Bool(r.is_err()),
            other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
        },
        "ok" => {
            let opt = match heap.get(res_hid)? {
                HeapObj::Result(r) => r.clone().ok(),
                other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Value::Heap(ohid)
        }
        "err" => {
            let opt = match heap.get(res_hid)? {
                HeapObj::Result(r) => r.clone().err(),
                other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Value::Heap(ohid)
        }
        "unwrap" => match heap.get(res_hid)? {
            HeapObj::Result(Ok(v)) => v.clone(),
            HeapObj::Result(Err(e)) => {
                let ev = e.clone();
                let dbg = format_debug(module, heap, locals, &ev)?;
                return Err(vm_panic(format!(
                    "called `Result::unwrap()` on an `Err` value: {dbg}"
                )));
            }
            other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
        },
        "expect" => {
            let msg = read_str(module, heap, locals, &args[0])?.to_string();
            match heap.get(res_hid)? {
                HeapObj::Result(Ok(v)) => v.clone(),
                HeapObj::Result(Err(e)) => {
                    let ev = e.clone();
                    let dbg = format_debug(module, heap, locals, &ev)?;
                    return Err(vm_panic(format!("{msg}: {dbg}")));
                }
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "expected Result, got {other:?}"
                    )));
                }
            }
        }
        "unwrap_or" => match heap.get(res_hid)?.clone() {
            HeapObj::Result(Ok(v)) => {
                heap.drop_value(args[0].clone())?;
                v
            }
            HeapObj::Result(Err(e)) => {
                heap.drop_value(e)?;
                args[0].clone()
            }
            other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
        },
        "as_ref" | "as_mut" => {
            let is_mut = method == "as_mut";
            let is_ok = match heap.get(res_hid)? {
                HeapObj::Result(r) => r.is_ok(),
                other => return Err(VmError::InvalidBytecode(format!("expected Result, got {other:?}"))),
            };
            let p = Value::Ref(Place {
                root: PlaceRoot::Heap(res_hid),
                proj: vec![Projection::Field(0)],
                is_mut,
            });
            let inner_res = if is_ok { Ok(p) } else { Err(p) };
            let rhid = heap.alloc(HeapObj::Result(inner_res))?;
            Value::Heap(rhid)
        }
        _ => {
            return Err(VmError::InvalidBytecode(format!(
                "unknown Result method `{method}`"
            )));
        }
    };
    Ok(MethodAction::Done { val, fuel: 2 })
}

fn eval_map_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    is_btree: bool,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(map_hid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "Map::{method} on non-heap {peeled:?}"
        )));
    };
    match method {
        "len" => {
            let len = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.len(),
                HeapObj::HashMap(m) => m.len(),
                other => return Err(VmError::InvalidBytecode(format!("Map::len on {other:?}"))),
            };
            Ok(MethodAction::Done {
                val: Value::Usize(len as u64),
                fuel: 1,
            })
        }
        "is_empty" => {
            let empty = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.is_empty(),
                HeapObj::HashMap(m) => m.is_empty(),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Map::is_empty on {other:?}"
                    )));
                }
            };
            Ok(MethodAction::Done {
                val: Value::Bool(empty),
                fuel: 1,
            })
        }
        "clear" => {
            let mhid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let drained: Vec<(Value, Value)> = match heap.get_mut(mhid)? {
                HeapObj::BTreeMap(m) => std::mem::take(m).into_values().collect(),
                HeapObj::HashMap(m) => {
                    let items: Vec<(Value, Value)> = m.values().cloned().collect();
                    m.clear();
                    items
                }
                other => return Err(VmError::InvalidBytecode(format!("Map::clear on {other:?}"))),
            };
            for (k, v) in drained {
                heap.drop_value(v)?;
                heap.drop_value(k)?;
            }
            heap.shrink_slot_cost(mhid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "contains_key" => {
            let vk = lookup_value_to_key(module, heap, locals, &args[0])?;
            let found = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&vk),
                HeapObj::HashMap(m) => m.contains_key(&vk),
                other => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Map::contains_key on {other:?}"
                    )));
                }
            };
            Ok(MethodAction::Done {
                val: Value::Bool(found),
                fuel: 2,
            })
        }
        "get" | "get_mut" => {
            let is_mut = method == "get_mut";
            let vk = lookup_value_to_key(module, heap, locals, &args[0])?;
            let found = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&vk),
                HeapObj::HashMap(m) => m.contains_key(&vk),
                other => return Err(VmError::InvalidBytecode(format!("Map::{method} on {other:?}"))),
            };
            let opt = if found {
                Some(Value::Ref(Place {
                    root: PlaceRoot::Heap(map_hid),
                    proj: vec![Projection::MapKey(vk)],
                    is_mut,
                }))
            } else {
                None
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel: 2,
            })
        }
        "insert" => {
            let mhid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let k_val = args[0].clone();
            let v_val = args[1].clone();
            let vk = value_to_key(heap, &k_val)?;
            let exists = match heap.get(mhid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&vk),
                HeapObj::HashMap(m) => m.contains_key(&vk),
                other => return Err(VmError::InvalidBytecode(format!("Map::insert on {other:?}"))),
            };
            let growth = if !exists { MAP_ENTRY_BYTES } else { 0 };
            let ret_cost = 32u64;
            heap.precheck_bytes(growth.saturating_add(ret_cost))?;
            if !exists {
                heap.ensure_growth(mhid, MAP_ENTRY_BYTES)?;
            }
            let ohid = heap.alloc(HeapObj::Option(None))?;
            let removed_pair = match heap.get_mut(mhid)? {
                HeapObj::BTreeMap(m) => m.insert(vk, (k_val, v_val)),
                HeapObj::HashMap(m) => m.insert(vk, (k_val, v_val)),
                _ => unreachable!(),
            };
            let old = match removed_pair {
                Some((old_k, old_v)) => {
                    heap.drop_value(old_k)?;
                    Some(old_v)
                }
                None => None,
            };
            *heap.get_mut(ohid)? = HeapObj::Option(old);
            heap.sync_slot_cost(mhid)?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel: 3,
            })
        }
        "remove" => {
            let mhid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let vk = lookup_value_to_key(module, heap, locals, &args[0])?;
            if !matches!(heap.get(mhid)?, HeapObj::BTreeMap(_) | HeapObj::HashMap(_)) {
                return Err(VmError::InvalidBytecode("Map::remove on non-Map".into()));
            }
            let ohid = heap.alloc(HeapObj::Option(None))?;
            let removed_pair = match heap.get_mut(mhid)? {
                HeapObj::BTreeMap(m) => m.remove(&vk),
                HeapObj::HashMap(m) => m.remove(&vk),
                _ => unreachable!(),
            };
            let old = match removed_pair {
                Some((old_k, old_v)) => {
                    heap.drop_value(old_k)?;
                    Some(old_v)
                }
                None => None,
            };
            *heap.get_mut(ohid)? = HeapObj::Option(old);
            heap.shrink_slot_cost(mhid)?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel: 3,
            })
        }
        "entry" => {
            let mhid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let key_val = args[0].clone();
            let vk = value_to_key(heap, &key_val)?;
            let ehid = heap.alloc(HeapObj::MapEntry {
                map_hid: mhid,
                key_val,
                key: vk,
                is_btree,
            })?;
            Ok(MethodAction::Done {
                val: Value::Heap(ehid),
                fuel: 2,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown Map method `{method}`"
        ))),
    }
}

fn eval_map_entry_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    type_args: &[CheckedTy],
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(entry_hid) = peeled else {
        return Err(VmError::InvalidBytecode(
            "MapEntry method on non-heap value".into(),
        ));
    };
    let (map_hid, key_val, key, is_btree) = match heap.get(entry_hid)? {
        HeapObj::MapEntry {
            map_hid,
            key_val,
            key,
            is_btree,
        } => (*map_hid, key_val.clone(), key.clone(), *is_btree),
        other => {
            return Err(VmError::InvalidBytecode(format!(
                "expected MapEntry, got {other:?}"
            )));
        }
    };
    match method {
        "or_insert" => {
            let exists = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&key),
                HeapObj::HashMap(m) => m.contains_key(&key),
                other => return Err(VmError::InvalidBytecode(format!("expected Map, got {other:?}"))),
            };
            if !exists {
                heap.ensure_growth(map_hid, MAP_ENTRY_BYTES)?;
                match heap.get_mut(map_hid)? {
                    HeapObj::BTreeMap(m) => {
                        m.insert(key.clone(), (key_val, args[0].clone()));
                    }
                    HeapObj::HashMap(m) => {
                        m.insert(key.clone(), (key_val, args[0].clone()));
                    }
                    _ => unreachable!(),
                }
                heap.sync_slot_cost(map_hid)?;
            } else if let Some(unused) = args.first() {
                heap.drop_value(unused.clone())?;
            }
            Ok(MethodAction::Done {
                val: Value::Ref(Place {
                    root: PlaceRoot::Heap(map_hid),
                    proj: vec![Projection::MapKey(key)],
                    is_mut: true,
                }),
                fuel: 3,
            })
        }
        "or_default" => {
            let exists = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&key),
                HeapObj::HashMap(m) => m.contains_key(&key),
                other => return Err(VmError::InvalidBytecode(format!("expected Map, got {other:?}"))),
            };
            if !exists {
                let def_val = if let Some(val_ty) = type_args.first() {
                    construct_default_value_gc(module, heap, val_ty, 0)?
                } else {
                    return Err(VmError::InvalidBytecode(
                        "MapEntry::or_default missing value type_arg".into(),
                    ));
                };
                if let Err(err) = heap.ensure_growth(map_hid, MAP_ENTRY_BYTES) {
                    let _ = heap.drop_value(def_val);
                    return Err(err);
                }
                match heap.get_mut(map_hid)? {
                    HeapObj::BTreeMap(m) => {
                        m.insert(key.clone(), (key_val, def_val));
                    }
                    HeapObj::HashMap(m) => {
                        m.insert(key.clone(), (key_val, def_val));
                    }
                    _ => unreachable!(),
                }
                heap.sync_slot_cost(map_hid)?;
            }
            Ok(MethodAction::Done {
                val: Value::Ref(Place {
                    root: PlaceRoot::Heap(map_hid),
                    proj: vec![Projection::MapKey(key)],
                    is_mut: true,
                }),
                fuel: 3,
            })
        }
        "or_insert_with" => {
            let exists = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&key),
                HeapObj::HashMap(m) => m.contains_key(&key),
                other => return Err(VmError::InvalidBytecode(format!("expected Map, got {other:?}"))),
            };
            if exists {
                Ok(MethodAction::Done {
                    val: Value::Ref(Place {
                        root: PlaceRoot::Heap(map_hid),
                        proj: vec![Projection::MapKey(key)],
                        is_mut: true,
                    }),
                    fuel: 2,
                })
            } else {
                Ok(MethodAction::CallClosureMapEntryInsert {
                    closure_val: args[0].clone(),
                    args: Vec::new(),
                    map_hid,
                    key_val,
                    key,
                    is_btree,
                    fuel: 2,
                })
            }
        }
        "and_modify" => {
            let exists = match heap.get(map_hid)? {
                HeapObj::BTreeMap(m) => m.contains_key(&key),
                HeapObj::HashMap(m) => m.contains_key(&key),
                other => return Err(VmError::InvalidBytecode(format!("expected Map, got {other:?}"))),
            };
            if exists {
                let v_ref = Value::Ref(Place {
                    root: PlaceRoot::Heap(map_hid),
                    proj: vec![Projection::MapKey(key)],
                    is_mut: true,
                });
                Ok(MethodAction::CallClosureThenReturnSelf {
                    closure_val: args[0].clone(),
                    args: vec![v_ref],
                    self_val: Value::Heap(entry_hid),
                    fuel: 2,
                })
            } else {
                Ok(MethodAction::Done {
                    val: Value::Heap(entry_hid),
                    fuel: 2,
                })
            }
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown MapEntry method `{method}`"
        ))),
    }
}

fn eval_set_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    is_btree: bool,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(set_hid) = peeled else {
        return Err(VmError::InvalidBytecode(format!(
            "Set::{method} on non-heap {peeled:?}"
        )));
    };
    match method {
        "len" => {
            let len = match heap.get(set_hid)? {
                HeapObj::BTreeSet(s) => s.len(),
                HeapObj::HashSet(s) => s.len(),
                other => return Err(VmError::InvalidBytecode(format!("Set::len on {other:?}"))),
            };
            Ok(MethodAction::Done {
                val: Value::Usize(len as u64),
                fuel: 1,
            })
        }
        "is_empty" => {
            let empty = match heap.get(set_hid)? {
                HeapObj::BTreeSet(s) => s.is_empty(),
                HeapObj::HashSet(s) => s.is_empty(),
                other => return Err(VmError::InvalidBytecode(format!("Set::is_empty on {other:?}"))),
            };
            Ok(MethodAction::Done {
                val: Value::Bool(empty),
                fuel: 1,
            })
        }
        "clear" => {
            let shid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let drained: Vec<Value> = match heap.get_mut(shid)? {
                HeapObj::BTreeSet(s) => std::mem::take(s).into_values().collect(),
                HeapObj::HashSet(s) => {
                    let items: Vec<Value> = s.values().cloned().collect();
                    s.clear();
                    items
                }
                other => return Err(VmError::InvalidBytecode(format!("Set::clear on {other:?}"))),
            };
            for v in drained {
                heap.drop_value(v)?;
            }
            heap.shrink_slot_cost(shid)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "insert" => {
            let shid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let elem = args[0].clone();
            let vk = value_to_key(heap, &elem)?;
            let (exists, entry_bytes) = match heap.get(shid)? {
                HeapObj::BTreeSet(s) => (s.contains_key(&vk), 32u64),
                HeapObj::HashSet(s) => (s.contains_key(&vk), 40u64),
                other => return Err(VmError::InvalidBytecode(format!("Set::insert on {other:?}"))),
            };
            if !exists {
                heap.ensure_growth(shid, entry_bytes)?;
            }
            let old = match heap.get_mut(shid)? {
                HeapObj::BTreeSet(s) => s.insert(vk, elem),
                HeapObj::HashSet(s) => s.insert(vk, elem),
                _ => unreachable!(),
            };
            let inserted = if let Some(prev) = old {
                heap.drop_value(prev)?;
                false
            } else {
                true
            };
            heap.sync_slot_cost(shid)?;
            Ok(MethodAction::Done {
                val: Value::Bool(inserted),
                fuel: 3,
            })
        }
        "contains" => {
            let vk = lookup_value_to_key(module, heap, locals, &args[0])?;
            let found = match heap.get(set_hid)? {
                HeapObj::BTreeSet(s) => s.contains_key(&vk),
                HeapObj::HashSet(s) => s.contains_key(&vk),
                other => return Err(VmError::InvalidBytecode(format!("Set::contains on {other:?}"))),
            };
            Ok(MethodAction::Done {
                val: Value::Bool(found),
                fuel: 2,
            })
        }
        "remove" => {
            let shid = resolve_mut_heap_id(module, heap, locals, receiver)?;
            let vk = lookup_value_to_key(module, heap, locals, &args[0])?;
            let removed_val = match heap.get_mut(shid)? {
                HeapObj::BTreeSet(s) => s.remove(&vk),
                HeapObj::HashSet(s) => s.remove(&vk),
                other => return Err(VmError::InvalidBytecode(format!("Set::remove on {other:?}"))),
            };
            let removed = if let Some(v) = removed_val {
                heap.drop_value(v)?;
                true
            } else {
                false
            };
            heap.shrink_slot_cost(shid)?;
            Ok(MethodAction::Done {
                val: Value::Bool(removed),
                fuel: 3,
            })
        }
        "union" | "intersection" | "difference" | "symmetric_difference" => {
            let other_peeled = peel_ref_or_box(module, heap, locals, &args[0])?;
            let Value::Heap(other_hid) = other_peeled else {
                return Err(VmError::InvalidBytecode(format!(
                    "Set::{method} arg non-heap {other_peeled:?}"
                )));
            };
            let (sa_len, sb_len, both_btree) = match (heap.get(set_hid)?, heap.get(other_hid)?) {
                (HeapObj::BTreeSet(a), HeapObj::BTreeSet(b)) if is_btree => {
                    (a.len(), b.len(), true)
                }
                (HeapObj::HashSet(a), HeapObj::HashSet(b)) if !is_btree => {
                    (a.len(), b.len(), false)
                }
                (a, b) => {
                    return Err(VmError::InvalidBytecode(format!(
                        "Set::{method} type mismatch (is_btree={is_btree}): ({a:?}, {b:?})"
                    )));
                }
            };
            let (est_count, unit_bytes, fuel) = match method {
                "difference" => (sa_len, 32, 3 + (sa_len as u64) / 4),
                "intersection" => {
                    let small = sa_len.min(sb_len);
                    (small, 32, 3 + (small as u64) / 4)
                }
                "union" | "symmetric_difference" => {
                    let sum = sa_len
                        .checked_add(sb_len)
                        .ok_or(VmError::Limit(LimitKind::Memory))?;
                    (sum, SLOT_BYTES, 3 + (sum as u64) / 4)
                }
                _ => unreachable!(),
            };
            let _ = heap.precheck_array_bytes(est_count, unit_bytes)?;
            let node = if both_btree {
                let (HeapObj::BTreeSet(sa), HeapObj::BTreeSet(sb)) =
                    (heap.get(set_hid)?, heap.get(other_hid)?)
                else {
                    unreachable!();
                };
                match method {
                    "difference" => {
                        let keys: Vec<ValueKey> =
                            sa.keys().filter(|k| !sb.contains_key(*k)).cloned().collect();
                        let len = keys.len();
                        IterNode::SetIter {
                            set_hid,
                            keys,
                            front: 0,
                            back: len,
                            is_btree: true,
                        }
                    }
                    "intersection" => {
                        let (src_hid, keys): (HeapId, Vec<ValueKey>) = if sa.len() <= sb.len() {
                            (
                                set_hid,
                                sa.keys().filter(|k| sb.contains_key(*k)).cloned().collect(),
                            )
                        } else {
                            (
                                other_hid,
                                sb.keys().filter(|k| sa.contains_key(*k)).cloned().collect(),
                            )
                        };
                        let len = keys.len();
                        IterNode::SetIter {
                            set_hid: src_hid,
                            keys,
                            front: 0,
                            back: len,
                            is_btree: true,
                        }
                    }
                    "union" | "symmetric_difference" => {
                        let items = merge_btree_set_refs(
                            sa,
                            set_hid,
                            sb,
                            other_hid,
                            method == "union",
                        );
                        let len = items.len();
                        IterNode::VecIntoIter {
                            items,
                            front: 0,
                            back: len,
                        }
                    }
                    _ => unreachable!(),
                }
            } else {
                let (HeapObj::HashSet(sa), HeapObj::HashSet(sb)) =
                    (heap.get(set_hid)?, heap.get(other_hid)?)
                else {
                    unreachable!();
                };
                match method {
                    "difference" => {
                        let keys: Vec<ValueKey> =
                            sa.keys().filter(|k| !sb.contains_key(*k)).cloned().collect();
                        let len = keys.len();
                        IterNode::SetIter {
                            set_hid,
                            keys,
                            front: 0,
                            back: len,
                            is_btree: false,
                        }
                    }
                    "intersection" => {
                        let (src_hid, keys): (HeapId, Vec<ValueKey>) = if sa.len() <= sb.len() {
                            (
                                set_hid,
                                sa.keys().filter(|k| sb.contains_key(*k)).cloned().collect(),
                            )
                        } else {
                            (
                                other_hid,
                                sb.keys().filter(|k| sa.contains_key(*k)).cloned().collect(),
                            )
                        };
                        let len = keys.len();
                        IterNode::SetIter {
                            set_hid: src_hid,
                            keys,
                            front: 0,
                            back: len,
                            is_btree: false,
                        }
                    }
                    "union" | "symmetric_difference" => {
                        let include_shared = method == "union";
                        let mut items = Vec::with_capacity(sa_len + sb_len);
                        for k in sa.keys() {
                            if include_shared || !sb.contains_key(k) {
                                items.push(set_ref_place(set_hid, k.clone()));
                            }
                        }
                        for k in sb.keys() {
                            if !sa.contains_key(k) {
                                items.push(set_ref_place(other_hid, k.clone()));
                            }
                        }
                        let len = items.len();
                        IterNode::VecIntoIter {
                            items,
                            front: 0,
                            back: len,
                        }
                    }
                    _ => unreachable!(),
                }
            };
            let ihid = heap.alloc(HeapObj::Iter(node))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ihid),
                fuel,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown Set method `{method}`"
        ))),
    }
}

fn set_ref_place(hid: HeapId, vk: ValueKey) -> Value {
    Value::Ref(Place {
        root: PlaceRoot::Heap(hid),
        proj: vec![Projection::MapKey(vk)],
        is_mut: false,
    })
}

fn merge_btree_set_refs(
    sa: &BTreeMap<ValueKey, Value>,
    set_hid: HeapId,
    sb: &BTreeMap<ValueKey, Value>,
    other_hid: HeapId,
    include_shared: bool,
) -> Vec<Value> {
    let mut items = Vec::with_capacity(if include_shared {
        sa.len() + sb.len()
    } else {
        sa.len().max(sb.len())
    });
    let mut ia = sa.keys().peekable();
    let mut ib = sb.keys().peekable();
    while let (Some(&ka), Some(&kb)) = (ia.peek(), ib.peek()) {
        match ka.cmp(kb) {
            Ordering::Less => {
                items.push(set_ref_place(set_hid, ka.clone()));
                ia.next();
            }
            Ordering::Greater => {
                items.push(set_ref_place(other_hid, kb.clone()));
                ib.next();
            }
            Ordering::Equal => {
                if include_shared {
                    items.push(set_ref_place(set_hid, ka.clone()));
                }
                ia.next();
                ib.next();
            }
        }
    }
    for ka in ia {
        items.push(set_ref_place(set_hid, ka.clone()));
    }
    for kb in ib {
        items.push(set_ref_place(other_hid, kb.clone()));
    }
    items
}

fn eval_json_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &mut L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let jr = match &peeled {
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::Json(jr) => jr.clone(),
            other => return Err(VmError::InvalidBytecode(format!("expected JsonValue, got {other:?}"))),
        },
        Value::Ref(p) if matches!(p.root, PlaceRoot::StaticJsonNull) => JsonRepr::Null,
        other => return Err(VmError::InvalidBytecode(format!("expected JsonValue, got {other:?}"))),
    };
    let val = match method {
        "is_null" => Value::Bool(matches!(jr, JsonRepr::Null)),
        "is_bool" => Value::Bool(matches!(jr, JsonRepr::Bool(_))),
        "is_i64" => Value::Bool(matches!(jr, JsonRepr::Int(_))),
        "is_f64" => Value::Bool(matches!(jr, JsonRepr::Float(_))),
        "is_string" => Value::Bool(matches!(jr, JsonRepr::String(_))),
        "is_array" => Value::Bool(matches!(jr, JsonRepr::Array(_))),
        "is_object" => Value::Bool(matches!(jr, JsonRepr::Object(_))),
        "as_bool" => {
            let opt = match jr {
                JsonRepr::Bool(b) => Some(Value::Bool(b)),
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_i64" => {
            let opt = match jr {
                JsonRepr::Int(i) => Some(Value::I64(i)),
                JsonRepr::Float(f)
                    if f.is_finite()
                        && f.fract() == 0.0
                        && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0)
                            .contains(&f) =>
                {
                    let i = f as i64;
                    if (i as f64) == f {
                        Some(Value::I64(i))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_u64" => {
            let opt = match jr {
                JsonRepr::Int(i) => u64::try_from(i).ok().map(Value::U64),
                JsonRepr::Float(f)
                    if f.is_finite()
                        && f.fract() == 0.0
                        && (0.0..18_446_744_073_709_551_616.0).contains(&f) =>
                {
                    let u = f as u64;
                    if (u as f64) == f {
                        Some(Value::U64(u))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_f64" => {
            let opt = match jr {
                JsonRepr::Float(f) => Some(Value::F64(f)),
                JsonRepr::Int(i) => Some(Value::F64(i as f64)),
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_str" => {
            let opt = match jr {
                JsonRepr::String(shid) => Some(Value::Ref(Place::heap(shid, false))),
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_array" | "as_array_mut" => {
            let is_mut = method == "as_array_mut";
            let opt = match jr {
                JsonRepr::Array(ahid) => Some(Value::Ref(Place::heap(ahid, is_mut))),
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_object" | "as_object_mut" => {
            let is_mut = method == "as_object_mut";
            let opt = match jr {
                JsonRepr::Object(ohid) => Some(Value::Ref(Place::heap(ohid, is_mut))),
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "get" => {
            let key = read_str(module, heap, locals, &args[0])?.to_string();
            let opt = match jr {
                JsonRepr::Object(ohid) => {
                    let vk = ValueKey::String(key);
                    match heap.get(ohid)? {
                        HeapObj::BTreeMap(m) if m.contains_key(&vk) => Some(Value::Ref(Place {
                            root: PlaceRoot::Heap(ohid),
                            proj: vec![Projection::MapKey(vk)],
                            is_mut: false,
                        })),
                        _ => None,
                    }
                }
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "get_index" => {
            let idx = as_usize_arg(&args[0], "JsonValue::get_index")?;
            let opt = match jr {
                JsonRepr::Array(ahid) => match heap.get(ahid)? {
                    HeapObj::Vec(v) if idx < v.len() => Some(Value::Ref(Place {
                        root: PlaceRoot::Heap(ahid),
                        proj: vec![Projection::Index(idx)],
                        is_mut: false,
                    })),
                    _ => None,
                },
                _ => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        _ => {
            return Err(VmError::InvalidBytecode(format!(
                "unknown JsonValue method `{method}`"
            )));
        }
    };
    Ok(MethodAction::Done { val, fuel: 2 })
}

fn eval_regex_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(rhid) = peeled else {
        return Err(VmError::InvalidBytecode("Regex method on non-heap".into()));
    };
    let (pattern, re) = match heap.get(rhid)? {
        HeapObj::Regex(cr) => (cr.pattern.clone(), cr.inner.clone()),
        other => return Err(VmError::InvalidBytecode(format!("expected Regex, got {other:?}"))),
    };
    match method {
        "as_str" => {
            let shid = heap.alloc_string(pattern)?;
            Ok(MethodAction::Done {
                val: Value::Ref(Place::heap(shid, false)),
                fuel: 1,
            })
        }
        "is_match" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let matched = re.is_match(text);
            let fuel = 5 + (text.len() as u64) / 8;
            Ok(MethodAction::Done {
                val: Value::Bool(matched),
                fuel,
            })
        }
        "find" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let fuel = 5 + (text.len() as u64) / 8;
            let hit = re
                .find(text)
                .map(|m| (m.start(), m.end(), m.as_str().to_string()));
            let opt = match hit {
                Some((start, end, txt)) => {
                    let thid = heap.alloc_string(txt)?;
                    let mhid = heap.alloc(HeapObj::RegexMatch {
                        start: start as u64,
                        end: end as u64,
                        text: thid,
                    })?;
                    Some(Value::Heap(mhid))
                }
                None => None,
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel,
            })
        }
        "find_all" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let fuel = 5 + (text.len() as u64) / 8;
            let matches: Vec<(usize, usize, String)> = re
                .find_iter(text)
                .map(|m| (m.start(), m.end(), m.as_str().to_string()))
                .collect();
            let _ = heap.precheck_array_bytes(matches.len(), 64)?;
            let mut out = Vec::with_capacity(matches.len());
            for (start, end, txt) in matches {
                let thid = heap.alloc_string(txt)?;
                let mhid = heap.alloc(HeapObj::RegexMatch {
                    start: start as u64,
                    end: end as u64,
                    text: thid,
                })?;
                out.push(Value::Heap(mhid));
            }
            let vhid = heap.alloc(HeapObj::Vec(out))?;
            Ok(MethodAction::Done {
                val: Value::Heap(vhid),
                fuel,
            })
        }
        "captures" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let fuel = 5 + (text.len() as u64) / 8;
            let cap_data: Option<Vec<Option<(usize, usize, String)>>> = re.captures(text).map(|caps| {
                (0..caps.len())
                    .map(|i| {
                        caps.get(i)
                            .map(|m| (m.start(), m.end(), m.as_str().to_string()))
                    })
                    .collect()
            });
            let opt = match cap_data {
                Some(groups_raw) => {
                    let chid = alloc_captures(heap, groups_raw)?;
                    Some(Value::Heap(chid))
                }
                None => None,
            };
            let ohid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel,
            })
        }
        "captures_all" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let fuel = 5 + (text.len() as u64) / 8;
            let all_caps: Vec<Vec<Option<(usize, usize, String)>>> = re
                .captures_iter(text)
                .map(|caps| {
                    (0..caps.len())
                        .map(|i| {
                            caps.get(i)
                                .map(|m| (m.start(), m.end(), m.as_str().to_string()))
                        })
                        .collect()
                })
                .collect();
            let _ = heap.precheck_array_bytes(all_caps.len(), 64)?;
            let mut out = Vec::with_capacity(all_caps.len());
            for groups_raw in all_caps {
                let chid = alloc_captures(heap, groups_raw)?;
                out.push(Value::Heap(chid));
            }
            let vhid = heap.alloc(HeapObj::Vec(out))?;
            Ok(MethodAction::Done {
                val: Value::Heap(vhid),
                fuel,
            })
        }
        "replace" | "replace_all" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let rep = read_str(module, heap, locals, &args[1])?;
            heap.precheck_bytes((text.len() as u64).saturating_add(rep.len() as u64).saturating_mul(2))?;
            let out = if method == "replace" {
                re.replace(text, rep).into_owned()
            } else {
                re.replace_all(text, rep).into_owned()
            };
            let fuel = 5 + ((text.len() + out.len()) as u64) / 8;
            let shid = heap.alloc_string(out)?;
            Ok(MethodAction::Done {
                val: Value::Heap(shid),
                fuel,
            })
        }
        "split" => {
            let text = read_str(module, heap, locals, &args[0])?;
            let fuel = 5 + (text.len() as u64) / 8;
            let parts: Vec<String> = re.split(text).map(ToString::to_string).collect();
            let _ = heap.precheck_array_bytes(parts.len(), SLOT_BYTES)?;
            let mut out = Vec::with_capacity(parts.len());
            for p in parts {
                let shid = heap.alloc_string(p)?;
                out.push(Value::Heap(shid));
            }
            let vhid = heap.alloc(HeapObj::Vec(out))?;
            Ok(MethodAction::Done {
                val: Value::Heap(vhid),
                fuel,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown Regex method `{method}`"
        ))),
    }
}

fn alloc_captures(
    heap: &mut GcHeapMut<'_>,
    groups_raw: Vec<Option<(usize, usize, String)>>,
) -> Result<HeapId, VmError> {
    let mut groups = Vec::with_capacity(groups_raw.len());
    for g in groups_raw {
        match g {
            None => groups.push(None),
            Some((start, end, txt)) => {
                let thid = heap.alloc_string(txt)?;
                let mhid = heap.alloc(HeapObj::RegexMatch {
                    start: start as u64,
                    end: end as u64,
                    text: thid,
                })?;
                groups.push(Some(mhid));
            }
        }
    }
    heap.alloc(HeapObj::Captures { groups })
}

fn eval_captures_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(chid) = peeled else {
        return Err(VmError::InvalidBytecode("Captures method on non-heap".into()));
    };
    let groups = match heap.get(chid)? {
        HeapObj::Captures { groups } => groups.clone(),
        other => return Err(VmError::InvalidBytecode(format!("expected Captures, got {other:?}"))),
    };
    let val = match method {
        "len" => Value::Usize(groups.len() as u64),
        "is_empty" => Value::Bool(groups.is_empty()),
        "get" => {
            let idx = as_usize_arg(&args[0], "Captures::get")?;
            let opt = groups
                .get(idx)
                .and_then(|g| *g)
                .map(|mhid| Value::Ref(Place::heap(mhid, false)));
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        "as_str" => {
            let idx = as_usize_arg(&args[0], "Captures::as_str")?;
            let opt = match groups.get(idx).and_then(|g| *g) {
                Some(mhid) => match heap.get(mhid)? {
                    HeapObj::RegexMatch { text, .. } => {
                        Some(Value::Ref(Place::heap(*text, false)))
                    }
                    _ => None,
                },
                None => None,
            };
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        _ => {
            return Err(VmError::InvalidBytecode(format!(
                "unknown Captures method `{method}`"
            )));
        }
    };
    Ok(MethodAction::Done { val, fuel: 2 })
}

fn eval_range_method(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let peeled = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(rhid) = peeled else {
        return Err(VmError::InvalidBytecode("Range method on non-heap".into()));
    };
    let (start, end, inclusive) = match heap.get(rhid)? {
        HeapObj::Range {
            start,
            end,
            inclusive,
        } => (start.clone(), end.clone(), *inclusive),
        other => return Err(VmError::InvalidBytecode(format!("expected Range, got {other:?}"))),
    };
    match method {
        "contains" => {
            let item = peel_ref_or_box(module, heap, locals, &args[0])?;
            let ge_start = match &start {
                None => true,
                Some(s) => val_partial_cmp(module, heap, locals, &item, s, 0)?
                    .is_some_and(|o| o != Ordering::Less),
            };
            let le_end = match &end {
                None => true,
                Some(e) => {
                    val_partial_cmp(module, heap, locals, &item, e, 0)?.is_some_and(|o| {
                        if inclusive {
                            o != Ordering::Greater
                        } else {
                            o == Ordering::Less
                        }
                    })
                }
            };
            Ok(MethodAction::Done {
                val: Value::Bool(ge_start && le_end),
                fuel: 2,
            })
        }
        "is_empty" => {
            let empty = match (&start, &end) {
                (Some(s), Some(e)) => {
                    match val_partial_cmp(module, heap, locals, s, e, 0)? {
                        Some(ord) => {
                            if inclusive {
                                ord == Ordering::Greater
                            } else {
                                ord != Ordering::Less
                            }
                        }
                        None => true,
                    }
                }
                _ => false,
            };
            Ok(MethodAction::Done {
                val: Value::Bool(empty),
                fuel: 2,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown Range method `{method}`"
        ))),
    }
}

fn eval_ordering_method(
    module: &BcModule,
    heap: &MeteredHeap,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let Value::Ordering(o) = peel_ref_or_box(module, heap, locals, receiver)? else {
        return Err(VmError::InvalidBytecode("expected Ordering receiver".into()));
    };
    let val = match method {
        "then" => {
            if o != OrderingVal::Equal {
                Value::Ordering(o)
            } else {
                args[0].clone()
            }
        }
        "reverse" => Value::Ordering(match o {
            OrderingVal::Less => OrderingVal::Greater,
            OrderingVal::Equal => OrderingVal::Equal,
            OrderingVal::Greater => OrderingVal::Less,
        }),
        "is_eq" => Value::Bool(o == OrderingVal::Equal),
        "is_ne" => Value::Bool(o != OrderingVal::Equal),
        "is_lt" => Value::Bool(o == OrderingVal::Less),
        "is_le" => Value::Bool(o != OrderingVal::Greater),
        "is_gt" => Value::Bool(o == OrderingVal::Greater),
        "is_ge" => Value::Bool(o != OrderingVal::Less),
        _ => {
            return Err(VmError::InvalidBytecode(format!(
                "unknown Ordering method `{method}`"
            )));
        }
    };
    Ok(MethodAction::Done { val, fuel: 1 })
}

fn eval_bool_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let Value::Bool(b) = peel_ref_or_box(module, heap, locals, receiver)? else {
        return Err(VmError::InvalidBytecode("expected bool receiver".into()));
    };
    match method {
        "then_some" => {
            let opt = if b { Some(args[0].clone()) } else { None };
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok(MethodAction::Done {
                val: Value::Heap(hid),
                fuel: 2,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown bool method `{method}`"
        ))),
    }
}

fn eval_char_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let Value::Char(c) = peel_ref_or_box(module, heap, locals, receiver)? else {
        return Err(VmError::InvalidBytecode("expected char receiver".into()));
    };
    let val = match method {
        "is_alphabetic" => Value::Bool(c.is_alphabetic()),
        "is_alphanumeric" => Value::Bool(c.is_alphanumeric()),
        "is_numeric" => Value::Bool(c.is_numeric()),
        "is_ascii" => Value::Bool(c.is_ascii()),
        "is_ascii_digit" => Value::Bool(c.is_ascii_digit()),
        "is_ascii_hexdigit" => Value::Bool(c.is_ascii_hexdigit()),
        "is_ascii_alphabetic" => Value::Bool(c.is_ascii_alphabetic()),
        "is_ascii_alphanumeric" => Value::Bool(c.is_ascii_alphanumeric()),
        "is_ascii_whitespace" => Value::Bool(c.is_ascii_whitespace()),
        "is_ascii_punctuation" => Value::Bool(c.is_ascii_punctuation()),
        "is_ascii_graphic" => Value::Bool(c.is_ascii_graphic()),
        "is_ascii_control" => Value::Bool(c.is_ascii_control()),
        "is_control" => Value::Bool(c.is_control()),
        "is_whitespace" => Value::Bool(c.is_whitespace()),
        "is_uppercase" => Value::Bool(c.is_uppercase()),
        "is_lowercase" => Value::Bool(c.is_lowercase()),
        "is_ascii_uppercase" => Value::Bool(c.is_ascii_uppercase()),
        "is_ascii_lowercase" => Value::Bool(c.is_ascii_lowercase()),
        "to_ascii_lowercase" => Value::Char(c.to_ascii_lowercase()),
        "to_ascii_uppercase" => Value::Char(c.to_ascii_uppercase()),
        "len_utf8" => Value::Usize(c.len_utf8() as u64),
        "to_digit" => {
            let Value::U32(radix) = args[0] else {
                return Err(VmError::InvalidBytecode("char::to_digit expects u32".into()));
            };
            if radix > 36 {
                return Err(vm_panic("to_digit: radix is too high (maximum 36)"));
            }
            if radix < 2 {
                return Err(vm_panic("to_digit: radix must be at least 2"));
            }
            let opt = c.to_digit(radix).map(Value::U32);
            Value::Heap(heap.alloc(HeapObj::Option(opt))?)
        }
        _ => {
            return Err(VmError::InvalidBytecode(format!(
                "unknown char method `{method}`"
            )));
        }
    };
    Ok(MethodAction::Done { val, fuel: 1 })
}

macro_rules! impl_float_method {
    ($fn_name:ident, $fty:ty, $variant:path, $bits_variant:path, $label:literal) => {
        fn $fn_name(
            module: &BcModule,
            heap: &mut GcHeapMut<'_>,
            locals: &dyn LocalReader,
            method: &str,
            receiver: &Value,
            args: &[Value],
        ) -> Result<MethodAction, VmError> {
            let recv = peel_ref_or_box(module, heap, locals, receiver)?;
            let $variant(f) = recv else {
                return Err(VmError::InvalidBytecode(concat!("expected ", $label, " receiver").into()));
            };
            let val = match method {
                "abs" => $variant(f.abs()),
                "floor" => $variant(f.floor()),
                "ceil" => $variant(f.ceil()),
                "round" => $variant(f.round()),
                "trunc" => $variant(f.trunc()),
                "fract" => $variant(f.fract()),
                "sqrt" => $variant(f.sqrt()),
                "sin" => $variant(f.sin()),
                "cos" => $variant(f.cos()),
                "tan" => $variant(f.tan()),
                "ln" => $variant(f.ln()),
                "log10" => $variant(f.log10()),
                "log2" => $variant(f.log2()),
                "exp" => $variant(f.exp()),
                "signum" => $variant(f.signum()),
                "to_radians" => $variant(f.to_radians()),
                "to_degrees" => $variant(f.to_degrees()),
                "recip" => $variant(f.recip()),
                "is_nan" => Value::Bool(f.is_nan()),
                "is_finite" => Value::Bool(f.is_finite()),
                "is_infinite" => Value::Bool(f.is_infinite()),
                "is_normal" => Value::Bool(f.is_normal()),
                "is_subnormal" => Value::Bool(f.is_subnormal()),
                "is_sign_positive" => Value::Bool(f.is_sign_positive()),
                "is_sign_negative" => Value::Bool(f.is_sign_negative()),
                "to_bits" => $bits_variant(f.to_bits()),
                "to_le_bytes" => {
                    let elems: Vec<Value> = f.to_le_bytes().into_iter().map(Value::U8).collect();
                    Value::Heap(heap.alloc(HeapObj::Array(elems))?)
                }
                "to_be_bytes" => {
                    let elems: Vec<Value> = f.to_be_bytes().into_iter().map(Value::U8).collect();
                    Value::Heap(heap.alloc(HeapObj::Array(elems))?)
                }
                "to_ne_bytes" => {
                    let elems: Vec<Value> = f.to_ne_bytes().into_iter().map(Value::U8).collect();
                    Value::Heap(heap.alloc(HeapObj::Array(elems))?)
                }
                "powf" => {
                    let $variant(e) = args[0] else {
                        return Err(VmError::InvalidBytecode("powf arg mismatch".into()));
                    };
                    $variant(f.powf(e))
                }
                "min" => {
                    let $variant(o) = args[0] else {
                        return Err(VmError::InvalidBytecode("min arg mismatch".into()));
                    };
                    $variant(f.min(o))
                }
                "max" => {
                    let $variant(o) = args[0] else {
                        return Err(VmError::InvalidBytecode("max arg mismatch".into()));
                    };
                    $variant(f.max(o))
                }
                "copysign" => {
                    let $variant(s) = args[0] else {
                        return Err(VmError::InvalidBytecode("copysign arg mismatch".into()));
                    };
                    $variant(f.copysign(s))
                }
                "powi" => {
                    let Value::I32(e) = args[0] else {
                        return Err(VmError::InvalidBytecode("powi expects i32".into()));
                    };
                    $variant(f.powi(e))
                }
                "clamp" => {
                    let ($variant(min), $variant(max)) = (&args[0], &args[1]) else {
                        return Err(VmError::InvalidBytecode("clamp arg mismatch".into()));
                    };
                    if min.is_nan() || max.is_nan() {
                        return Err(vm_panic("min > max, or either was NaN"));
                    }
                    if *min > *max {
                        return Err(vm_panic("min > max"));
                    }
                    $variant(f.clamp(*min, *max))
                }
                "total_cmp" => {
                    let other_v = peel_ref_or_box(module, heap, locals, &args[0])?;
                    let $variant(o) = other_v else {
                        return Err(VmError::InvalidBytecode("total_cmp arg mismatch".into()));
                    };
                    Value::Ordering(OrderingVal::from(f.total_cmp(&o)))
                }
                _ => {
                    return Err(VmError::InvalidBytecode(format!(
                        "unknown {} method `{method}`",
                        $label
                    )));
                }
            };
            Ok(MethodAction::Done { val, fuel: 2 })
        }
    };
}

impl_float_method!(eval_f32_method, f32, Value::F32, Value::U32, "f32");
impl_float_method!(eval_f64_method, f64, Value::F64, Value::U64, "f64");

fn eval_int_method(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &dyn LocalReader,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let recv = peel_ref_or_box(module, heap, locals, receiver)?;
    match recv {
        Value::U8(x) if matches!(method, "is_ascii" | "is_ascii_digit" | "is_ascii_hexdigit" | "is_ascii_alphabetic" | "is_ascii_alphanumeric" | "is_ascii_whitespace" | "is_ascii_punctuation" | "is_ascii_graphic" | "is_ascii_control" | "is_ascii_uppercase" | "is_ascii_lowercase" | "to_ascii_lowercase" | "to_ascii_uppercase") => {
            let val = match method {
                "is_ascii" => Value::Bool(x.is_ascii()),
                "is_ascii_digit" => Value::Bool(x.is_ascii_digit()),
                "is_ascii_hexdigit" => Value::Bool(x.is_ascii_hexdigit()),
                "is_ascii_alphabetic" => Value::Bool(x.is_ascii_alphabetic()),
                "is_ascii_alphanumeric" => Value::Bool(x.is_ascii_alphanumeric()),
                "is_ascii_whitespace" => Value::Bool(x.is_ascii_whitespace()),
                "is_ascii_punctuation" => Value::Bool(x.is_ascii_punctuation()),
                "is_ascii_graphic" => Value::Bool(x.is_ascii_graphic()),
                "is_ascii_control" => Value::Bool(x.is_ascii_control()),
                "is_ascii_uppercase" => Value::Bool(x.is_ascii_uppercase()),
                "is_ascii_lowercase" => Value::Bool(x.is_ascii_lowercase()),
                "to_ascii_lowercase" => Value::U8(x.to_ascii_lowercase()),
                "to_ascii_uppercase" => Value::U8(x.to_ascii_uppercase()),
                _ => unreachable!(),
            };
            return Ok(MethodAction::Done { val, fuel: 1 });
        }
        _ => {}
    }

    macro_rules! int_ops {
        ($t:ty, $x:expr, $wrap:path, $u_t:ty, $u_wrap:path) => {{
            let x: $t = $x;
            let rhs = |idx: usize| -> Result<$t, VmError> {
                match &args[idx] {
                    $wrap(y) => Ok(*y),
                    other => Err(VmError::InvalidBytecode(format!(
                        "mismatched int arg type {other:?}"
                    ))),
                }
            };
            let u32_arg = |idx: usize| -> Result<u32, VmError> {
                match &args[idx] {
                    Value::U32(n) => Ok(*n),
                    other => Err(VmError::InvalidBytecode(format!(
                        "expected u32 arg, got {other:?}"
                    ))),
                }
            };
            let mk_overflow_pair = |h: &mut MeteredHeap, v: $t, ov: bool| -> Result<Value, VmError> {
                Ok(Value::Heap(h.alloc(HeapObj::Tuple(vec![$wrap(v), Value::Bool(ov)]))?))
            };
            let val = match method {
                "min" => $wrap(x.min(rhs(0)?)),
                "max" => $wrap(x.max(rhs(0)?)),
                "clamp" => {
                    let lo = rhs(0)?;
                    let hi = rhs(1)?;
                    if lo > hi {
                        return Err(vm_panic("min > max"));
                    }
                    $wrap(x.clamp(lo, hi))
                }
                "abs_diff" => $u_wrap(x.abs_diff(rhs(0)?) as $u_t),
                "checked_add" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_add(rhs(0)?).map($wrap)))?),
                "checked_sub" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_sub(rhs(0)?).map($wrap)))?),
                "checked_mul" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_mul(rhs(0)?).map($wrap)))?),
                "checked_div" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_div(rhs(0)?).map($wrap)))?),
                "checked_rem" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_rem(rhs(0)?).map($wrap)))?),
                "checked_neg" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_neg().map($wrap)))?),
                "checked_shl" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_shl(u32_arg(0)?).map($wrap)))?),
                "checked_shr" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_shr(u32_arg(0)?).map($wrap)))?),
                "checked_pow" => Value::Heap(heap.alloc(HeapObj::Option(x.checked_pow(u32_arg(0)?).map($wrap)))?),
                "saturating_add" => $wrap(x.saturating_add(rhs(0)?)),
                "saturating_sub" => $wrap(x.saturating_sub(rhs(0)?)),
                "saturating_mul" => $wrap(x.saturating_mul(rhs(0)?)),
                "saturating_div" => {
                    let d = rhs(0)?;
                    if d == 0 {
                        return Err(vm_panic("attempt to divide by zero"));
                    }
                    $wrap(x.saturating_div(d))
                }
                "saturating_pow" => $wrap(x.saturating_pow(u32_arg(0)?)),
                "wrapping_add" => $wrap(x.wrapping_add(rhs(0)?)),
                "wrapping_sub" => $wrap(x.wrapping_sub(rhs(0)?)),
                "wrapping_mul" => $wrap(x.wrapping_mul(rhs(0)?)),
                "wrapping_div" => {
                    let d = rhs(0)?;
                    if d == 0 {
                        return Err(vm_panic("attempt to divide by zero"));
                    }
                    $wrap(x.wrapping_div(d))
                }
                "wrapping_rem" => {
                    let d = rhs(0)?;
                    if d == 0 {
                        return Err(vm_panic("attempt to calculate the remainder with a divisor of zero"));
                    }
                    $wrap(x.wrapping_rem(d))
                }
                "wrapping_neg" => $wrap(x.wrapping_neg()),
                "wrapping_shl" => $wrap(x.wrapping_shl(u32_arg(0)?)),
                "wrapping_shr" => $wrap(x.wrapping_shr(u32_arg(0)?)),
                "wrapping_pow" => $wrap(x.wrapping_pow(u32_arg(0)?)),
                "overflowing_add" => {
                    let (v, ov) = x.overflowing_add(rhs(0)?);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_sub" => {
                    let (v, ov) = x.overflowing_sub(rhs(0)?);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_mul" => {
                    let (v, ov) = x.overflowing_mul(rhs(0)?);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_div" => {
                    let d = rhs(0)?;
                    if d == 0 {
                        return Err(vm_panic("attempt to divide by zero"));
                    }
                    let (v, ov) = x.overflowing_div(d);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_rem" => {
                    let d = rhs(0)?;
                    if d == 0 {
                        return Err(vm_panic("attempt to calculate the remainder with a divisor of zero"));
                    }
                    let (v, ov) = x.overflowing_rem(d);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_neg" => {
                    let (v, ov) = x.overflowing_neg();
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_shl" => {
                    let (v, ov) = x.overflowing_shl(u32_arg(0)?);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_shr" => {
                    let (v, ov) = x.overflowing_shr(u32_arg(0)?);
                    mk_overflow_pair(heap, v, ov)?
                }
                "overflowing_pow" => {
                    let (v, ov) = x.overflowing_pow(u32_arg(0)?);
                    mk_overflow_pair(heap, v, ov)?
                }
                "pow" => match x.checked_pow(u32_arg(0)?) {
                    Some(v) => $wrap(v),
                    None => return Err(vm_panic("attempt to multiply with overflow")),
                },
                "count_ones" => Value::U32(x.count_ones()),
                "count_zeros" => Value::U32(x.count_zeros()),
                "leading_zeros" => Value::U32(x.leading_zeros()),
                "trailing_zeros" => Value::U32(x.trailing_zeros()),
                "leading_ones" => Value::U32(x.leading_ones()),
                "trailing_ones" => Value::U32(x.trailing_ones()),
                "swap_bytes" => $wrap(x.swap_bytes()),
                "reverse_bits" => $wrap(x.reverse_bits()),
                "rotate_left" => $wrap(x.rotate_left(u32_arg(0)?)),
                "rotate_right" => $wrap(x.rotate_right(u32_arg(0)?)),
                "to_le_bytes" => {
                    let elems: Vec<Value> = x.to_le_bytes().into_iter().map(Value::U8).collect();
                    Value::Heap(heap.alloc(HeapObj::Array(elems))?)
                }
                "to_be_bytes" => {
                    let elems: Vec<Value> = x.to_be_bytes().into_iter().map(Value::U8).collect();
                    Value::Heap(heap.alloc(HeapObj::Array(elems))?)
                }
                "to_ne_bytes" => {
                    let elems: Vec<Value> = x.to_ne_bytes().into_iter().map(Value::U8).collect();
                    Value::Heap(heap.alloc(HeapObj::Array(elems))?)
                }
                _ => {
                    return Err(VmError::InvalidBytecode(format!(
                        "unknown integer method `{method}`"
                    )));
                }
            };
            Ok(MethodAction::Done { val, fuel: 1 })
        }};
    }

    macro_rules! signed_int_ops {
        ($t:ty, $x:expr, $wrap:path, $u_t:ty, $u_wrap:path) => {{
            let x: $t = $x;
            match method {
                "abs" => match x.checked_abs() {
                    Some(v) => Ok(MethodAction::Done { val: $wrap(v), fuel: 1 }),
                    None => Err(vm_panic("attempt to negate with overflow")),
                },
                "unsigned_abs" => Ok(MethodAction::Done { val: $u_wrap(x.unsigned_abs() as $u_t), fuel: 1 }),
                "signum" => Ok(MethodAction::Done { val: $wrap(x.signum()), fuel: 1 }),
                "saturating_abs" => Ok(MethodAction::Done { val: $wrap(x.saturating_abs()), fuel: 1 }),
                "wrapping_abs" => Ok(MethodAction::Done { val: $wrap(x.wrapping_abs()), fuel: 1 }),
                "checked_abs" => {
                    let v = Value::Heap(heap.alloc(HeapObj::Option(x.checked_abs().map($wrap)))?);
                    Ok(MethodAction::Done { val: v, fuel: 1 })
                }
                "overflowing_abs" => {
                    let (v, ov) = x.overflowing_abs();
                    let pv = Value::Heap(heap.alloc(HeapObj::Tuple(vec![$wrap(v), Value::Bool(ov)]))?);
                    Ok(MethodAction::Done { val: pv, fuel: 1 })
                }
                _ => int_ops!($t, x, $wrap, $u_t, $u_wrap),
            }
        }};
    }

    match recv {
        Value::I8(x) => signed_int_ops!(i8, x, Value::I8, u8, Value::U8),
        Value::I16(x) => signed_int_ops!(i16, x, Value::I16, u16, Value::U16),
        Value::I32(x) => signed_int_ops!(i32, x, Value::I32, u32, Value::U32),
        Value::I64(x) => signed_int_ops!(i64, x, Value::I64, u64, Value::U64),
        Value::I128(x) => signed_int_ops!(i128, x, Value::I128, u128, Value::U128),
        Value::Isize(x) => signed_int_ops!(i64, x, Value::Isize, u64, Value::Usize),
        Value::U8(x) => int_ops!(u8, x, Value::U8, u8, Value::U8),
        Value::U16(x) => int_ops!(u16, x, Value::U16, u16, Value::U16),
        Value::U32(x) => int_ops!(u32, x, Value::U32, u32, Value::U32),
        Value::U64(x) => int_ops!(u64, x, Value::U64, u64, Value::U64),
        Value::U128(x) => int_ops!(u128, x, Value::U128, u128, Value::U128),
        Value::Usize(x) => int_ops!(u64, x, Value::Usize, u64, Value::Usize),
        other => Err(VmError::InvalidBytecode(format!(
            "expected integer receiver for `{method}`, got {other:?}"
        ))),
    }
}

fn eval_rc_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &L,
    method: &str,
    receiver: &Value,
) -> Result<MethodAction, VmError> {
    let rv = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Rc(hid) = rv else {
        return Err(VmError::InvalidBytecode(format!(
            "Rc::{method} on {rv:?}"
        )));
    };
    match method {
        "clone" => {
            let HeapObj::RcBox { strong, .. } = heap.get_mut(hid)? else {
                return Err(VmError::InvalidBytecode("Rc target not RcBox".into()));
            };
            *strong = strong.saturating_add(1);
            Ok(MethodAction::Done {
                val: Value::Rc(hid),
                fuel: 2,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!("unknown Rc method `{method}`"))),
    }
}

fn eval_weak_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &L,
    method: &str,
    receiver: &Value,
) -> Result<MethodAction, VmError> {
    let rv = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Weak(opt_hid) = rv else {
        return Err(VmError::InvalidBytecode(format!(
            "Weak::{method} on {rv:?}"
        )));
    };
    match method {
        "clone" => {
            if let Some(hid) = opt_hid {
                let HeapObj::RcBox { weak, .. } = heap.get_mut(hid)? else {
                    return Err(VmError::InvalidBytecode("Weak target not RcBox".into()));
                };
                *weak = weak.saturating_add(1);
            }
            Ok(MethodAction::Done {
                val: Value::Weak(opt_hid),
                fuel: 2,
            })
        }
        "upgrade" => {
            let can_upgrade = if let Some(hid) = opt_hid {
                let HeapObj::RcBox { strong, .. } = heap.get(hid)? else {
                    return Err(VmError::InvalidBytecode("Weak target not RcBox".into()));
                };
                *strong > 0
            } else {
                false
            };
            let ohid = heap.alloc(HeapObj::Option(None))?;
            if can_upgrade && let Some(hid) = opt_hid {
                if let HeapObj::RcBox { strong, .. } = heap.get_mut(hid)? {
                    *strong = strong.saturating_add(1);
                }
                *heap.get_mut(ohid)? = HeapObj::Option(Some(Value::Rc(hid)));
            }
            Ok(MethodAction::Done {
                val: Value::Heap(ohid),
                fuel: 2,
            })
        }
        "strong_count" => {
            let count = match opt_hid {
                Some(hid) => match heap.get(hid)? {
                    HeapObj::RcBox { strong, .. } => *strong as u64,
                    _ => 0,
                },
                None => 0,
            };
            Ok(MethodAction::Done {
                val: Value::Usize(count),
                fuel: 1,
            })
        }
        "weak_count" => {
            let count = match opt_hid {
                Some(hid) => match heap.get(hid)? {
                    HeapObj::RcBox { strong, weak, .. } if *strong > 0 => *weak as u64,
                    _ => 0,
                },
                None => 0,
            };
            Ok(MethodAction::Done {
                val: Value::Usize(count),
                fuel: 1,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!("unknown Weak method `{method}`"))),
    }
}

fn eval_refcell_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let cell_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
    match method {
        "borrow" => {
            let HeapObj::RefCell { borrow_state, .. } = heap.get(cell_hid)? else {
                return Err(VmError::InvalidBytecode("RefCell::borrow on non-RefCell".into()));
            };
            if *borrow_state < 0 {
                return Err(vm_panic("RefCell already mutably borrowed"));
            }
            let ghid = heap.alloc(HeapObj::RefGuard {
                cell_hid,
                is_mut: false,
                active: true,
            })?;
            if let HeapObj::RefCell { borrow_state, .. } = heap.get_mut(cell_hid)? {
                *borrow_state += 1;
            }
            Ok(MethodAction::Done {
                val: Value::RefGuard(ghid),
                fuel: 2,
            })
        }
        "borrow_mut" => {
            let HeapObj::RefCell { borrow_state, .. } = heap.get(cell_hid)? else {
                return Err(VmError::InvalidBytecode(
                    "RefCell::borrow_mut on non-RefCell".into(),
                ));
            };
            if *borrow_state != 0 {
                return Err(vm_panic("RefCell already borrowed"));
            }
            let ghid = heap.alloc(HeapObj::RefGuard {
                cell_hid,
                is_mut: true,
                active: true,
            })?;
            if let HeapObj::RefCell { borrow_state, .. } = heap.get_mut(cell_hid)? {
                *borrow_state = -1;
            }
            Ok(MethodAction::Done {
                val: Value::RefGuard(ghid),
                fuel: 2,
            })
        }
        "try_borrow" => {
            let can_borrow = match heap.get(cell_hid)? {
                HeapObj::RefCell { borrow_state, .. } => *borrow_state >= 0,
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "RefCell::try_borrow on non-RefCell".into(),
                    ));
                }
            };
            let (inner_obj, inner_cost) = if can_borrow {
                (
                    HeapObj::RefGuard {
                        cell_hid,
                        is_mut: false,
                        active: false,
                    },
                    32u64,
                )
            } else {
                (HeapObj::BorrowError, 16u64)
            };
            heap.precheck_bytes(
                inner_cost
                    .saturating_add(BASE_OBJ_BYTES)
                    .saturating_add(SLOT_BYTES),
            )?;
            let inner_hid = heap.alloc(inner_obj)?;
            let rhid = heap.alloc(HeapObj::Result(Ok(Value::Unit)))?;
            if can_borrow {
                if let HeapObj::RefCell { borrow_state, .. } = heap.get_mut(cell_hid)? {
                    *borrow_state += 1;
                }
                if let HeapObj::RefGuard { active, .. } = heap.get_mut(inner_hid)? {
                    *active = true;
                }
                *heap.get_mut(rhid)? = HeapObj::Result(Ok(Value::RefGuard(inner_hid)));
            } else {
                *heap.get_mut(rhid)? = HeapObj::Result(Err(Value::Heap(inner_hid)));
            }
            Ok(MethodAction::Done {
                val: Value::Heap(rhid),
                fuel: 2,
            })
        }
        "try_borrow_mut" => {
            let can_borrow = match heap.get(cell_hid)? {
                HeapObj::RefCell { borrow_state, .. } => *borrow_state == 0,
                _ => {
                    return Err(VmError::InvalidBytecode(
                        "RefCell::try_borrow_mut on non-RefCell".into(),
                    ));
                }
            };
            let (inner_obj, inner_cost) = if can_borrow {
                (
                    HeapObj::RefGuard {
                        cell_hid,
                        is_mut: true,
                        active: false,
                    },
                    32u64,
                )
            } else {
                (HeapObj::BorrowMutError, 16u64)
            };
            heap.precheck_bytes(
                inner_cost
                    .saturating_add(BASE_OBJ_BYTES)
                    .saturating_add(SLOT_BYTES),
            )?;
            let inner_hid = heap.alloc(inner_obj)?;
            let rhid = heap.alloc(HeapObj::Result(Ok(Value::Unit)))?;
            if can_borrow {
                if let HeapObj::RefCell { borrow_state, .. } = heap.get_mut(cell_hid)? {
                    *borrow_state = -1;
                }
                if let HeapObj::RefGuard { active, .. } = heap.get_mut(inner_hid)? {
                    *active = true;
                }
                *heap.get_mut(rhid)? = HeapObj::Result(Ok(Value::RefGuard(inner_hid)));
            } else {
                *heap.get_mut(rhid)? = HeapObj::Result(Err(Value::Heap(inner_hid)));
            }
            Ok(MethodAction::Done {
                val: Value::Heap(rhid),
                fuel: 2,
            })
        }
        "replace" => {
            let new_v = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("RefCell::replace expects 1 arg".into()))?;
            let HeapObj::RefCell { val, borrow_state } = heap.get_mut(cell_hid)? else {
                return Err(VmError::InvalidBytecode(
                    "RefCell::replace on non-RefCell".into(),
                ));
            };
            if *borrow_state != 0 {
                return Err(vm_panic("RefCell already borrowed"));
            }
            let old = std::mem::replace(val, new_v);
            Ok(MethodAction::Done { val: old, fuel: 2 })
        }
        "into_inner" => {
            let HeapObj::RefCell { val, .. } = heap.get_mut(cell_hid)? else {
                return Err(VmError::InvalidBytecode(
                    "RefCell::into_inner on non-RefCell".into(),
                ));
            };
            let old = std::mem::replace(val, Value::Unit);
            Ok(MethodAction::Done { val: old, fuel: 2 })
        }
        "get_mut" => {
            let HeapObj::RefCell { .. } = heap.get(cell_hid)? else {
                return Err(VmError::InvalidBytecode(
                    "RefCell::get_mut on non-RefCell".into(),
                ));
            };
            Ok(MethodAction::Done {
                val: Value::Ref(Place {
                    root: PlaceRoot::Heap(cell_hid),
                    proj: vec![Projection::Deref],
                    is_mut: true,
                }),
                fuel: 1,
            })
        }
        "clone" => {
            let cloned = heap.deep_clone_value(&Value::Heap(cell_hid))?;
            Ok(MethodAction::Done {
                val: cloned,
                fuel: 3,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown RefCell method `{method}`"
        ))),
    }
}

fn eval_cell_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &L,
    method: &str,
    receiver: &Value,
    args: &[Value],
) -> Result<MethodAction, VmError> {
    let cell_hid = resolve_mut_heap_id(module, heap, locals, receiver)?;
    match method {
        "get" => {
            let cur = match heap.get(cell_hid)? {
                HeapObj::Cell(v) => v.clone(),
                _ => return Err(VmError::InvalidBytecode("Cell::get on non-Cell".into())),
            };
            let copied = heap.copy_if_copy_aggregate(module, &cur)?;
            Ok(MethodAction::Done {
                val: copied,
                fuel: 2,
            })
        }
        "set" => {
            let new_v = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Cell::set expects 1 arg".into()))?;
            let HeapObj::Cell(val) = heap.get_mut(cell_hid)? else {
                return Err(VmError::InvalidBytecode("Cell::set on non-Cell".into()));
            };
            let old = std::mem::replace(val, new_v);
            heap.drop_value(old)?;
            Ok(MethodAction::Done {
                val: Value::Unit,
                fuel: 2,
            })
        }
        "replace" => {
            let new_v = args
                .first()
                .cloned()
                .ok_or_else(|| VmError::InvalidBytecode("Cell::replace expects 1 arg".into()))?;
            let HeapObj::Cell(val) = heap.get_mut(cell_hid)? else {
                return Err(VmError::InvalidBytecode("Cell::replace on non-Cell".into()));
            };
            let old = std::mem::replace(val, new_v);
            Ok(MethodAction::Done { val: old, fuel: 2 })
        }
        "into_inner" => {
            let HeapObj::Cell(val) = heap.get_mut(cell_hid)? else {
                return Err(VmError::InvalidBytecode(
                    "Cell::into_inner on non-Cell".into(),
                ));
            };
            let old = std::mem::replace(val, Value::Unit);
            Ok(MethodAction::Done { val: old, fuel: 2 })
        }
        "get_mut" => {
            let HeapObj::Cell(_) = heap.get(cell_hid)? else {
                return Err(VmError::InvalidBytecode(
                    "Cell::get_mut on non-Cell".into(),
                ));
            };
            Ok(MethodAction::Done {
                val: Value::Ref(Place {
                    root: PlaceRoot::Heap(cell_hid),
                    proj: vec![Projection::Deref],
                    is_mut: true,
                }),
                fuel: 1,
            })
        }
        "clone" => {
            let cloned = heap.deep_clone_value(&Value::Heap(cell_hid))?;
            Ok(MethodAction::Done {
                val: cloned,
                fuel: 3,
            })
        }
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown Cell method `{method}`"
        ))),
    }
}

fn eval_borrow_error_method<L: LocalWriter>(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    locals: &L,
    method: &str,
    receiver: &Value,
) -> Result<MethodAction, VmError> {
    let rv = peel_ref_or_box(module, heap, locals, receiver)?;
    let Value::Heap(hid) = rv else {
        return Err(VmError::InvalidBytecode(format!(
            "BorrowError::{method} on {rv:?}"
        )));
    };
    match method {
        "clone" => match heap.get(hid)? {
            HeapObj::BorrowError => {
                let nhid = heap.alloc(HeapObj::BorrowError)?;
                Ok(MethodAction::Done {
                    val: Value::Heap(nhid),
                    fuel: 1,
                })
            }
            HeapObj::BorrowMutError => {
                let nhid = heap.alloc(HeapObj::BorrowMutError)?;
                Ok(MethodAction::Done {
                    val: Value::Heap(nhid),
                    fuel: 1,
                })
            }
            other => Err(VmError::InvalidBytecode(format!(
                "BorrowError::clone on {other:?}"
            ))),
        },
        _ => Err(VmError::InvalidBytecode(format!(
            "unknown BorrowError method `{method}`"
        ))),
    }
}
