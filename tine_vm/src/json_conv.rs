use std::collections::BTreeMap;

use tine_bc::BcModule;
use tine_check::hir::{CapTyKind, CheckedTy};
use tine_std::collections::HashMap as DetHashMap;
use tine_std::json::Value as JsonValue;

use crate::error::{LimitKind, VmError};
use crate::heap::{BASE_OBJ_BYTES, GcHeapMut, GrantVal, HeapObj, JsonRepr, MeteredHeap};
use crate::value::{DiffTagVal, OrderingVal, Value, ValueKey};

#[inline]
pub(crate) fn u64_to_wire_json(v: u64) -> JsonValue {
    if let Ok(i) = i64::try_from(v) {
        JsonValue::Int(i)
    } else {
        JsonValue::String(v.to_string())
    }
}

pub(crate) fn estimate_std_json_bytes(val: &JsonValue, depth: usize) -> Result<u64, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match val {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => {
            Ok(BASE_OBJ_BYTES)
        }
        JsonValue::String(s) => Ok(BASE_OBJ_BYTES
            .saturating_mul(2)
            .saturating_add(s.len() as u64)),
        JsonValue::Array(arr) => {
            let mut total = BASE_OBJ_BYTES
                .saturating_mul(2)
                .saturating_add((arr.len() as u64).saturating_mul(32));
            for item in arr {
                total = total.saturating_add(estimate_std_json_bytes(item, depth + 1)?);
            }
            Ok(total)
        }
        JsonValue::Object(obj) => {
            let mut total = BASE_OBJ_BYTES
                .saturating_mul(2)
                .saturating_add(32)
                .saturating_add((obj.len() as u64).saturating_mul(64));
            for (k, v) in obj {
                total = total.saturating_add(BASE_OBJ_BYTES.saturating_add(k.len() as u64));
                total = total.saturating_add(estimate_std_json_bytes(v, depth + 1)?);
            }
            Ok(total)
        }
    }
}

pub(crate) fn estimate_std_json_map_bytes(
    map: &BTreeMap<String, JsonValue>,
) -> Result<u64, VmError> {
    let mut total = 32u64
        .saturating_add((map.len() as u64).saturating_mul(64));
    for (k, v) in map {
        total = total.saturating_add(BASE_OBJ_BYTES.saturating_add(k.len() as u64));
        total = total.saturating_add(estimate_std_json_bytes(v, 0)?);
    }
    Ok(total)
}

/// Converts a VM [`Value`] to a [`tine_std::json::Value`] according to `ty` (or structurally if `ty` is `None`).
pub fn value_to_json(
    module: &BcModule,
    heap: &MeteredHeap,
    ty: Option<&CheckedTy>,
    val: &Value,
    depth: usize,
) -> Result<JsonValue, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match val {
        Value::Unit => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::Char(c) => Ok(JsonValue::String(c.to_string())),
        Value::I8(v) => Ok(JsonValue::Int(*v as i64)),
        Value::I16(v) => Ok(JsonValue::Int(*v as i64)),
        Value::I32(v) => Ok(JsonValue::Int(*v as i64)),
        Value::I64(v) | Value::Isize(v) => Ok(JsonValue::Int(*v)),
        Value::I128(v) => {
            if let Ok(i) = i64::try_from(*v) {
                Ok(JsonValue::Int(i))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        Value::U8(v) => Ok(JsonValue::Int(*v as i64)),
        Value::U16(v) => Ok(JsonValue::Int(*v as i64)),
        Value::U32(v) => Ok(JsonValue::Int(*v as i64)),
        Value::U64(v) | Value::Usize(v) => {
            if let Ok(i) = i64::try_from(*v) {
                Ok(JsonValue::Int(i))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        Value::U128(v) => {
            if let Ok(i) = i64::try_from(*v) {
                Ok(JsonValue::Int(i))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        Value::F32(f) => Ok(JsonValue::Float(*f as f64)),
        Value::F64(f) => Ok(JsonValue::Float(*f)),
        Value::Ordering(o) => Ok(JsonValue::String(
            match o {
                OrderingVal::Less => "Less",
                OrderingVal::Equal => "Equal",
                OrderingVal::Greater => "Greater",
            }
            .to_string(),
        )),
        Value::DiffTag(t) => Ok(JsonValue::String(
            match t {
                DiffTagVal::Equal => "Equal",
                DiffTagVal::Delete => "Delete",
                DiffTagVal::Insert => "Insert",
            }
            .to_string(),
        )),
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(JsonValue::String(s.clone())),
            HeapObj::Box(inner) => {
                let inner_ty = match ty {
                    Some(CheckedTy::Box(t)) => Some(t.as_ref()),
                    _ => None,
                };
                value_to_json(module, heap, inner_ty, inner, depth + 1)
            }
            HeapObj::Option(opt) => match opt {
                None => Ok(JsonValue::Null),
                Some(inner) => {
                    let inner_ty = match ty {
                        Some(CheckedTy::Option(t)) => Some(t.as_ref()),
                        _ => None,
                    };
                    value_to_json(module, heap, inner_ty, inner, depth + 1)
                }
            },
            HeapObj::Result(res) => {
                let mut m = BTreeMap::new();
                match res {
                    Ok(v) => {
                        let ok_ty = match ty {
                            Some(CheckedTy::Result { ok, .. }) => Some(ok.as_ref()),
                            _ => None,
                        };
                        m.insert(
                            "Ok".to_string(),
                            value_to_json(module, heap, ok_ty, v, depth + 1)?,
                        );
                    }
                    Err(e) => {
                        let err_ty = match ty {
                            Some(CheckedTy::Result { err, .. }) => Some(err.as_ref()),
                            _ => None,
                        };
                        m.insert(
                            "Err".to_string(),
                            value_to_json(module, heap, err_ty, e, depth + 1)?,
                        );
                    }
                }
                Ok(JsonValue::Object(m))
            }
            HeapObj::Vec(elems) | HeapObj::Array(elems) => {
                let elem_ty = match ty {
                    Some(CheckedTy::Vec(t)) | Some(CheckedTy::Array { elem: t, .. }) => {
                        Some(t.as_ref())
                    }
                    _ => None,
                };
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    out.push(value_to_json(module, heap, elem_ty, e, depth + 1)?);
                }
                Ok(JsonValue::Array(out))
            }
            HeapObj::Tuple(elems) => {
                let elem_tys = match ty {
                    Some(CheckedTy::Tuple(ts)) => Some(ts.as_slice()),
                    _ => None,
                };
                let mut out = Vec::with_capacity(elems.len());
                for (i, e) in elems.iter().enumerate() {
                    let ety = elem_tys.and_then(|ts| ts.get(i));
                    out.push(value_to_json(module, heap, ety, e, depth + 1)?);
                }
                Ok(JsonValue::Array(out))
            }
            HeapObj::Struct { struct_id, fields } => {
                let desc = module.structs.get(*struct_id as usize).ok_or_else(|| {
                    VmError::InvalidBytecode(format!("invalid struct_id {struct_id}"))
                })?;
                if desc.is_unit {
                    return Ok(JsonValue::Null);
                }
                if desc.is_tuple {
                    let mut out = Vec::with_capacity(fields.len());
                    for (i, fv) in fields.iter().enumerate() {
                        out.push(value_to_json(
                            module,
                            heap,
                            desc.field_tys.get(i),
                            fv,
                            depth + 1,
                        )?);
                    }
                    return Ok(JsonValue::Array(out));
                }
                let mut map = BTreeMap::new();
                for (i, fv) in fields.iter().enumerate() {
                    let fname = desc
                        .field_names
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| i.to_string());
                    map.insert(
                        fname,
                        value_to_json(module, heap, desc.field_tys.get(i), fv, depth + 1)?,
                    );
                }
                Ok(JsonValue::Object(map))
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
                    return Ok(JsonValue::String(vdesc.name.clone()));
                }
                let payload = if vdesc.is_tuple {
                    if fields.len() == 1 {
                        value_to_json(module, heap, vdesc.field_tys.first(), &fields[0], depth + 1)?
                    } else {
                        let mut arr = Vec::with_capacity(fields.len());
                        for (i, fv) in fields.iter().enumerate() {
                            arr.push(value_to_json(
                                module,
                                heap,
                                vdesc.field_tys.get(i),
                                fv,
                                depth + 1,
                            )?);
                        }
                        JsonValue::Array(arr)
                    }
                } else {
                    let mut map = BTreeMap::new();
                    for (i, fv) in fields.iter().enumerate() {
                        let fname = vdesc
                            .field_names
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| i.to_string());
                        map.insert(
                            fname,
                            value_to_json(module, heap, vdesc.field_tys.get(i), fv, depth + 1)?,
                        );
                    }
                    JsonValue::Object(map)
                };
                let mut outer = BTreeMap::new();
                outer.insert(vdesc.name.clone(), payload);
                Ok(JsonValue::Object(outer))
            }
            HeapObj::BTreeMap(m) => map_entries_to_json(
                module,
                heap,
                ty,
                m.iter().map(|(_, (k, v))| (k, v)),
                depth + 1,
            ),
            HeapObj::HashMap(m) => map_entries_to_json(
                module,
                heap,
                ty,
                m.iter().map(|(_, (k, v))| (k, v)),
                depth + 1,
            ),
            HeapObj::BTreeSet(s) => {
                let elem_ty = match ty {
                    Some(CheckedTy::BTreeSet(t)) => Some(t.as_ref()),
                    _ => None,
                };
                let mut out = Vec::with_capacity(s.len());
                for kv in s.values() {
                    out.push(value_to_json(module, heap, elem_ty, kv, depth + 1)?);
                }
                Ok(JsonValue::Array(out))
            }
            HeapObj::HashSet(s) => {
                let elem_ty = match ty {
                    Some(CheckedTy::HashSet(t)) => Some(t.as_ref()),
                    _ => None,
                };
                let mut out = Vec::with_capacity(s.len());
                for kv in s.values() {
                    out.push(value_to_json(module, heap, elem_ty, kv, depth + 1)?);
                }
                Ok(JsonValue::Array(out))
            }
            HeapObj::Json(jr) => json_repr_to_std(heap, jr, depth + 1),
            HeapObj::TineError { variant, message } => {
                let msg = match heap.get(*message)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                let mut m = BTreeMap::new();
                m.insert("variant".to_string(), JsonValue::String(variant.clone()));
                m.insert("message".to_string(), JsonValue::String(msg));
                Ok(JsonValue::Object(m))
            }
            HeapObj::RegexMatch { start, end, text } => {
                let txt = match heap.get(*text)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                let mut m = BTreeMap::new();
                m.insert("start".to_string(), u64_to_wire_json(*start));
                m.insert("end".to_string(), u64_to_wire_json(*end));
                m.insert("text".to_string(), JsonValue::String(txt));
                Ok(JsonValue::Object(m))
            }
            HeapObj::Captures { groups } => {
                let mut out = Vec::with_capacity(groups.len());
                for g in groups {
                    match g {
                        None => out.push(JsonValue::Null),
                        Some(mh) => out.push(value_to_json(
                            module,
                            heap,
                            Some(&CheckedTy::RegexMatch),
                            &Value::Heap(*mh),
                            depth + 1,
                        )?),
                    }
                }
                Ok(JsonValue::Array(out))
            }
            HeapObj::DiffLine { tag, value } => {
                let txt = match heap.get(*value)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                let mut m = BTreeMap::new();
                m.insert(
                    "tag".to_string(),
                    value_to_json(module, heap, None, &Value::DiffTag(*tag), depth + 1)?,
                );
                m.insert("value".to_string(), JsonValue::String(txt));
                Ok(JsonValue::Object(m))
            }
            HeapObj::CapStruct { kind, fields } => {
                let mut m = BTreeMap::new();
                for (k, v) in fields {
                    let wire_key = if matches!(kind, CapTyKind::JudgeQuestion | CapTyKind::JudgeAnswer)
                        && k == "kind"
                    {
                        "type"
                    } else {
                        k.as_str()
                    };
                    let jv = value_to_json(module, heap, None, v, depth + 1)?;
                    if matches!(
                        (*kind, k.as_str()),
                        (CapTyKind::JudgeQuestion, "options")
                            | (CapTyKind::JudgeResponse, "metadata")
                            | (CapTyKind::ExecOpts, "cwd" | "timeout_ms" | "env")
                    ) && jv == JsonValue::Null
                    {
                        continue;
                    }
                    m.insert(wire_key.to_string(), jv);
                }
                Ok(JsonValue::Object(m))
            }
            HeapObj::Grant(g) => {
                let mut m = BTreeMap::new();
                match g {
                    GrantVal::Dir {
                        capability,
                        root,
                        writable,
                    } => {
                        m.insert("kind".to_string(), JsonValue::String("dir".to_string()));
                        m.insert("capability".to_string(), JsonValue::String(capability.clone()));
                        m.insert("root".to_string(), JsonValue::String(root.clone()));
                        m.insert("writable".to_string(), JsonValue::Bool(*writable));
                    }
                    GrantVal::File {
                        capability,
                        path,
                        writable,
                    } => {
                        m.insert("kind".to_string(), JsonValue::String("file".to_string()));
                        m.insert("capability".to_string(), JsonValue::String(capability.clone()));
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
                Ok(JsonValue::Object(m))
            }
            other => Err(VmError::JsonConversion(format!(
                "unsupported heap object in JSON conversion: {other:?}"
            ))),
        },
        Value::Cap(_) | Value::FnPtr(_) | Value::Ref(_) => Err(VmError::JsonConversion(
            "capability handle, fn pointer, or reference cannot cross JSON boundary".into(),
        )),
        Value::Rc(_) | Value::Weak(_) | Value::RefGuard(_) => Err(VmError::JsonConversion(
            "shared/interior-mutability cell handle cannot cross JSON boundary".into(),
        )),
        Value::FmtAlignment(_) | Value::FmtError => Err(VmError::JsonConversion(
            "formatting state value cannot cross JSON boundary".into(),
        )),
    }
}

fn map_entries_to_json<'a>(
    module: &BcModule,
    heap: &MeteredHeap,
    ty: Option<&CheckedTy>,
    entries: impl Iterator<Item = (&'a Value, &'a Value)>,
    depth: usize,
) -> Result<JsonValue, VmError> {
    let (key_ty, val_ty) = match ty {
        Some(CheckedTy::BTreeMap { key, val }) | Some(CheckedTy::HashMap { key, val }) => {
            (Some(key.as_ref()), Some(val.as_ref()))
        }
        _ => (None, None),
    };
    let is_str_key = matches!(key_ty, Some(CheckedTy::String));
    let collected: Vec<_> = entries.collect();
    if is_str_key
        || collected.iter().all(|(k, _)| {
            matches!(k, Value::Heap(hid) if matches!(heap.get(*hid), Ok(HeapObj::String(_))))
        })
    {
        let mut obj = BTreeMap::new();
        for (k, v) in collected {
            let ks = match k {
                Value::Heap(hid) => match heap.get(*hid)? {
                    HeapObj::String(s) => s.clone(),
                    _ => return Err(VmError::JsonConversion("expected string map key".into())),
                },
                _ => return Err(VmError::JsonConversion("expected string map key".into())),
            };
            obj.insert(ks, value_to_json(module, heap, val_ty, v, depth)?);
        }
        Ok(JsonValue::Object(obj))
    } else {
        let mut arr = Vec::with_capacity(collected.len());
        for (k, v) in collected {
            let kj = value_to_json(module, heap, key_ty, k, depth)?;
            let vj = value_to_json(module, heap, val_ty, v, depth)?;
            arr.push(JsonValue::Array(vec![kj, vj]));
        }
        Ok(JsonValue::Array(arr))
    }
}

/// Converts a heap-backed [`JsonRepr`] into [`tine_std::json::Value`].
pub fn json_repr_to_std(
    heap: &MeteredHeap,
    jr: &JsonRepr,
    depth: usize,
) -> Result<JsonValue, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match jr {
        JsonRepr::Null => Ok(JsonValue::Null),
        JsonRepr::Bool(b) => Ok(JsonValue::Bool(*b)),
        JsonRepr::Int(i) => Ok(JsonValue::Int(*i)),
        JsonRepr::Float(f) => Ok(JsonValue::Float(*f)),
        JsonRepr::String(hid) => match heap.get(*hid)? {
            HeapObj::String(s) => Ok(JsonValue::String(s.clone())),
            _ => Err(VmError::InvalidBytecode("JsonRepr::String target is not String".into())),
        },
        JsonRepr::Array(hid) => match heap.get(*hid)? {
            HeapObj::Vec(elems) => {
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    let Value::Heap(ehid) = e else {
                        return Err(VmError::InvalidBytecode("Json array element is not Heap".into()));
                    };
                    let HeapObj::Json(ejr) = heap.get(*ehid)? else {
                        return Err(VmError::InvalidBytecode("Json array element is not Json".into()));
                    };
                    out.push(json_repr_to_std(heap, ejr, depth + 1)?);
                }
                Ok(JsonValue::Array(out))
            }
            _ => Err(VmError::InvalidBytecode("JsonRepr::Array target is not Vec".into())),
        },
        JsonRepr::Object(hid) => match heap.get(*hid)? {
            HeapObj::BTreeMap(m) => {
                let mut out = BTreeMap::new();
                for (vk, (_, vv)) in m {
                    let ValueKey::String(k) = vk else {
                        return Err(VmError::InvalidBytecode("Json object key is not String".into()));
                    };
                    let Value::Heap(vhid) = vv else {
                        return Err(VmError::InvalidBytecode("Json object value is not Heap".into()));
                    };
                    let HeapObj::Json(vjr) = heap.get(*vhid)? else {
                        return Err(VmError::InvalidBytecode("Json object value is not Json".into()));
                    };
                    out.insert(k.clone(), json_repr_to_std(heap, vjr, depth + 1)?);
                }
                Ok(JsonValue::Object(out))
            }
            _ => Err(VmError::InvalidBytecode("JsonRepr::Object target is not BTreeMap".into())),
        },
    }
}

/// Allocates a [`tine_std::json::Value`] onto [`MeteredHeap`] as a [`HeapObj::Json`].
pub fn std_json_to_heap(
    heap: &mut MeteredHeap,
    val: &JsonValue,
    depth: usize,
) -> Result<Value, VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    std_json_to_heap_gc(&mut wrapped, val, depth)
}

/// Allocates a [`tine_std::json::Value`] onto [`GcHeapMut`] as a [`HeapObj::Json`].
pub fn std_json_to_heap_gc(
    heap: &mut GcHeapMut<'_>,
    val: &JsonValue,
    depth: usize,
) -> Result<Value, VmError> {
    gc_alloc_impl::std_json_to_heap(heap, val, depth)
}

/// Reconstructs a typed VM [`Value`] from a [`tine_std::json::Value`] according to `ty`.
pub fn json_to_typed_value(
    module: &BcModule,
    heap: &mut MeteredHeap,
    ty: &CheckedTy,
    val: &JsonValue,
    depth: usize,
) -> Result<Value, VmError> {
    let mut wrapped = GcHeapMut::uncollected(heap);
    json_to_typed_value_gc(module, &mut wrapped, ty, val, depth)
}

/// Reconstructs a typed VM [`Value`] from a [`tine_std::json::Value`], reusing GC free slots.
pub fn json_to_typed_value_gc(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    ty: &CheckedTy,
    val: &JsonValue,
    depth: usize,
) -> Result<Value, VmError> {
    gc_alloc_impl::json_to_typed_value(module, heap, ty, val, depth)
}

mod gc_alloc_impl {
    use super::*;

pub(super) fn std_json_to_heap(
    heap: &mut GcHeapMut<'_>,
    val: &JsonValue,
    depth: usize,
) -> Result<Value, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    let jr = match val {
        JsonValue::Null => JsonRepr::Null,
        JsonValue::Bool(b) => JsonRepr::Bool(*b),
        JsonValue::Int(i) => JsonRepr::Int(*i),
        JsonValue::Float(f) => JsonRepr::Float(*f),
        JsonValue::String(s) => {
            let shid = heap.alloc_string(s.clone())?;
            JsonRepr::String(shid)
        }
        JsonValue::Array(arr) => {
            let _ = heap.precheck_array_bytes(arr.len(), 32)?;
            let mut elems = Vec::with_capacity(arr.len());
            for item in arr {
                elems.push(std_json_to_heap(heap, item, depth + 1)?);
            }
            let ahid = heap.alloc(HeapObj::Vec(elems))?;
            JsonRepr::Array(ahid)
        }
        JsonValue::Object(obj) => {
            let _ = heap.precheck_array_bytes(obj.len(), 64)?;
            let mut map = BTreeMap::new();
            for (k, v) in obj {
                let khid = heap.alloc_string(k.clone())?;
                let vv = std_json_to_heap(heap, v, depth + 1)?;
                map.insert(ValueKey::String(k.clone()), (Value::Heap(khid), vv));
            }
            let ohid = heap.alloc(HeapObj::BTreeMap(map))?;
            JsonRepr::Object(ohid)
        }
    };
    let id = heap.alloc(HeapObj::Json(jr))?;
    Ok(Value::Heap(id))
}

/// Reconstructs a typed VM [`Value`] from a [`tine_std::json::Value`] according to `ty`.
pub(super) fn json_to_typed_value(
    module: &BcModule,
    heap: &mut GcHeapMut<'_>,
    ty: &CheckedTy,
    val: &JsonValue,
    depth: usize,
) -> Result<Value, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match ty {
        CheckedTy::Unit => {
            if val.is_null() {
                Ok(Value::Unit)
            } else {
                Err(VmError::JsonConversion("expected null for ()".into()))
            }
        }
        CheckedTy::Bool => val
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| VmError::JsonConversion("expected bool".into())),
        CheckedTy::Char => {
            let s = val
                .as_str()
                .ok_or_else(|| VmError::JsonConversion("expected char string".into()))?;
            let mut chars = s.chars();
            let ch = chars
                .next()
                .ok_or_else(|| VmError::JsonConversion("empty char string".into()))?;
            if chars.next().is_some() {
                return Err(VmError::JsonConversion("expected single char".into()));
            }
            Ok(Value::Char(ch))
        }
        CheckedTy::I8 => {
            let i = val
                .as_i64()
                .ok_or_else(|| VmError::JsonConversion("expected i8".into()))?;
            i8::try_from(i)
                .map(Value::I8)
                .map_err(|_| VmError::JsonConversion("i8 overflow".into()))
        }
        CheckedTy::I16 => {
            let i = val
                .as_i64()
                .ok_or_else(|| VmError::JsonConversion("expected i16".into()))?;
            i16::try_from(i)
                .map(Value::I16)
                .map_err(|_| VmError::JsonConversion("i16 overflow".into()))
        }
        CheckedTy::I32 => {
            let i = val
                .as_i64()
                .ok_or_else(|| VmError::JsonConversion("expected i32".into()))?;
            i32::try_from(i)
                .map(Value::I32)
                .map_err(|_| VmError::JsonConversion("i32 overflow".into()))
        }
        CheckedTy::I64 => val
            .as_i64()
            .map(Value::I64)
            .ok_or_else(|| VmError::JsonConversion("expected i64".into())),
        CheckedTy::I128 => {
            if let Some(i) = val.as_i64() {
                Ok(Value::I128(i as i128))
            } else if let Some(s) = val.as_str() {
                s.parse::<i128>()
                    .map(Value::I128)
                    .map_err(|_| VmError::JsonConversion("expected i128".into()))
            } else {
                Err(VmError::JsonConversion("expected i128".into()))
            }
        }
        CheckedTy::Isize => val
            .as_i64()
            .map(Value::Isize)
            .ok_or_else(|| VmError::JsonConversion("expected isize".into())),
        CheckedTy::U8 => {
            let u = decode_json_u64(val)?;
            u8::try_from(u)
                .map(Value::U8)
                .map_err(|_| VmError::JsonConversion("u8 overflow".into()))
        }
        CheckedTy::U16 => {
            let u = decode_json_u64(val)?;
            u16::try_from(u)
                .map(Value::U16)
                .map_err(|_| VmError::JsonConversion("u16 overflow".into()))
        }
        CheckedTy::U32 => {
            let u = decode_json_u64(val)?;
            u32::try_from(u)
                .map(Value::U32)
                .map_err(|_| VmError::JsonConversion("u32 overflow".into()))
        }
        CheckedTy::U64 => Ok(Value::U64(decode_json_u64(val)?)),
        CheckedTy::U128 => {
            if let Some(s) = val.as_str() {
                s.parse::<u128>()
                    .map(Value::U128)
                    .map_err(|_| VmError::JsonConversion("expected u128".into()))
            } else {
                Ok(Value::U128(decode_json_u64(val)? as u128))
            }
        }
        CheckedTy::Usize => Ok(Value::Usize(decode_json_u64(val)?)),
        CheckedTy::F32 => val
            .as_f64()
            .map(|f| Value::F32(f as f32))
            .ok_or_else(|| VmError::JsonConversion("expected f32".into())),
        CheckedTy::F64 => val
            .as_f64()
            .map(Value::F64)
            .ok_or_else(|| VmError::JsonConversion("expected f64".into())),
        CheckedTy::String => {
            let s = val
                .as_str()
                .ok_or_else(|| VmError::JsonConversion("expected string".into()))?;
            let hid = heap.alloc_string(s.to_string())?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::JsonValue => std_json_to_heap(heap, val, depth + 1),
        CheckedTy::Ordering => match val.as_str() {
            Some("Less") => Ok(Value::Ordering(OrderingVal::Less)),
            Some("Equal") => Ok(Value::Ordering(OrderingVal::Equal)),
            Some("Greater") => Ok(Value::Ordering(OrderingVal::Greater)),
            _ => Err(VmError::JsonConversion("expected Ordering".into())),
        },
        CheckedTy::DiffTag => match val.as_str() {
            Some("Equal") => Ok(Value::DiffTag(DiffTagVal::Equal)),
            Some("Delete") => Ok(Value::DiffTag(DiffTagVal::Delete)),
            Some("Insert") => Ok(Value::DiffTag(DiffTagVal::Insert)),
            _ => Err(VmError::JsonConversion("expected DiffTag".into())),
        },
        CheckedTy::Box(inner) => {
            let v = json_to_typed_value(module, heap, inner, val, depth + 1)?;
            let hid = heap.alloc(HeapObj::Box(v))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Option(inner) => {
            let opt = if val.is_null() {
                None
            } else {
                Some(json_to_typed_value(module, heap, inner, val, depth + 1)?)
            };
            let hid = heap.alloc(HeapObj::Option(opt))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Result { ok, err } => {
            let obj = val
                .as_object()
                .ok_or_else(|| VmError::JsonConversion("expected Result object".into()))?;
            let res = if let Some(ok_v) = obj.get("Ok") {
                Ok(json_to_typed_value(module, heap, ok, ok_v, depth + 1)?)
            } else if let Some(err_v) = obj.get("Err") {
                Err(json_to_typed_value(module, heap, err, err_v, depth + 1)?)
            } else {
                return Err(VmError::JsonConversion("expected Ok or Err key in Result".into()));
            };
            let hid = heap.alloc(HeapObj::Result(res))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Vec(elem) => {
            let arr = val
                .as_array()
                .ok_or_else(|| VmError::JsonConversion("expected array for Vec".into()))?;
            let _ = heap.precheck_array_bytes(arr.len(), 24)?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(json_to_typed_value(module, heap, elem, item, depth + 1)?);
            }
            let hid = heap.alloc(HeapObj::Vec(out))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Array { elem, len } => {
            let arr = val
                .as_array()
                .ok_or_else(|| VmError::JsonConversion("expected array for [T; N]".into()))?;
            if arr.len() != *len {
                return Err(VmError::JsonConversion("array length mismatch".into()));
            }
            let _ = heap.precheck_array_bytes(arr.len(), 24)?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(json_to_typed_value(module, heap, elem, item, depth + 1)?);
            }
            let hid = heap.alloc(HeapObj::Array(out))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Tuple(elems) => {
            let arr = val
                .as_array()
                .ok_or_else(|| VmError::JsonConversion("expected array for tuple".into()))?;
            if arr.len() != elems.len() {
                return Err(VmError::JsonConversion("tuple arity mismatch".into()));
            }
            let mut out = Vec::with_capacity(elems.len());
            for (ety, item) in elems.iter().zip(arr.iter()) {
                out.push(json_to_typed_value(module, heap, ety, item, depth + 1)?);
            }
            let hid = heap.alloc(HeapObj::Tuple(out))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::BTreeSet(elem) => {
            let arr = val
                .as_array()
                .ok_or_else(|| VmError::JsonConversion("expected array for BTreeSet".into()))?;
            let mut set = BTreeMap::new();
            for item in arr {
                let v = json_to_typed_value(module, heap, elem, item, depth + 1)?;
                let vk = value_to_key(heap, &v)?;
                set.insert(vk, v);
            }
            let hid = heap.alloc(HeapObj::BTreeSet(set))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::HashSet(elem) => {
            let arr = val
                .as_array()
                .ok_or_else(|| VmError::JsonConversion("expected array for HashSet".into()))?;
            let mut set = DetHashMap::with_capacity(arr.len());
            for item in arr {
                let v = json_to_typed_value(module, heap, elem, item, depth + 1)?;
                let vk = value_to_key(heap, &v)?;
                set.insert(vk, v);
            }
            let hid = heap.alloc(HeapObj::HashSet(set))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::BTreeMap { key, val: val_ty } => {
            let mut map = BTreeMap::new();
            if let Some(obj) = val.as_object() {
                for (k, v) in obj {
                    let kv = json_to_typed_value(module, heap, key, &JsonValue::String(k.clone()), depth + 1)?;
                    let vv = json_to_typed_value(module, heap, val_ty, v, depth + 1)?;
                    let vk = value_to_key(heap, &kv)?;
                    map.insert(vk, (kv, vv));
                }
            } else if let Some(arr) = val.as_array() {
                for pair in arr {
                    let pair_arr = pair
                        .as_array()
                        .ok_or_else(|| VmError::JsonConversion("expected [k, v] pair".into()))?;
                    if pair_arr.len() != 2 {
                        return Err(VmError::JsonConversion("expected 2-element [k, v]".into()));
                    }
                    let kv = json_to_typed_value(module, heap, key, &pair_arr[0], depth + 1)?;
                    let vv = json_to_typed_value(module, heap, val_ty, &pair_arr[1], depth + 1)?;
                    let vk = value_to_key(heap, &kv)?;
                    map.insert(vk, (kv, vv));
                }
            } else {
                return Err(VmError::JsonConversion("expected object or entry array for BTreeMap".into()));
            }
            let hid = heap.alloc(HeapObj::BTreeMap(map))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::HashMap { key, val: val_ty } => {
            let mut map = DetHashMap::new();
            if let Some(obj) = val.as_object() {
                for (k, v) in obj {
                    let kv = json_to_typed_value(module, heap, key, &JsonValue::String(k.clone()), depth + 1)?;
                    let vv = json_to_typed_value(module, heap, val_ty, v, depth + 1)?;
                    let vk = value_to_key(heap, &kv)?;
                    map.insert(vk, (kv, vv));
                }
            } else if let Some(arr) = val.as_array() {
                for pair in arr {
                    let pair_arr = pair
                        .as_array()
                        .ok_or_else(|| VmError::JsonConversion("expected [k, v] pair".into()))?;
                    if pair_arr.len() != 2 {
                        return Err(VmError::JsonConversion("expected 2-element [k, v]".into()));
                    }
                    let kv = json_to_typed_value(module, heap, key, &pair_arr[0], depth + 1)?;
                    let vv = json_to_typed_value(module, heap, val_ty, &pair_arr[1], depth + 1)?;
                    let vk = value_to_key(heap, &kv)?;
                    map.insert(vk, (kv, vv));
                }
            } else {
                return Err(VmError::JsonConversion("expected object or entry array for HashMap".into()));
            }
            let hid = heap.alloc(HeapObj::HashMap(map))?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Struct(sid) => {
            let desc = module
                .structs
                .get(sid.0)
                .ok_or_else(|| VmError::JsonConversion(format!("unknown struct {}", sid.0)))?;
            let fields = if desc.is_unit {
                Vec::new()
            } else if desc.is_tuple {
                let arr = val
                    .as_array()
                    .ok_or_else(|| VmError::JsonConversion("expected array for tuple struct".into()))?;
                if arr.len() != desc.field_tys.len() {
                    return Err(VmError::JsonConversion("tuple struct arity mismatch".into()));
                }
                let mut fs = Vec::with_capacity(arr.len());
                for (ft, item) in desc.field_tys.iter().zip(arr.iter()) {
                    fs.push(json_to_typed_value(module, heap, ft, item, depth + 1)?);
                }
                fs
            } else {
                let obj = val
                    .as_object()
                    .ok_or_else(|| VmError::JsonConversion("expected object for struct".into()))?;
                let mut fs = Vec::with_capacity(desc.field_names.len());
                for (fname, fty) in desc.field_names.iter().zip(desc.field_tys.iter()) {
                    let fv = obj.get(fname).ok_or_else(|| {
                        VmError::JsonConversion(format!("missing field `{fname}` in struct"))
                    })?;
                    fs.push(json_to_typed_value(module, heap, fty, fv, depth + 1)?);
                }
                fs
            };
            let hid = heap.alloc(HeapObj::Struct {
                struct_id: sid.0 as u32,
                fields,
            })?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Enum(eid) => {
            let desc = module
                .enums
                .get(eid.0)
                .ok_or_else(|| VmError::JsonConversion(format!("unknown enum {}", eid.0)))?;
            if let Some(vname) = val.as_str() {
                let (vidx, vdesc) = desc
                    .variants
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v.name == vname && v.is_unit)
                    .ok_or_else(|| VmError::JsonConversion(format!("unknown unit variant `{vname}`")))?;
                let _ = vdesc;
                let hid = heap.alloc(HeapObj::Enum {
                    enum_id: eid.0 as u32,
                    variant_idx: vidx,
                    fields: Vec::new(),
                })?;
                return Ok(Value::Heap(hid));
            }
            let obj = val
                .as_object()
                .ok_or_else(|| VmError::JsonConversion("expected enum representation".into()))?;
            let (vname, payload) = obj
                .iter()
                .next()
                .ok_or_else(|| VmError::JsonConversion("empty enum object".into()))?;
            let (vidx, vdesc) = desc
                .variants
                .iter()
                .enumerate()
                .find(|(_, v)| &v.name == vname)
                .ok_or_else(|| VmError::JsonConversion(format!("unknown variant `{vname}`")))?;
            let fields = if vdesc.is_unit {
                Vec::new()
            } else if vdesc.is_tuple {
                if vdesc.field_tys.len() == 1 {
                    vec![json_to_typed_value(
                        module,
                        heap,
                        &vdesc.field_tys[0],
                        payload,
                        depth + 1,
                    )?]
                } else {
                    let arr = payload
                        .as_array()
                        .ok_or_else(|| VmError::JsonConversion("expected tuple variant array".into()))?;
                    let mut fs = Vec::with_capacity(arr.len());
                    for (ft, item) in vdesc.field_tys.iter().zip(arr.iter()) {
                        fs.push(json_to_typed_value(module, heap, ft, item, depth + 1)?);
                    }
                    fs
                }
            } else {
                let fobj = payload
                    .as_object()
                    .ok_or_else(|| VmError::JsonConversion("expected struct variant object".into()))?;
                let mut fs = Vec::with_capacity(vdesc.field_names.len());
                for (fname, fty) in vdesc.field_names.iter().zip(vdesc.field_tys.iter()) {
                    let fv = fobj.get(fname).ok_or_else(|| {
                        VmError::JsonConversion(format!("missing field `{fname}` in variant"))
                    })?;
                    fs.push(json_to_typed_value(module, heap, fty, fv, depth + 1)?);
                }
                fs
            };
            let hid = heap.alloc(HeapObj::Enum {
                enum_id: eid.0 as u32,
                variant_idx: vidx,
                fields,
            })?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::TineError => {
            let obj = val
                .as_object()
                .ok_or_else(|| VmError::JsonConversion("expected object for TineError".into()))?;
            let variant = obj
                .get("variant")
                .and_then(|v| v.as_str())
                .unwrap_or("Custom")
                .to_string();
            let message = obj
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let msg_hid = heap.alloc_string(message)?;
            let hid = heap.alloc(HeapObj::TineError {
                variant,
                message: msg_hid,
            })?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::DiffLine => {
            let obj = val
                .as_object()
                .ok_or_else(|| VmError::JsonConversion("expected object for DiffLine".into()))?;
            let tag_val = json_to_typed_value(
                module,
                heap,
                &CheckedTy::DiffTag,
                obj.get("tag").unwrap_or(&JsonValue::Null),
                depth + 1,
            )?;
            let Value::DiffTag(tag) = tag_val else {
                unreachable!();
            };
            let text = obj
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let str_hid = heap.alloc_string(text)?;
            let hid = heap.alloc(HeapObj::DiffLine { tag, value: str_hid })?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::RegexMatch => {
            let obj = val
                .as_object()
                .ok_or_else(|| VmError::JsonConversion("expected object for Match".into()))?;
            let start = obj.get("start").and_then(|v| v.as_u64()).unwrap_or(0);
            let end = obj.get("end").and_then(|v| v.as_u64()).unwrap_or(0);
            let text = obj
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let text_hid = heap.alloc_string(text)?;
            let hid = heap.alloc(HeapObj::RegexMatch {
                start,
                end,
                text: text_hid,
            })?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Captures => {
            let arr = val
                .as_array()
                .ok_or_else(|| VmError::JsonConversion("expected array for Captures".into()))?;
            let mut groups = Vec::with_capacity(arr.len());
            for g in arr {
                if g.is_null() {
                    groups.push(None);
                } else {
                    let Value::Heap(mh) =
                        json_to_typed_value(module, heap, &CheckedTy::RegexMatch, g, depth + 1)?
                    else {
                        unreachable!();
                    };
                    groups.push(Some(mh));
                }
            }
            let hid = heap.alloc(HeapObj::Captures { groups })?;
            Ok(Value::Heap(hid))
        }
        CheckedTy::Cap(cap_kind) if !cap_kind.is_capability_handle() => {
            if *cap_kind == CapTyKind::Grant {
                let obj = val
                    .as_object()
                    .ok_or_else(|| VmError::JsonConversion("expected object for Grant".into()))?;
                let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("dir");
                let capability = obj
                    .get("capability")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let writable = obj.get("writable").and_then(|v| v.as_bool()).unwrap_or(false);
                let g = if kind == "file" {
                    GrantVal::File {
                        capability,
                        path: obj
                            .get("path")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        writable,
                    }
                } else if kind == "vc" {
                    GrantVal::Vc {
                        repo: obj
                            .get("repo")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        rev: obj.get("rev").and_then(|v| v.as_str()).map(ToString::to_string),
                        root: obj
                            .get("root")
                            .and_then(|v| v.as_str())
                            .unwrap_or(".")
                            .to_string(),
                        writable,
                    }
                } else {
                    GrantVal::Dir {
                        capability,
                        root: obj
                            .get("root")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        writable,
                    }
                };
                let hid = heap.alloc(HeapObj::Grant(g))?;
                return Ok(Value::Heap(hid));
            }
            let obj = val
                .as_object()
                .ok_or_else(|| VmError::JsonConversion("expected object for companion struct".into()))?;
            let mut fields = BTreeMap::new();
            for (k, v) in obj {
                let rust_key = if matches!(*cap_kind, CapTyKind::JudgeQuestion | CapTyKind::JudgeAnswer)
                    && k == "type"
                {
                    "kind"
                } else {
                    k.as_str()
                };
                let fval = match (*cap_kind, rust_key) {
                    (CapTyKind::Metadata, "is_file" | "is_dir")
                    | (CapTyKind::DirEntry, "is_file" | "is_dir")
                    | (CapTyKind::VcMetadata, "executable")
                    | (CapTyKind::CheckRun, "passed")
                    | (CapTyKind::Report, "found" | "ok")
                    | (CapTyKind::JudgeAnswer, "calibrated")
                    | (CapTyKind::JudgeResponse, "calibrated" | "cached")
                    | (CapTyKind::CommandCheckResult, "allowed" | "fast_path" | "cached")
                    | (CapTyKind::ExecResult, "truncated") => {
                        json_to_typed_value(module, heap, &CheckedTy::Bool, v, depth + 1)?
                    }
                    (CapTyKind::Metadata, "len")
                    | (CapTyKind::VcDirEntry, "size")
                    | (CapTyKind::VcMetadata, "size")
                    | (CapTyKind::LogEntry, "seq" | "ts")
                    | (CapTyKind::BlameLine, "main_seq")
                    | (CapTyKind::JudgeResponse, "latency_ms")
                    | (CapTyKind::CommandCheckResult, "latency_us")
                    | (CapTyKind::ExecResult, "duration_ms" | "lines")
                    | (
                        CapTyKind::TranscriptStats,
                        "invalidated_tokens"
                        | "preserved_prefix_tokens"
                        | "estimated_recache_microusd",
                    ) => json_to_typed_value(module, heap, &CheckedTy::U64, v, depth + 1)?,
                    (CapTyKind::SearchHit, "line_no")
                    | (CapTyKind::BlameLine, "line_no")
                    | (CapTyKind::Diagnostic, "start_line" | "end_line") => {
                        json_to_typed_value(module, heap, &CheckedTy::U32, v, depth + 1)?
                    }
                    (CapTyKind::ExecResult, "status") => {
                        json_to_typed_value(module, heap, &CheckedTy::I32, v, depth + 1)?
                    }
                    (CapTyKind::JudgeAnswer, "prob") => {
                        json_to_typed_value(module, heap, &CheckedTy::F64, v, depth + 1)?
                    }
                    (CapTyKind::JudgeAnswer, "answer")
                    | (CapTyKind::Report, "data") => std_json_to_heap(heap, v, depth + 1)?,
                    (CapTyKind::SubmitStatus, "main_seq")
                    | (CapTyKind::Task, "budget_microusd")
                    | (CapTyKind::ExecOpts, "timeout_ms") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::U64)),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::Task, "profile")
                    | (CapTyKind::ExecOpts, "cwd")
                    | (CapTyKind::ExecResult, "out_file") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::String)),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::JudgeQuestion, "options") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::Vec(Box::new(CheckedTy::String)))),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::CommandCheckMetadata, "prompt_injection" | "parse_error")
                    | (CapTyKind::CommandCheckResult, "fail_closed") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::Bool)),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::CommandCheckResult, "reason") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::JsonValue)),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::CommandCheckResult, "metadata") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::Cap(CapTyKind::CommandCheckMetadata))),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::JudgeResponse, "metadata") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::BTreeMap {
                            key: Box::new(CheckedTy::String),
                            val: Box::new(CheckedTy::JsonValue),
                        })),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::JudgeResponse, "answers") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::BTreeMap {
                            key: Box::new(CheckedTy::String),
                            val: Box::new(CheckedTy::Cap(CapTyKind::JudgeAnswer)),
                        },
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::ExecOpts, "env") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::BTreeMap {
                            key: Box::new(CheckedTy::String),
                            val: Box::new(CheckedTy::String),
                        })),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::TranscriptStats, "stats") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::BTreeMap {
                            key: Box::new(CheckedTy::String),
                            val: Box::new(CheckedTy::JsonValue),
                        },
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::VcEdit, "content") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Option(Box::new(CheckedTy::Vec(Box::new(CheckedTy::U8)))),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::CommitReq, "edits") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Vec(Box::new(CheckedTy::Cap(CapTyKind::VcEdit))),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::CheckRun, "action_result_ids")
                    | (CapTyKind::ChangeStatus, "conflicts")
                    | (CapTyKind::ExecResult, "files_changed") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Vec(Box::new(CheckedTy::String)),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::TranscriptTurn, "parts") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Vec(Box::new(CheckedTy::JsonValue)),
                        v,
                        depth + 1,
                    )?,
                    (CapTyKind::Task, "grants") => json_to_typed_value(
                        module,
                        heap,
                        &CheckedTy::Vec(Box::new(CheckedTy::Cap(CapTyKind::Grant))),
                        v,
                        depth + 1,
                    )?,
                    _ => json_to_typed_value(module, heap, &CheckedTy::String, v, depth + 1)?,
                };
                fields.insert(rust_key.to_string(), fval);
            }
            let default_none_keys: &[&str] = match *cap_kind {
                CapTyKind::JudgeQuestion => &["options"],
                CapTyKind::JudgeResponse => &["metadata"],
                CapTyKind::CommandCheckMetadata => &["prompt_injection", "parse_error"],
                CapTyKind::CommandCheckResult => &["fail_closed", "reason", "metadata"],
                CapTyKind::ExecOpts => &["cwd", "timeout_ms", "env"],
                CapTyKind::ExecResult => &["out_file"],
                CapTyKind::Task => &["budget_microusd", "profile"],
                _ => &[],
            };
            for &key in default_none_keys {
                if !fields.contains_key(key) {
                    let ohid = heap.alloc(HeapObj::Option(None))?;
                    fields.insert(key.to_string(), Value::Heap(ohid));
                }
            }
            let hid = heap.alloc(HeapObj::CapStruct {
                kind: *cap_kind,
                fields,
            })?;
            Ok(Value::Heap(hid))
        }
        other => Err(VmError::JsonConversion(format!(
            "unsupported JSON conversion type {other:?}"
        ))),
    }
}
} // mod gc_alloc_impl

fn decode_json_u64(val: &JsonValue) -> Result<u64, VmError> {
    if let Some(u) = val.as_u64() {
        return Ok(u);
    }
    if let Some(s) = val.as_str() {
        return s
            .parse::<u64>()
            .map_err(|_| VmError::JsonConversion(format!("invalid u64 string `{s}`")));
    }
    Err(VmError::JsonConversion("expected unsigned integer".into()))
}

/// Converts a hashable/ordered VM [`Value`] into a [`ValueKey`].
pub fn value_to_key(heap: &MeteredHeap, val: &Value) -> Result<ValueKey, VmError> {
    value_to_key_depth(heap, val, 0)
}

fn value_to_key_depth(heap: &MeteredHeap, val: &Value, depth: usize) -> Result<ValueKey, VmError> {
    if depth > 256 {
        return Err(VmError::Limit(LimitKind::RecursionDepth));
    }
    match val {
        Value::Unit => Ok(ValueKey::Unit),
        Value::Bool(b) => Ok(ValueKey::Bool(*b)),
        Value::Char(c) => Ok(ValueKey::Char(*c)),
        Value::I8(v) => Ok(ValueKey::I8(*v)),
        Value::I16(v) => Ok(ValueKey::I16(*v)),
        Value::I32(v) => Ok(ValueKey::I32(*v)),
        Value::I64(v) => Ok(ValueKey::I64(*v)),
        Value::I128(v) => Ok(ValueKey::I128(*v)),
        Value::Isize(v) => Ok(ValueKey::Isize(*v)),
        Value::U8(v) => Ok(ValueKey::U8(*v)),
        Value::U16(v) => Ok(ValueKey::U16(*v)),
        Value::U32(v) => Ok(ValueKey::U32(*v)),
        Value::U64(v) => Ok(ValueKey::U64(*v)),
        Value::U128(v) => Ok(ValueKey::U128(*v)),
        Value::Usize(v) => Ok(ValueKey::Usize(*v)),
        Value::Ordering(o) => Ok(ValueKey::Ordering(*o)),
        Value::DiffTag(t) => Ok(ValueKey::DiffTag(*t)),
        Value::FmtAlignment(a) => Ok(ValueKey::FmtAlignment(*a)),
        Value::FmtError => Ok(ValueKey::FmtError),
        Value::Rc(hid) => match heap.get(*hid)? {
            HeapObj::RcBox {
                val: Some(inner), ..
            } => value_to_key_depth(heap, inner, depth + 1),
            other => Err(VmError::InvalidBytecode(format!(
                "invalid RcBox for Value::Rc: {other:?}"
            ))),
        },
        Value::Heap(hid) => match heap.get(*hid)? {
            HeapObj::RcBox {
                val: Some(inner), ..
            } => value_to_key_depth(heap, inner, depth + 1),
            HeapObj::RefCell { val, borrow_state } => {
                if *borrow_state < 0 {
                    return Err(VmError::Panic(crate::error::VmPanic {
                        message: "RefCell already mutably borrowed".to_owned(),
                        fn_idx: None,
                        pc: None,
                    }));
                }
                value_to_key_depth(heap, val, depth + 1)
            }
            HeapObj::String(s) => Ok(ValueKey::String(s.clone())),
            HeapObj::Tuple(elems) => Ok(ValueKey::Tuple(
                elems
                    .iter()
                    .map(|e| value_to_key_depth(heap, e, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            HeapObj::Array(elems) => Ok(ValueKey::Array(
                elems
                    .iter()
                    .map(|e| value_to_key_depth(heap, e, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            HeapObj::Vec(elems) => Ok(ValueKey::Vec(
                elems
                    .iter()
                    .map(|e| value_to_key_depth(heap, e, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            HeapObj::Option(opt) => match opt {
                None => Ok(ValueKey::Option(None)),
                Some(inner) => Ok(ValueKey::Option(Some(Box::new(value_to_key_depth(
                    heap,
                    inner,
                    depth + 1,
                )?)))),
            },
            HeapObj::Result(res) => match res {
                Ok(v) => Ok(ValueKey::Result(Ok(Box::new(value_to_key_depth(
                    heap,
                    v,
                    depth + 1,
                )?)))),
                Err(e) => Ok(ValueKey::Result(Err(Box::new(value_to_key_depth(
                    heap,
                    e,
                    depth + 1,
                )?)))),
            },
            HeapObj::Struct { struct_id, fields } => Ok(ValueKey::Struct {
                struct_id: *struct_id,
                fields: fields
                    .iter()
                    .map(|f| value_to_key_depth(heap, f, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?,
            }),
            HeapObj::Enum {
                enum_id,
                variant_idx,
                fields,
            } => Ok(ValueKey::Enum {
                enum_id: *enum_id,
                variant_idx: *variant_idx,
                fields: fields
                    .iter()
                    .map(|f| value_to_key_depth(heap, f, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?,
            }),
            HeapObj::Box(inner) => value_to_key_depth(heap, inner, depth + 1),
            HeapObj::RegexMatch { start, end, text } => {
                let s = match heap.get(*text)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                Ok(ValueKey::RegexMatch {
                    start: *start,
                    end: *end,
                    text: s,
                })
            }
            HeapObj::DiffLine { tag, value } => {
                let s = match heap.get(*value)? {
                    HeapObj::String(s) => s.clone(),
                    _ => String::new(),
                };
                Ok(ValueKey::DiffLine {
                    tag: *tag,
                    value: s,
                })
            }
            HeapObj::CapStruct { kind, fields } => {
                let mut m = BTreeMap::new();
                for (k, v) in fields {
                    m.insert(k.clone(), value_to_key_depth(heap, v, depth + 1)?);
                }
                Ok(ValueKey::CapStruct {
                    kind: *kind,
                    fields: m,
                })
            }
            other => Err(VmError::InvalidBytecode(format!(
                "non-hashable/non-ord heap object as key: {other:?}"
            ))),
        },
        other => Err(VmError::InvalidBytecode(format!(
            "non-hashable/non-ord value as key: {other:?}"
        ))),
    }
}
