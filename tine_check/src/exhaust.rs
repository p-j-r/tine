use tine_syntax::Span;

use crate::diag::Diagnostic;
use crate::hir::{
    BuiltinVariantKind, CapTyKind, CheckedEnum, CheckedMatchArm, CheckedPat, CheckedPatKind,
    CheckedStruct, CheckedStructKind, CheckedTy,
};

/// Returns `true` if `ty` has no valid runtime values (e.g. `!`, empty enum, or product containing `!`).
pub fn is_uninhabited(
    ty: &CheckedTy,
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    match ty {
        CheckedTy::Never => true,
        CheckedTy::Ref { inner, .. } | CheckedTy::Box(inner) => {
            is_uninhabited(inner, structs, enums, depth + 1)
        }
        CheckedTy::Array { elem, len } => {
            *len > 0 && is_uninhabited(elem, structs, enums, depth + 1)
        }
        CheckedTy::Tuple(elems) => elems
            .iter()
            .any(|e| is_uninhabited(e, structs, enums, depth + 1)),
        CheckedTy::Struct(sid) => structs.get(sid.0).is_some_and(|s| match &s.kind {
            CheckedStructKind::Named(fields) => fields
                .iter()
                .any(|f| is_uninhabited(&f.ty, structs, enums, depth + 1)),
            CheckedStructKind::Tuple(elems) => elems
                .iter()
                .any(|e| is_uninhabited(e, structs, enums, depth + 1)),
            CheckedStructKind::Unit => false,
        }),
        CheckedTy::Enum(eid) => enums.get(eid.0).is_some_and(|e| {
            e.variants.iter().all(|v| match &v.kind {
                CheckedStructKind::Named(fields) => fields
                    .iter()
                    .any(|f| is_uninhabited(&f.ty, structs, enums, depth + 1)),
                CheckedStructKind::Tuple(elems) => elems
                    .iter()
                    .any(|e| is_uninhabited(e, structs, enums, depth + 1)),
                CheckedStructKind::Unit => false,
            })
        }),
        CheckedTy::Result { ok, err } => {
            is_uninhabited(ok, structs, enums, depth + 1)
                && is_uninhabited(err, structs, enums, depth + 1)
        }
        _ => false,
    }
}

/// Returns `true` if `pat` is irrefutable against `scrutinee_ty` (always matches any inhabited value).
pub fn is_irrefutable(
    pat: &CheckedPat,
    scrutinee_ty: &CheckedTy,
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> bool {
    if is_uninhabited(scrutinee_ty, structs, enums, 0) {
        return true;
    }
    let mut matrix = Vec::new();
    expand_or_rows(pat, structs, enums, &mut matrix);
    find_missing_witness(&matrix, std::slice::from_ref(scrutinee_ty), structs, enums, 0).is_none()
}

/// Checks match exhaustiveness on `scrutinee_ty` across `arms`, emitting `T0120` if non-exhaustive.
pub fn check_match_exhaustiveness(
    scrutinee_ty: &CheckedTy,
    arms: &[CheckedMatchArm],
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
    span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    let mut matrix: Vec<Vec<PatCell>> = Vec::new();
    for arm in arms {
        if arm.guard.is_some() {
            // Guarded arms cannot guarantee coverage.
            continue;
        }
        expand_or_rows(&arm.pat, structs, enums, &mut matrix);
    }

    if let Some(witness) = find_missing_witness(&matrix, std::slice::from_ref(scrutinee_ty), structs, enums, 0) {
        diags.push(
            Diagnostic::new(
                "T0120",
                format!("non-exhaustive patterns: `{witness}` not covered"),
                span,
            )
            .with_help("add the missing match arm(s) or a wildcard `_ => ...` arm"),
        );
    }
}

#[derive(Clone)]
enum PatCell {
    Wild,
    Bool(bool),
    Product(Vec<PatCell>),
    FixedSeq(Vec<PatCell>),
    RestSeq {
        prefix: Vec<PatCell>,
        suffix: Vec<PatCell>,
    },
    Variant {
        idx: usize,
        args: Vec<PatCell>,
    },
    OpaqueLit,
    Or(Vec<PatCell>),
}

fn expand_or_rows(
    pat: &CheckedPat,
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
    out: &mut Vec<Vec<PatCell>>,
) {
    let cell = pat_to_cell(pat, structs, enums);
    match cell {
        PatCell::Or(alts) => {
            for a in alts {
                out.push(vec![a]);
            }
        }
        other => out.push(vec![other]),
    }
}

fn seq_to_cell(
    elems: &[CheckedPat],
    is_tuple_fixed_fallback: bool,
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> PatCell {
    if let Some(rest_pos) = elems
        .iter()
        .position(|p| matches!(p.kind, CheckedPatKind::Rest))
    {
        let prefix = elems[..rest_pos]
            .iter()
            .map(|p| pat_to_cell(p, structs, enums))
            .collect();
        let suffix = elems[rest_pos + 1..]
            .iter()
            .map(|p| pat_to_cell(p, structs, enums))
            .collect();
        PatCell::RestSeq { prefix, suffix }
    } else if is_tuple_fixed_fallback {
        PatCell::Product(
            elems
                .iter()
                .map(|p| pat_to_cell(p, structs, enums))
                .collect(),
        )
    } else {
        PatCell::FixedSeq(
            elems
                .iter()
                .map(|p| pat_to_cell(p, structs, enums))
                .collect(),
        )
    }
}

fn pat_to_cell(
    pat: &CheckedPat,
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> PatCell {
    match &pat.kind {
        CheckedPatKind::Wildcard | CheckedPatKind::Rest => PatCell::Wild,
        CheckedPatKind::Binding { subpat: None, .. } => PatCell::Wild,
        CheckedPatKind::Binding {
            subpat: Some(inner),
            ..
        }
        | CheckedPatKind::Ref { pat: inner, .. } => pat_to_cell(inner, structs, enums),
        CheckedPatKind::Lit { lit } => match lit {
            crate::hir::CheckedLit::Bool(b) => PatCell::Bool(*b),
            _ => PatCell::OpaqueLit,
        },
        CheckedPatKind::Tuple(elems) => seq_to_cell(elems, true, structs, enums),
        CheckedPatKind::Struct {
            struct_id: _,
            fields,
            ..
        } => {
            // Order fields by field index; missing fields (`..`) are Wild.
            let max_idx = fields.iter().map(|(i, _)| *i + 1).max().unwrap_or(0);
            let mut cells = vec![PatCell::Wild; max_idx];
            for (idx, p) in fields {
                if *idx < cells.len() {
                    cells[*idx] = pat_to_cell(p, structs, enums);
                }
            }
            PatCell::Product(cells)
        }
        CheckedPatKind::CapStruct { fields, .. } => {
            if fields
                .iter()
                .all(|(_, p)| is_irrefutable(p, &p.ty, structs, enums))
            {
                PatCell::Wild
            } else {
                PatCell::OpaqueLit
            }
        }
        CheckedPatKind::EnumVariant {
            variant_idx,
            fields,
            ..
        } => {
            let max_idx = fields.iter().map(|(i, _)| *i + 1).max().unwrap_or(0);
            let mut args = vec![PatCell::Wild; max_idx];
            for (idx, p) in fields {
                if *idx < args.len() {
                    args[*idx] = pat_to_cell(p, structs, enums);
                }
            }
            PatCell::Variant {
                idx: *variant_idx,
                args,
            }
        }
        CheckedPatKind::BuiltinVariant { kind, fields, .. } => {
            let idx = builtin_variant_index(kind);
            let args = fields
                .iter()
                .map(|(_, p)| pat_to_cell(p, structs, enums))
                .collect();
            PatCell::Variant { idx, args }
        }
        CheckedPatKind::Or(alts) => PatCell::Or(
            alts.iter()
                .map(|p| pat_to_cell(p, structs, enums))
                .collect(),
        ),
        CheckedPatKind::Slice(elems) => seq_to_cell(elems, false, structs, enums),
        CheckedPatKind::Range { .. } => PatCell::OpaqueLit,
    }
}

fn builtin_variant_index(kind: &BuiltinVariantKind) -> usize {
    match kind {
        BuiltinVariantKind::OptionNone => 0,
        BuiltinVariantKind::OptionSome => 1,
        BuiltinVariantKind::ResultOk => 0,
        BuiltinVariantKind::ResultErr => 1,
        BuiltinVariantKind::OrderingLess => 0,
        BuiltinVariantKind::OrderingEqual => 1,
        BuiltinVariantKind::OrderingGreater => 2,
        BuiltinVariantKind::DiffTagEqual => 0,
        BuiltinVariantKind::DiffTagDelete => 1,
        BuiltinVariantKind::DiffTagInsert => 2,
        BuiltinVariantKind::FmtAlignmentLeft => 0,
        BuiltinVariantKind::FmtAlignmentRight => 1,
        BuiltinVariantKind::FmtAlignmentCenter => 2,
        BuiltinVariantKind::FmtError => 0,
        BuiltinVariantKind::GrantDir => 0,
        BuiltinVariantKind::GrantFile => 1,
        BuiltinVariantKind::GrantVc => 2,
        BuiltinVariantKind::JsonNull => 0,
        BuiltinVariantKind::JsonBool => 1,
        BuiltinVariantKind::JsonInt => 2,
        BuiltinVariantKind::JsonFloat => 3,
        BuiltinVariantKind::JsonString => 4,
        BuiltinVariantKind::JsonArray => 5,
        BuiltinVariantKind::JsonObject => 6,
        BuiltinVariantKind::TineError(name) => match name.as_str() {
            "Io" => 0,
            "PermissionDenied" => 1,
            "NotFound" => 2,
            "InvalidInput" => 3,
            "Json" => 4,
            "Regex" => 5,
            "Csv" => 6,
            "Patch" => 7,
            "Host" => 8,
            "Limit" => 9,
            "Conflict" => 10,
            "Rejected" => 11,
            "TooLarge" => 12,
            "Unavailable" => 13,
            "Other" => 14,
            _ => 15,
        },
    }
}

fn peel_refs(ty: &CheckedTy) -> &CheckedTy {
    let mut cur = ty;
    while let CheckedTy::Ref { inner, .. } = cur {
        cur = inner;
    }
    cur
}

enum CtorSpace {
    Bool,
    Product(Vec<CheckedTy>),
    Variants(Vec<(String, Vec<CheckedTy>)>),
    Infinite,
}

fn ctor_space(
    ty: &CheckedTy,
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> CtorSpace {
    match peel_refs(ty) {
        CheckedTy::Never => CtorSpace::Variants(Vec::new()),
        CheckedTy::Unit => CtorSpace::Product(Vec::new()),
        CheckedTy::Bool => CtorSpace::Bool,
        CheckedTy::Tuple(elems) => CtorSpace::Product(elems.clone()),
        CheckedTy::Array { elem, len } => CtorSpace::Product(vec![(**elem).clone(); *len]),
        CheckedTy::Struct(sid) => {
            if let Some(s) = structs.get(sid.0) {
                match &s.kind {
                    CheckedStructKind::Named(fields) => {
                        CtorSpace::Product(fields.iter().map(|f| f.ty.clone()).collect())
                    }
                    CheckedStructKind::Tuple(elems) => CtorSpace::Product(elems.clone()),
                    CheckedStructKind::Unit => CtorSpace::Product(Vec::new()),
                }
            } else {
                CtorSpace::Product(Vec::new())
            }
        }
        CheckedTy::Option(inner) => CtorSpace::Variants(vec![
            ("None".to_string(), vec![]),
            ("Some".to_string(), vec![(**inner).clone()]),
        ]),
        CheckedTy::Result { ok, err } => CtorSpace::Variants(vec![
            ("Ok".to_string(), vec![(**ok).clone()]),
            ("Err".to_string(), vec![(**err).clone()]),
        ]),
        CheckedTy::Ordering => CtorSpace::Variants(vec![
            ("Ordering::Less".to_string(), vec![]),
            ("Ordering::Equal".to_string(), vec![]),
            ("Ordering::Greater".to_string(), vec![]),
        ]),
        CheckedTy::DiffTag => CtorSpace::Variants(vec![
            ("DiffTag::Equal".to_string(), vec![]),
            ("DiffTag::Delete".to_string(), vec![]),
            ("DiffTag::Insert".to_string(), vec![]),
        ]),
        CheckedTy::FmtAlignment => CtorSpace::Variants(vec![
            ("Alignment::Left".to_string(), vec![]),
            ("Alignment::Right".to_string(), vec![]),
            ("Alignment::Center".to_string(), vec![]),
        ]),
        CheckedTy::FmtError => CtorSpace::Variants(vec![("fmt::Error".to_string(), vec![])]),
        CheckedTy::Cap(CapTyKind::Grant) => CtorSpace::Variants(vec![
            (
                "Grant::Dir".to_string(),
                vec![CheckedTy::String, CheckedTy::String, CheckedTy::Bool],
            ),
            (
                "Grant::File".to_string(),
                vec![CheckedTy::String, CheckedTy::String, CheckedTy::Bool],
            ),
            (
                "Grant::Vc".to_string(),
                vec![
                    CheckedTy::String,
                    CheckedTy::Option(Box::new(CheckedTy::String)),
                    CheckedTy::String,
                    CheckedTy::Bool,
                ],
            ),
        ]),
        CheckedTy::JsonValue => CtorSpace::Variants(vec![
            ("Value::Null".to_string(), vec![]),
            ("Value::Bool".to_string(), vec![CheckedTy::Bool]),
            ("Value::Int".to_string(), vec![CheckedTy::I64]),
            ("Value::Float".to_string(), vec![CheckedTy::F64]),
            ("Value::String".to_string(), vec![CheckedTy::String]),
            ("Value::Array".to_string(), vec![CheckedTy::Vec(Box::new(CheckedTy::JsonValue))]),
            (
                "Value::Object".to_string(),
                vec![CheckedTy::BTreeMap {
                    key: Box::new(CheckedTy::String),
                    val: Box::new(CheckedTy::JsonValue),
                }],
            ),
        ]),
        CheckedTy::TineError => CtorSpace::Variants(
            [
                "Io",
                "PermissionDenied",
                "NotFound",
                "InvalidInput",
                "Json",
                "Regex",
                "Csv",
                "Patch",
                "Host",
                "Limit",
                "Conflict",
                "Rejected",
                "TooLarge",
                "Unavailable",
                "Other",
                "Custom",
            ]
            .into_iter()
            .map(|n| (format!("TineError::{n}"), vec![CheckedTy::String]))
            .collect(),
        ),
        CheckedTy::Enum(eid) => {
            if let Some(e) = enums.get(eid.0) {
                let vars = e
                    .variants
                    .iter()
                    .map(|v| {
                        let tys = match &v.kind {
                            CheckedStructKind::Named(fields) => {
                                fields.iter().map(|f| f.ty.clone()).collect()
                            }
                            CheckedStructKind::Tuple(elems) => elems.clone(),
                            CheckedStructKind::Unit => vec![],
                        };
                        (format!("{}::{}", e.name, v.name), tys)
                    })
                    .collect();
                CtorSpace::Variants(vars)
            } else {
                CtorSpace::Infinite
            }
        }
        _ => CtorSpace::Infinite,
    }
}

fn expand_col0(matrix: &[Vec<PatCell>]) -> Vec<Vec<PatCell>> {
    let mut expanded = Vec::with_capacity(matrix.len());
    for row in matrix {
        if row.is_empty() {
            expanded.push(Vec::new());
            continue;
        }
        match &row[0] {
            PatCell::Or(alts) => {
                for a in alts {
                    let mut new_row = Vec::with_capacity(row.len());
                    new_row.push(a.clone());
                    new_row.extend_from_slice(&row[1..]);
                    expanded.push(new_row);
                }
            }
            _ => expanded.push(row.clone()),
        }
    }
    expanded
}

fn find_missing_witness(
    matrix: &[Vec<PatCell>],
    tys: &[CheckedTy],
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    let matrix = expand_col0(matrix);
    if tys.is_empty() {
        return if matrix.is_empty() {
            Some(String::new())
        } else {
            None
        };
    }
    if matrix.is_empty() {
        if tys.iter().any(|t| is_uninhabited(t, structs, enums, 0)) {
            return None;
        }
        return Some("_".to_string());
    }

    let head_ty = &tys[0];
    let tail_tys = &tys[1..];

    match ctor_space(head_ty, structs, enums) {
        CtorSpace::Bool => {
            for b in [true, false] {
                let mut sub = Vec::new();
                for row in &matrix {
                    match &row[0] {
                        PatCell::Bool(v) if *v == b => sub.push(row[1..].to_vec()),
                        PatCell::Wild => sub.push(row[1..].to_vec()),
                        _ => {}
                    }
                }
                if find_missing_witness(&sub, tail_tys, structs, enums, depth + 1).is_some() {
                    return Some(if b { "true".to_string() } else { "false".to_string() });
                }
            }
            None
        }
        CtorSpace::Product(field_tys) => {
            let arity = field_tys.len();
            let mut sub = Vec::new();
            for row in &matrix {
                match &row[0] {
                    PatCell::Product(cells) => {
                        let mut new_row = Vec::with_capacity(arity + row.len() - 1);
                        for i in 0..arity {
                            new_row.push(cells.get(i).cloned().unwrap_or(PatCell::Wild));
                        }
                        new_row.extend_from_slice(&row[1..]);
                        sub.push(new_row);
                    }
                    PatCell::FixedSeq(cells) if cells.len() == arity => {
                        let mut new_row = Vec::with_capacity(arity + row.len() - 1);
                        new_row.extend(cells.iter().cloned());
                        new_row.extend_from_slice(&row[1..]);
                        sub.push(new_row);
                    }
                    PatCell::RestSeq { prefix, suffix } if prefix.len() + suffix.len() <= arity => {
                        let middle = arity - prefix.len() - suffix.len();
                        let mut new_row = Vec::with_capacity(arity + row.len() - 1);
                        new_row.extend(prefix.iter().cloned());
                        new_row.extend(std::iter::repeat_n(PatCell::Wild, middle));
                        new_row.extend(suffix.iter().cloned());
                        new_row.extend_from_slice(&row[1..]);
                        sub.push(new_row);
                    }
                    PatCell::Wild => {
                        let mut new_row = vec![PatCell::Wild; arity];
                        new_row.extend_from_slice(&row[1..]);
                        sub.push(new_row);
                    }
                    _ => {}
                }
            }
            let mut next_tys = field_tys;
            next_tys.extend_from_slice(tail_tys);
            find_missing_witness(&sub, &next_tys, structs, enums, depth + 1).map(|w| {
                if arity == 0 {
                    "()".to_string()
                } else {
                    format!("({w}, ...)")
                }
            })
        }
        CtorSpace::Variants(variants) => {
            for (vidx, (vname, arg_tys)) in variants.iter().enumerate() {
                let arity = arg_tys.len();
                let mut sub = Vec::new();
                for row in &matrix {
                    match &row[0] {
                        PatCell::Variant { idx, args } if *idx == vidx => {
                            let mut new_row = Vec::with_capacity(arity + row.len() - 1);
                            for i in 0..arity {
                                new_row.push(args.get(i).cloned().unwrap_or(PatCell::Wild));
                            }
                            new_row.extend_from_slice(&row[1..]);
                            sub.push(new_row);
                        }
                        PatCell::Wild => {
                            let mut new_row = vec![PatCell::Wild; arity];
                            new_row.extend_from_slice(&row[1..]);
                            sub.push(new_row);
                        }
                        _ => {}
                    }
                }
                let mut next_tys = arg_tys.clone();
                next_tys.extend_from_slice(tail_tys);
                if let Some(inner_w) =
                    find_missing_witness(&sub, &next_tys, structs, enums, depth + 1)
                {
                    if arity == 0 {
                        return Some(vname.clone());
                    } else {
                        return Some(format!("{vname}({inner_w})"));
                    }
                }
            }
            None
        }
        CtorSpace::Infinite => {
            let mut sub = Vec::new();
            for row in &matrix {
                match &row[0] {
                    PatCell::Wild => sub.push(row[1..].to_vec()),
                    PatCell::RestSeq { prefix, suffix }
                        if prefix.is_empty() && suffix.is_empty() =>
                    {
                        sub.push(row[1..].to_vec());
                    }
                    _ => {}
                }
            }
            if sub.is_empty() {
                if tail_tys.iter().any(|t| is_uninhabited(t, structs, enums, 0)) {
                    return None;
                }
                return Some("_".to_string());
            }
            find_missing_witness(&sub, tail_tys, structs, enums, depth + 1)
        }
    }
}
