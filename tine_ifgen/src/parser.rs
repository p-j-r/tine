//! `syn`-based parser extracting the Tine capability model from `tine_std/src/cx.rs`.

use crate::{
    CapRouting, CapTypeSpec, CxInterface, EnumVariantSpec, FieldSpec, FreeFnSpec, IfgenError,
    MethodSpec, ParamSpec, ReceiverKind,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use syn::{
    Attribute, Block, Expr, Fields, FnArg, GenericArgument, GenericParam, Item, Lit, Meta, Pat,
    PathArguments, PointerMutability, ReturnType, Stmt, Type, TypeParamBound, Visibility,
};

/// Determine Appendix A.4 routing for a root `Cx` capability field.
fn routing_for_cx_field(name: &str) -> Result<CapRouting, IfgenError> {
    match name {
        "repo" | "work" | "clock" | "rand" => Ok(CapRouting::Local),
        "agents" | "judge" | "exec" | "transcript" | "vc" => Ok(CapRouting::Brain),
        other => Err(IfgenError::Schema(format!(
            "unknown Cx capability field `{other}`: no Appendix A.4 routing defined"
        ))),
    }
}

/// Parse a `cx.rs` file into a structured [`CxInterface`].
pub fn parse_cx_file(path: &Path) -> Result<CxInterface, IfgenError> {
    let source = fs::read_to_string(path).map_err(|source| IfgenError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let syntax = syn::parse_file(&source).map_err(|err| IfgenError::Parse {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;

    let mut cx_doc: Option<String> = None;
    let mut cx_fields: Vec<FieldSpec> = Vec::new();
    let mut cap_types: Vec<CapTypeSpec> = Vec::new();
    let mut methods_by_type: BTreeMap<String, Vec<MethodSpec>> = BTreeMap::new();
    let mut trait_impl_host_calls: BTreeMap<String, HostCallInfo> = BTreeMap::new();
    let mut pending_free_fns: Vec<(FreeFnSpec, Option<String>)> = Vec::new();

    for item in &syntax.items {
        match item {
            Item::Struct(item_struct) => {
                if !is_public(&item_struct.vis) {
                    continue;
                }
                let name = item_struct.ident.to_string();
                let doc = extract_doc(&item_struct.attrs);
                let fields = extract_pub_struct_fields(&item_struct.fields)?;
                if name == "Cx" {
                    cx_doc = Some(doc);
                    for mut field in fields {
                        let routing = routing_for_cx_field(&field.name)?;
                        field.routing = Some(routing);
                        cx_fields.push(field);
                    }
                } else {
                    cap_types.push(CapTypeSpec {
                        name,
                        doc,
                        is_capability: false,
                        is_enum: false,
                        routing: None,
                        fields,
                        variants: Vec::new(),
                        methods: Vec::new(),
                    });
                }
            }
            Item::Enum(item_enum) => {
                if !is_public(&item_enum.vis) {
                    continue;
                }
                let name = item_enum.ident.to_string();
                let doc = extract_doc(&item_enum.attrs);
                let mut variants = Vec::with_capacity(item_enum.variants.len());
                for variant in &item_enum.variants {
                    variants.push(EnumVariantSpec {
                        name: variant.ident.to_string(),
                        doc: extract_doc(&variant.attrs),
                        fields: extract_enum_variant_fields(&variant.fields)?,
                    });
                }
                cap_types.push(CapTypeSpec {
                    name,
                    doc,
                    is_capability: false,
                    is_enum: true,
                    routing: None,
                    fields: Vec::new(),
                    variants,
                    methods: Vec::new(),
                });
            }
            Item::Impl(item_impl) => {
                if item_impl.trait_.is_some() {
                    for impl_item in &item_impl.items {
                        if let syn::ImplItem::Fn(method) = impl_item
                            && let Some(hc) = extract_host_call_in_block(&method.block)
                        {
                            trait_impl_host_calls
                                .entry(method.sig.ident.to_string())
                                .or_insert(hc);
                        }
                    }
                    continue;
                }
                let Some(type_name) = impl_target_name(&item_impl.self_ty) else {
                    continue;
                };
                if type_name == "Cx" {
                    // `Cx::from_backend*` are host constructors not callable by Tine guest code.
                    continue;
                }
                let entry = methods_by_type.entry(type_name).or_default();
                for impl_item in &item_impl.items {
                    if let syn::ImplItem::Fn(method) = impl_item
                        && is_public(&method.vis)
                    {
                        entry.push(parse_method(method)?);
                    }
                }
            }
            Item::Fn(item_fn) => {
                if !is_public(&item_fn.vis) {
                    continue;
                }
                let spec = parse_free_fn(item_fn)?;
                let delegate = extract_delegated_trait_method_in_block(&item_fn.block);
                pending_free_fns.push((spec, delegate));
            }
            _ => {}
        }
    }

    let mut free_fns: Vec<FreeFnSpec> = pending_free_fns
        .into_iter()
        .map(|(mut spec, delegate)| {
            if spec.host_method.is_none()
                && let Some(method_ident) = delegate
                && let Some(hc) = trait_impl_host_calls.get(&method_ident)
            {
                spec.host_capability = hc.capability.clone();
                spec.host_method = hc.method.clone();
            }
            spec
        })
        .collect();

    let cx_doc = cx_doc.ok_or_else(|| {
        IfgenError::Schema(format!("`pub struct Cx` not found in {}", path.display()))
    })?;

    if cx_fields.is_empty() {
        return Err(IfgenError::Schema(format!(
            "`Cx` has no public capability fields in {}",
            path.display()
        )));
    }

    for cap_ty in &mut cap_types {
        if let Some(methods) = methods_by_type.remove(&cap_ty.name) {
            cap_ty.methods = methods;
        }
    }

    assign_capability_routing(&cx_fields, &mut cap_types, &mut free_fns)?;

    Ok(CxInterface {
        cx_doc,
        cx_fields,
        cap_types,
        free_fns,
    })
}

fn assign_capability_routing(
    cx_fields: &[FieldSpec],
    cap_types: &mut [CapTypeSpec],
    free_fns: &mut [FreeFnSpec],
) -> Result<(), IfgenError> {
    let mut routing_by_type: BTreeMap<String, CapRouting> = BTreeMap::new();
    for field in cx_fields {
        let routing = field.routing.ok_or_else(|| {
            IfgenError::Schema(format!("missing routing for Cx field `{}`", field.name))
        })?;
        if let Some(existing) = routing_by_type.get(&field.ty) {
            if *existing != routing {
                return Err(IfgenError::Schema(format!(
                    "conflicting routing for capability type `{}`",
                    field.ty
                )));
            }
        } else {
            routing_by_type.insert(field.ty.clone(), routing);
        }
    }

    for cap_ty in cap_types.iter_mut() {
        if let Some(routing) = routing_by_type.get(&cap_ty.name).copied() {
            cap_ty.is_capability = true;
            cap_ty.routing = Some(routing);
        }
    }

    // Propagate capability status/routing across multi-hop handle chains
    // (`Dir -> FileCap`, `Vc -> VcRepo -> VcTree`) to any private-field handle type
    // that emits host calls.
    loop {
        let mut derived_routing: BTreeMap<String, CapRouting> = BTreeMap::new();
        for cap_ty in cap_types.iter() {
            let Some(parent_routing) = cap_ty.routing else {
                continue;
            };
            for method in &cap_ty.methods {
                if let Some(inner_ty) = unwrap_result_or_option(&method.ret_ty) {
                    derived_routing.entry(inner_ty).or_insert(parent_routing);
                }
            }
        }

        let mut changed = false;
        for cap_ty in cap_types.iter_mut() {
            if !cap_ty.is_capability
                && cap_ty.fields.is_empty()
                && !cap_ty.is_enum
                && cap_ty.methods.iter().any(|m| m.host_method.is_some())
                && let Some(routing) = derived_routing.get(&cap_ty.name).copied()
            {
                cap_ty.is_capability = true;
                cap_ty.routing = Some(routing);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let routing_by_cap_name: BTreeMap<&str, CapRouting> = cx_fields
        .iter()
        .filter_map(|f| f.routing.map(|r| (f.name.as_str(), r)))
        .collect();

    for free_fn in free_fns.iter_mut() {
        if let Some(cap_name) = &free_fn.host_capability {
            free_fn.routing = routing_by_cap_name.get(cap_name.as_str()).copied();
        }
    }

    Ok(())
}

fn unwrap_result_or_option(ty_str: &str) -> Option<String> {
    for prefix in ["Result<", "Option<"] {
        if let Some(rest) = ty_str.strip_prefix(prefix)
            && let Some(inner) = rest.strip_suffix('>')
        {
            return Some(inner.trim().to_string());
        }
    }
    Some(ty_str.trim().to_string())
}

fn is_public(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn impl_target_name(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty
        && tp.qself.is_none()
        && let Some(last) = tp.path.segments.last()
    {
        return Some(last.ident.to_string());
    }
    None
}

fn extract_pub_struct_fields(fields: &Fields) -> Result<Vec<FieldSpec>, IfgenError> {
    extract_fields_inner(fields, true)
}

fn extract_enum_variant_fields(fields: &Fields) -> Result<Vec<FieldSpec>, IfgenError> {
    extract_fields_inner(fields, false)
}

fn extract_fields_inner(fields: &Fields, require_pub: bool) -> Result<Vec<FieldSpec>, IfgenError> {
    let mut out = Vec::new();
    match fields {
        Fields::Named(named) => {
            for field in &named.named {
                if require_pub && !is_public(&field.vis) {
                    continue;
                }
                if let Some(ident) = &field.ident {
                    out.push(FieldSpec {
                        name: ident.to_string(),
                        ty: format_type(&field.ty),
                        routing: None,
                        doc: extract_doc(&field.attrs),
                    });
                }
            }
        }
        Fields::Unnamed(unnamed) => {
            for (idx, field) in unnamed.unnamed.iter().enumerate() {
                if require_pub && !is_public(&field.vis) {
                    continue;
                }
                out.push(FieldSpec {
                    name: idx.to_string(),
                    ty: format_type(&field.ty),
                    routing: None,
                    doc: extract_doc(&field.attrs),
                });
            }
        }
        Fields::Unit => {}
    }
    Ok(out)
}

fn parse_method(method: &syn::ImplItemFn) -> Result<MethodSpec, IfgenError> {
    let name = method.sig.ident.to_string();
    let doc = extract_doc(&method.attrs);
    let is_async = method.sig.asyncness.is_some();
    let generics = extract_generics(&method.sig.generics.params);
    let (receiver, params) = extract_fn_inputs(&method.sig.inputs)?;
    let ret_ty = format_return_type(&method.sig.output);
    let host_call = extract_host_call_in_block(&method.block);

    Ok(MethodSpec {
        name,
        doc,
        is_async,
        receiver,
        generics,
        params,
        ret_ty,
        host_method: host_call.and_then(|hc| hc.method),
    })
}

fn parse_free_fn(item_fn: &syn::ItemFn) -> Result<FreeFnSpec, IfgenError> {
    let name = item_fn.sig.ident.to_string();
    let doc = extract_doc(&item_fn.attrs);
    let is_async = item_fn.sig.asyncness.is_some();
    let generics = extract_generics(&item_fn.sig.generics.params);
    let (receiver, params) = extract_fn_inputs(&item_fn.sig.inputs)?;
    if receiver != ReceiverKind::None {
        return Err(IfgenError::Schema(format!(
            "free function `{name}` unexpectedly has a self receiver"
        )));
    }
    let ret_ty = format_return_type(&item_fn.sig.output);
    let host_call = extract_host_call_in_block(&item_fn.block);

    Ok(FreeFnSpec {
        name,
        doc,
        is_async,
        generics,
        params,
        ret_ty,
        host_capability: host_call.as_ref().and_then(|hc| hc.capability.clone()),
        host_method: host_call.and_then(|hc| hc.method),
        routing: None,
    })
}

fn extract_generics<'a>(
    params: impl IntoIterator<Item = &'a GenericParam>,
) -> Vec<String> {
    let mut out = Vec::new();
    for param in params {
        match param {
            GenericParam::Type(tp) => out.push(tp.ident.to_string()),
            GenericParam::Lifetime(lt) => out.push(format!("'{}", lt.lifetime.ident)),
            GenericParam::Const(cp) => {
                out.push(format!("const {}: {}", cp.ident, format_type(&cp.ty)));
            }
        }
    }
    out
}

fn extract_fn_inputs<'a>(
    inputs: impl IntoIterator<Item = &'a FnArg>,
) -> Result<(ReceiverKind, Vec<ParamSpec>), IfgenError> {
    let mut receiver = ReceiverKind::None;
    let mut params = Vec::new();
    for arg in inputs {
        match arg {
            FnArg::Receiver(recv) => {
                receiver = match &recv.kind {
                    syn::ReceiverKind::Reference(_, _, Some(_)) => ReceiverKind::RefMut,
                    syn::ReceiverKind::Reference(_, _, None) => ReceiverKind::Ref,
                    syn::ReceiverKind::Value | syn::ReceiverKind::Typed(_, _) => {
                        ReceiverKind::Value
                    }
                    _ => ReceiverKind::Value,
                };
            }
            FnArg::Typed(pat_ty) => {
                let name = extract_pat_name(&pat_ty.pat);
                let ty = format_type(&pat_ty.ty);
                params.push(ParamSpec { name, ty });
            }
        }
    }
    Ok((receiver, params))
}

fn extract_pat_name(pat: &Pat) -> String {
    match pat {
        Pat::Ident(pat_ident) => pat_ident.ident.to_string(),
        Pat::Wild(_) => "_".to_string(),
        Pat::Type(pt) => extract_pat_name(&pt.pat),
        Pat::Reference(pr) => extract_pat_name(&pr.pat),
        _ => "_".to_string(),
    }
}

fn extract_doc(attrs: &[Attribute]) -> String {
    let mut lines = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("doc")
            && let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(expr_lit) = &nv.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            let raw = lit_str.value();
            let cleaned = raw.strip_prefix(' ').unwrap_or(&raw).trim_end();
            lines.push(cleaned.to_string());
        }
    }
    lines.join("\n").trim().to_string()
}

fn format_return_type(output: &ReturnType) -> String {
    match output {
        ReturnType::Default => "()".to_string(),
        ReturnType::Type(_, ty) => format_type(ty),
    }
}

/// Format a `syn::Type` into clean, idiomatic Rust syntax without spurious spaces.
pub fn format_type(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => format_type_path(tp),
        Type::Reference(tr) => {
            let mut out = String::from("&");
            if let Some(lt) = &tr.lifetime {
                out.push('\'');
                out.push_str(&lt.ident.to_string());
                out.push(' ');
            }
            if tr.mutability.is_some() {
                out.push_str("mut ");
            }
            out.push_str(&format_type(&tr.elem));
            out
        }
        Type::Slice(ts) => format!("[{}]", format_type(&ts.elem)),
        Type::Array(ta) => format!("[{}; {}]", format_type(&ta.elem), format_expr_compact(&ta.len)),
        Type::Tuple(tt) => {
            if tt.elems.is_empty() {
                "()".to_string()
            } else if tt.elems.len() == 1 {
                format!("({},)", format_type(&tt.elems[0]))
            } else {
                let parts: Vec<String> = tt.elems.iter().map(format_type).collect();
                format!("({})", parts.join(", "))
            }
        }
        Type::ImplTrait(tit) => {
            let bounds: Vec<String> = tit.bounds.iter().map(format_type_param_bound).collect();
            format!("impl {}", bounds.join(" + "))
        }
        Type::TraitObject(tto) => {
            let bounds: Vec<String> = tto.bounds.iter().map(format_type_param_bound).collect();
            if tto.dyn_token.is_some() {
                format!("dyn {}", bounds.join(" + "))
            } else {
                bounds.join(" + ")
            }
        }
        Type::Paren(tp) => format!("({})", format_type(&tp.elem)),
        Type::Ptr(tp) => {
            let kw = match tp.mutability {
                PointerMutability::Mut(_) => "*mut",
                PointerMutability::Const(_) => "*const",
            };
            format!("{kw} {}", format_type(&tp.elem))
        }
        Type::Never(_) => "!".to_string(),
        Type::Infer(_) => "_".to_string(),
        Type::FnPtr(fp) => {
            let inputs: Vec<String> = fp.inputs.iter().map(|arg| format_type(&arg.ty)).collect();
            let ret = match &fp.output {
                ReturnType::Default => String::new(),
                ReturnType::Type(_, rty) => format!(" -> {}", format_type(rty)),
            };
            format!("fn({}){ret}", inputs.join(", "))
        }
        Type::Group(tg) => format_type(&tg.elem),
        other => format!("{other:?}"),
    }
}

fn format_type_path(tp: &syn::TypePath) -> String {
    let mut out = String::new();
    let segments: Vec<String> = tp
        .path
        .segments
        .iter()
        .map(format_path_segment)
        .collect();

    if let Some(qself) = &tp.qself {
        let self_ty = format_type(&qself.ty);
        if qself.position == 0 {
            out.push('<');
            out.push_str(&self_ty);
            out.push_str(">::");
            out.push_str(&segments.join("::"));
        } else {
            let trait_path = segments[..qself.position].join("::");
            let rest = segments[qself.position..].join("::");
            out.push('<');
            out.push_str(&self_ty);
            out.push_str(" as ");
            out.push_str(&trait_path);
            out.push_str(">::");
            out.push_str(&rest);
        }
    } else {
        if tp.path.leading_colon.is_some() {
            out.push_str("::");
        }
        out.push_str(&segments.join("::"));
    }
    out
}

fn format_path(path: &syn::Path) -> String {
    let mut out = String::new();
    if path.leading_colon.is_some() {
        out.push_str("::");
    }
    let segments: Vec<String> = path.segments.iter().map(format_path_segment).collect();
    out.push_str(&segments.join("::"));
    out
}

fn format_path_segment(seg: &syn::PathSegment) -> String {
    let mut out = seg.ident.to_string();
    match &seg.arguments {
        PathArguments::None => {}
        PathArguments::AngleBracketed(ab) => {
            let args: Vec<String> = ab.args.iter().map(format_generic_arg).collect();
            out.push('<');
            out.push_str(&args.join(", "));
            out.push('>');
        }
        PathArguments::Parenthesized(paren) => {
            let inputs: Vec<String> = paren
                .inputs
                .iter()
                .map(|arg| format_type(&arg.ty))
                .collect();
            out.push('(');
            out.push_str(&inputs.join(", "));
            out.push(')');
            if let ReturnType::Type(_, rty) = &paren.output {
                out.push_str(" -> ");
                out.push_str(&format_type(rty));
            }
        }
    }
    out
}

fn format_generic_arg(arg: &GenericArgument) -> String {
    match arg {
        GenericArgument::Lifetime(lt) => format!("'{}", lt.ident),
        GenericArgument::Type(ty) => format_type(ty),
        GenericArgument::Const(expr) => format_expr_compact(expr),
        GenericArgument::AssocType(assoc) => {
            format!("{} = {}", assoc.ident, format_type(&assoc.ty))
        }
        GenericArgument::AssocConst(assoc) => {
            format!("{} = {}", assoc.ident, format_expr_compact(&assoc.value))
        }
        GenericArgument::Constraint(constraint) => {
            let bounds: Vec<String> = constraint
                .bounds
                .iter()
                .map(format_type_param_bound)
                .collect();
            format!("{}: {}", constraint.ident, bounds.join(" + "))
        }
        other => format!("{other:?}"),
    }
}

fn format_type_param_bound(bound: &TypeParamBound) -> String {
    match bound {
        TypeParamBound::Trait(tb) => {
            let prefix = if let Some(lt) = &tb.lifetimes {
                let names: Vec<String> = lt
                    .lifetimes
                    .iter()
                    .map(|p| match p {
                        GenericParam::Lifetime(l) => format!("'{}", l.lifetime.ident),
                        GenericParam::Type(t) => t.ident.to_string(),
                        GenericParam::Const(c) => format!("const {}", c.ident),
                    })
                    .collect();
                format!("for<{}> ", names.join(", "))
            } else {
                String::new()
            };
            format!("{prefix}{}", format_path(&tb.path))
        }
        TypeParamBound::Lifetime(lt) => format!("'{}", lt.ident),
        TypeParamBound::Verbatim(tokens) => tokens.to_string(),
        other => format!("{other:?}"),
    }
}

fn format_expr_compact(expr: &Expr) -> String {
    match expr {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => li.base10_digits().to_string(),
            Lit::Str(ls) => format!("{:?}", ls.value()),
            Lit::Bool(lb) => lb.value.to_string(),
            _ => "_".to_string(),
        },
        Expr::Path(ep) => format_path(&ep.path),
        _ => "_".to_string(),
    }
}

#[derive(Debug, Clone)]
struct HostCallInfo {
    capability: Option<String>,
    method: Option<String>,
}

fn extract_host_call_in_block(block: &Block) -> Option<HostCallInfo> {
    for stmt in &block.stmts {
        if let Some(found) = extract_host_call_in_stmt(stmt) {
            return Some(found);
        }
    }
    None
}

fn extract_host_call_in_stmt(stmt: &Stmt) -> Option<HostCallInfo> {
    match stmt {
        Stmt::Local(local) => {
            if let Some(init) = &local.init {
                if let Some(found) = extract_host_call_in_expr(&init.expr) {
                    return Some(found);
                }
                if let Some((_, diverge)) = &init.diverge
                    && let Some(found) = extract_host_call_in_expr(diverge)
                {
                    return Some(found);
                }
            }
            None
        }
        Stmt::Expr(expr, _) => extract_host_call_in_expr(expr),
        Stmt::Item(_) | Stmt::Macro(_) => None,
    }
}

fn extract_host_call_in_expr(expr: &Expr) -> Option<HostCallInfo> {
    match expr {
        Expr::Struct(es) => {
            let is_host_req = es
                .path
                .segments
                .last()
                .map(|seg| seg.ident == "HostRequest")
                .unwrap_or(false);
            if is_host_req {
                let mut capability = None;
                let mut method = None;
                for field in &es.fields {
                    if let syn::Member::Named(ident) = &field.member {
                        if ident == "capability" {
                            capability = extract_string_literal_expr(&field.expr);
                        } else if ident == "method" {
                            method = extract_string_literal_expr(&field.expr);
                        }
                    }
                }
                if method.is_some() {
                    return Some(HostCallInfo { capability, method });
                }
            }
            for field in &es.fields {
                if let Some(found) = extract_host_call_in_expr(&field.expr) {
                    return Some(found);
                }
            }
            if let Some(rest) = &es.rest {
                return extract_host_call_in_expr(rest);
            }
            None
        }
        Expr::MethodCall(mc) => {
            if (mc.method == "call_sync" || mc.method == "call_async")
                && let Some(first_arg) = mc.args.first()
                && let Some(method) = extract_string_literal_expr(first_arg)
            {
                return Some(HostCallInfo {
                    capability: None,
                    method: Some(method),
                });
            }
            if let Some(found) = extract_host_call_in_expr(&mc.receiver) {
                return Some(found);
            }
            for arg in &mc.args {
                if let Some(found) = extract_host_call_in_expr(arg) {
                    return Some(found);
                }
            }
            None
        }
        Expr::Call(ec) => {
            if let Some(found) = extract_host_call_in_expr(&ec.func) {
                return Some(found);
            }
            for arg in &ec.args {
                if let Some(found) = extract_host_call_in_expr(arg) {
                    return Some(found);
                }
            }
            None
        }
        Expr::Await(ea) => extract_host_call_in_expr(&ea.base),
        Expr::Try(et) => extract_host_call_in_expr(&et.expr),
        Expr::Paren(ep) => extract_host_call_in_expr(&ep.expr),
        Expr::Reference(er) => extract_host_call_in_expr(&er.expr),
        Expr::Block(eb) => extract_host_call_in_block(&eb.block),
        Expr::Async(ea) => extract_host_call_in_block(&ea.block),
        Expr::If(ei) => {
            if let Some(found) = extract_host_call_in_expr(&ei.cond) {
                return Some(found);
            }
            if let Some(found) = extract_host_call_in_block(&ei.then_branch) {
                return Some(found);
            }
            if let Some((_, else_branch)) = &ei.else_branch {
                return extract_host_call_in_expr(else_branch);
            }
            None
        }
        Expr::Match(em) => {
            if let Some(found) = extract_host_call_in_expr(&em.expr) {
                return Some(found);
            }
            for arm in &em.arms {
                if let Some(found) = extract_host_call_in_pat(&arm.pat) {
                    return Some(found);
                }
                if let Some(found) = extract_host_call_in_expr(&arm.body) {
                    return Some(found);
                }
            }
            None
        }
        Expr::Loop(el) => extract_host_call_in_block(&el.body),
        Expr::While(ew) => extract_host_call_in_expr(&ew.cond)
            .or_else(|| extract_host_call_in_block(&ew.body)),
        Expr::ForLoop(ef) => extract_host_call_in_expr(&ef.expr)
            .or_else(|| extract_host_call_in_block(&ef.body)),
        Expr::Let(el) => extract_host_call_in_expr(&el.expr),
        Expr::Assign(ea) => extract_host_call_in_expr(&ea.left)
            .or_else(|| extract_host_call_in_expr(&ea.right)),
        Expr::Return(er) => er.expr.as_deref().and_then(extract_host_call_in_expr),
        Expr::Closure(ec) => extract_host_call_in_expr(&ec.body),
        Expr::Unary(eu) => extract_host_call_in_expr(&eu.expr),
        Expr::Binary(eb) => extract_host_call_in_expr(&eb.left)
            .or_else(|| extract_host_call_in_expr(&eb.right)),
        Expr::Array(ea) => ea.elems.iter().find_map(extract_host_call_in_expr),
        Expr::Tuple(et) => et.elems.iter().find_map(extract_host_call_in_expr),
        Expr::Field(ef) => extract_host_call_in_expr(&ef.base),
        Expr::Index(ei) => extract_host_call_in_expr(&ei.expr)
            .or_else(|| extract_host_call_in_expr(&ei.index)),
        Expr::Cast(ec) => extract_host_call_in_expr(&ec.expr),
        _ => None,
    }
}

fn extract_host_call_in_pat(pat: &Pat) -> Option<HostCallInfo> {
    match pat {
        Pat::Guard(pg) => {
            extract_host_call_in_pat(&pg.pat).or_else(|| extract_host_call_in_expr(&pg.guard))
        }
        Pat::Or(po) => po.cases.iter().find_map(extract_host_call_in_pat),
        Pat::Paren(pp) => extract_host_call_in_pat(&pp.pat),
        Pat::Reference(pr) => extract_host_call_in_pat(&pr.pat),
        Pat::Type(pt) => extract_host_call_in_pat(&pt.pat),
        Pat::Ident(pi) => pi
            .subpat
            .as_ref()
            .and_then(|(_, sub)| extract_host_call_in_pat(sub)),
        Pat::Tuple(pt) => pt.elems.iter().find_map(extract_host_call_in_pat),
        Pat::Slice(ps) => ps.elems.iter().find_map(extract_host_call_in_pat),
        Pat::TupleStruct(pts) => pts.elems.iter().find_map(extract_host_call_in_pat),
        Pat::Struct(ps) => ps
            .fields
            .iter()
            .find_map(|f| extract_host_call_in_pat(&f.pat)),
        Pat::Const(pc) => extract_host_call_in_block(&pc.block),
        _ => None,
    }
}

fn extract_delegated_trait_method_in_block(block: &Block) -> Option<String> {
    for stmt in &block.stmts {
        let expr = match stmt {
            Stmt::Local(local) => local.init.as_ref().map(|i| &*i.expr),
            Stmt::Expr(expr, _) => Some(expr),
            Stmt::Item(_) | Stmt::Macro(_) => None,
        };
        if let Some(expr) = expr
            && let Some(name) = extract_delegated_trait_method_in_expr(expr)
        {
            return Some(name);
        }
    }
    None
}

fn extract_delegated_trait_method_in_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Await(ea) => extract_delegated_trait_method_in_expr(&ea.base),
        Expr::Try(et) => extract_delegated_trait_method_in_expr(&et.expr),
        Expr::Paren(ep) => extract_delegated_trait_method_in_expr(&ep.expr),
        Expr::Block(eb) => extract_delegated_trait_method_in_block(&eb.block),
        Expr::Async(ea) => extract_delegated_trait_method_in_block(&ea.block),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = &*ec.func
                && let Some(seg) = ep.path.segments.last()
            {
                return Some(seg.ident.to_string());
            }
            extract_delegated_trait_method_in_expr(&ec.func)
        }
        _ => None,
    }
}

fn extract_string_literal_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(el) => {
            if let Lit::Str(ls) = &el.lit {
                Some(ls.value())
            } else {
                None
            }
        }
        Expr::MethodCall(mc)
            if mc.args.is_empty()
                && (mc.method == "to_string" || mc.method == "to_owned" || mc.method == "into") =>
        {
            extract_string_literal_expr(&mc.receiver)
        }
        Expr::Call(ec) if ec.args.len() == 1 => {
            if let Expr::Path(ep) = &*ec.func
                && ep
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident == "from")
                    .unwrap_or(false)
            {
                return extract_string_literal_expr(&ec.args[0]);
            }
            None
        }
        Expr::Paren(ep) => extract_string_literal_expr(&ep.expr),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    #[test]
    fn format_type_renders_clean_rust_types() {
        let ty_ref: Type = parse_quote!(&str);
        assert_eq!(format_type(&ty_ref), "&str");

        let ty_mut_slice: Type = parse_quote!(&mut [T]);
        assert_eq!(format_type(&ty_mut_slice), "&mut [T]");

        let ty_nested: Type = parse_quote!(Result<(usize, Report, Vec<AgentHandle>)>);
        assert_eq!(
            format_type(&ty_nested),
            "Result<(usize, Report, Vec<AgentHandle>)>"
        );

        let ty_impl: Type = parse_quote!(impl Into<String>);
        assert_eq!(format_type(&ty_impl), "impl Into<String>");

        let ty_ptr_const: Type = parse_quote!(*const u8);
        assert_eq!(format_type(&ty_ptr_const), "*const u8");

        let ty_ptr_mut: Type = parse_quote!(*mut u8);
        assert_eq!(format_type(&ty_ptr_mut), "*mut u8");

        let ty_fn_ptr: Type = parse_quote!(fn(usize, &str) -> Result<()>);
        assert_eq!(format_type(&ty_fn_ptr), "fn(usize, &str) -> Result<()>");

        let ty_fn_ptr_unit: Type = parse_quote!(fn());
        assert_eq!(format_type(&ty_fn_ptr_unit), "fn()");

        let ty_fn_trait: Type = parse_quote!(impl FnMut(usize, &str) -> bool);
        assert_eq!(format_type(&ty_fn_trait), "impl FnMut(usize, &str) -> bool");
    }

    #[test]
    fn extract_fn_inputs_handles_syn3_receivers() {
        let method_val: syn::ImplItemFn = parse_quote!(pub fn a(self, x: usize) {});
        let (recv_val, params_val) = extract_fn_inputs(&method_val.sig.inputs).unwrap();
        assert_eq!(recv_val, ReceiverKind::Value);
        assert_eq!(params_val.len(), 1);
        assert_eq!(params_val[0].name, "x");

        let method_mut_val: syn::ImplItemFn = parse_quote!(pub fn b(mut self) {});
        let (recv_mut_val, _) = extract_fn_inputs(&method_mut_val.sig.inputs).unwrap();
        assert_eq!(recv_mut_val, ReceiverKind::Value);

        let method_ref: syn::ImplItemFn = parse_quote!(pub fn c(&self) {});
        let (recv_ref, _) = extract_fn_inputs(&method_ref.sig.inputs).unwrap();
        assert_eq!(recv_ref, ReceiverKind::Ref);

        let method_ref_mut: syn::ImplItemFn = parse_quote!(pub fn d(&mut self) {});
        let (recv_ref_mut, _) = extract_fn_inputs(&method_ref_mut.sig.inputs).unwrap();
        assert_eq!(recv_ref_mut, ReceiverKind::RefMut);
    }

    #[test]
    fn extract_host_call_walks_match_arm_pat_guard() {
        let block: Block = parse_quote!({
            match flag {
                true if self.call_sync("guarded_call", ()) => Ok(()),
                _ => Ok(()),
            }
        });
        let hc = extract_host_call_in_block(&block).expect("expected host call in match guard");
        assert_eq!(hc.method.as_deref(), Some("guarded_call"));
    }

    #[test]
    fn extract_pat_name_strips_mut() {
        let pat: Pat = parse_quote!(mut handles);
        assert_eq!(extract_pat_name(&pat), "handles");
    }

    #[test]
    fn extract_doc_normalizes_doc_lines() {
        let item: syn::ItemStruct = parse_quote! {
            /// First line.
            ///
            /// Second line.
            pub struct Foo;
        };
        assert_eq!(extract_doc(&item.attrs), "First line.\n\nSecond line.");
    }
}
