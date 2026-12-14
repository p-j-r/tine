use std::collections::{BTreeMap, BTreeSet};
use tine_syntax::Span;

use crate::borrow::borrow_check_program;
use crate::diag::Diagnostic;
use crate::exhaust::{check_match_exhaustiveness, is_irrefutable};
use crate::hir::*;
use crate::infer::*;
use crate::resolve::{ModuleId, RawStructKind, ResolvedTraitTarget};
use crate::types::{
    BuiltinTrait, InferTy, RawClosureId, RawEnumId, RawFnId, RawStructId, RawTraitId, TypeCtx,
    is_checked_ty_copy,
};

const MAX_MONO_DEPTH: usize = 64;

pub fn monomorphize_and_verify(
    mut inferred: InferredProgram,
    require_entrypoint: bool,
    diags: &mut Vec<Diagnostic>,
) -> CheckedProgram {
    let mut mono = Monomorphizer {
        inferred: &mut inferred,
        diags,
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        vtables: Vec::new(),
        functions: Vec::new(),
        closures: Vec::new(),
        consts: Vec::new(),
        struct_map: BTreeMap::new(),
        enum_map: BTreeMap::new(),
        trait_map: BTreeMap::new(),
        vtable_map: BTreeMap::new(),
        dyn_fn_traits: BTreeMap::new(),
        dyn_fn_vtables: BTreeMap::new(),
        dyn_fn_upcasts: BTreeMap::new(),
        current_closure_map: BTreeMap::new(),
        fn_map: BTreeMap::new(),
        const_map: BTreeMap::new(),
        worklist: Vec::new(),
        mono_depth: 0,
        struct_args: BTreeMap::new(),
        enum_args: BTreeMap::new(),
        current_ret_ty: None,
        current_fn_raw: None,
        reported_ty_vars: BTreeSet::new(),
    };

    mono.init_traits();
    mono.init_consts();
    mono.enqueue_non_generic_fns();
    mono.drain_worklist();

    // Snapshot concrete tables before polymorphic validation of uncalled generic templates.
    let saved_structs_len = mono.structs.len();
    let saved_enums_len = mono.enums.len();
    let saved_traits_len = mono.traits.len();
    let saved_vtables_len = mono.vtables.len();
    let saved_functions_len = mono.functions.len();
    let saved_closures_len = mono.closures.len();

    let uncalled_generic_fns = mono.lower_uncalled_generic_templates();
    if !uncalled_generic_fns.is_empty() {
        let mut temp_prog = CheckedProgram {
            structs: mono.structs.clone(),
            enums: mono.enums.clone(),
            traits: mono.traits.clone(),
            vtables: mono.vtables.clone(),
            functions: uncalled_generic_fns,
            closures: mono.closures.clone(),
            consts: Vec::new(),
            entry_fn: None,
        };
        check_exhaustiveness_program(&temp_prog, mono.diags);
        borrow_check_program(&temp_prog, mono.diags);
        let _ = &mut temp_prog;
    }

    mono.structs.truncate(saved_structs_len);
    mono.enums.truncate(saved_enums_len);
    mono.traits.truncate(saved_traits_len);
    mono.vtables.truncate(saved_vtables_len);
    mono.functions.truncate(saved_functions_len);
    mono.closures.truncate(saved_closures_len);

    let mut program = CheckedProgram {
        structs: mono.structs,
        enums: mono.enums,
        traits: mono.traits,
        vtables: mono.vtables,
        functions: mono.functions,
        closures: mono.closures,
        consts: mono.consts,
        entry_fn: None,
    };

    // Exhaustiveness & refutability checking across concrete functions & closures
    check_exhaustiveness_program(&program, diags);

    // Local borrow checking (T0201–T0205)
    borrow_check_program(&program, diags);

    // Entrypoint check
    if require_entrypoint {
        program.entry_fn = verify_entrypoint(&inferred, &program, diags);
    } else {
        program.entry_fn = find_entrypoint_id(&inferred, &program);
    }

    program
}

enum MonoWorkItem {
    Fn {
        raw_id: RawFnId,
        type_args: Vec<CheckedTy>,
        out_id: FnId,
        self_ty: Option<CheckedTy>,
    },
}

struct Monomorphizer<'a> {
    inferred: &'a mut InferredProgram,
    diags: &'a mut Vec<Diagnostic>,
    structs: Vec<CheckedStruct>,
    enums: Vec<CheckedEnum>,
    traits: Vec<CheckedTrait>,
    vtables: Vec<CheckedVtable>,
    functions: Vec<CheckedFn>,
    closures: Vec<CheckedClosure>,
    consts: Vec<CheckedConst>,
    struct_map: BTreeMap<(RawStructId, Vec<CheckedTy>), StructId>,
    enum_map: BTreeMap<(RawEnumId, Vec<CheckedTy>), EnumId>,
    trait_map: BTreeMap<RawTraitId, TraitId>,
    vtable_map: BTreeMap<(RawTraitId, CheckedTy), VtableId>,
    dyn_fn_traits: BTreeMap<(ClosureKind, Vec<CheckedTy>, CheckedTy), TraitId>,
    dyn_fn_vtables: BTreeMap<(TraitId, CheckedTy), VtableId>,
    dyn_fn_upcasts: BTreeMap<(ClosureKind, ClosureKind, Vec<CheckedTy>, CheckedTy), FnId>,
    current_closure_map: BTreeMap<RawClosureId, ClosureId>,
    fn_map: BTreeMap<(RawFnId, Vec<CheckedTy>, Option<CheckedTy>), FnId>,
    const_map: BTreeMap<crate::resolve::RawConstId, ConstId>,
    worklist: Vec<MonoWorkItem>,
    mono_depth: usize,
    struct_args: BTreeMap<StructId, Vec<CheckedTy>>,
    enum_args: BTreeMap<EnumId, Vec<CheckedTy>>,
    current_ret_ty: Option<CheckedTy>,
    current_fn_raw: Option<RawFnId>,
    reported_ty_vars: BTreeSet<(Option<RawFnId>, usize)>,
}

#[derive(Clone)]
struct SubstCtx {
    generics: Vec<CheckedTy>,
    self_ty: Option<CheckedTy>,
    opaque_mode: bool,
    allow_opaque_mono: bool,
}

impl<'a> Monomorphizer<'a> {
    fn init_traits(&mut self) {
        let count = self.inferred.raw.traits.len();
        for i in 0..count {
            let rtr = self.inferred.raw.traits[i].clone();
            let tid = TraitId(self.traits.len());
            self.trait_map.insert(rtr.id, tid);
            let dummy_subst = SubstCtx {
                generics: Vec::new(),
                self_ty: None,
                opaque_mode: true,
                allow_opaque_mono: false,
            };
            let methods = rtr
                .methods
                .iter()
                .map(|m| CheckedTraitMethodSig {
                    name: m.name.clone(),
                    receiver: to_method_recv(m.receiver),
                    params: m
                        .params
                        .iter()
                        .map(|(_, t)| self.lower_ty(t, &dummy_subst, m.span))
                        .collect(),
                    ret_ty: self.lower_ty(&m.ret_ty, &dummy_subst, m.span),
                })
                .collect();
            self.traits.push(CheckedTrait {
                id: tid,
                name: rtr.qual_name.clone(),
                methods,
                is_object_safe: rtr.is_object_safe,
                fn_trait_kind: None,
                span: rtr.span,
            });
        }
    }

    fn init_consts(&mut self) {
        let cids: Vec<_> = self.inferred.raw.consts.iter().map(|c| c.id).collect();
        let subst = SubstCtx {
            generics: Vec::new(),
            self_ty: None,
            opaque_mode: false,
            allow_opaque_mono: false,
        };
        for rcid in cids {
            let rc = self.inferred.raw.consts[rcid.0].clone();
            self.current_fn_raw = None;
            let cty = self.lower_ty(&rc.ty, &subst, rc.span);
            let val = if let Some(expr) = self.inferred.const_exprs.get(&rcid).cloned() {
                self.precheck_unresolved_lets_in_expr(&expr);
                let mut vmap = BTreeMap::new();
                self.lower_expr(&expr, &subst, &mut vmap)
            } else {
                CheckedExpr {
                    kind: CheckedExprKind::Lit(CheckedLit::Bool(false)),
                    ty: cty.clone(),
                    span: rc.span,
                }
            };
            let cid = ConstId(self.consts.len());
            self.const_map.insert(rcid, cid);
            self.consts.push(CheckedConst {
                id: cid,
                name: rc.qual_name,
                ty: cty,
                value: val,
                span: rc.span,
            });
        }
    }

    fn enqueue_non_generic_fns(&mut self) {
        let fids: Vec<_> = self.inferred.raw.fns.iter().map(|f| f.id).collect();
        let subst = SubstCtx {
            generics: Vec::new(),
            self_ty: None,
            opaque_mode: false,
            allow_opaque_mono: false,
        };
        for fid in fids {
            let (has_body, has_gp, owner_self_ty, span) = {
                let f = &self.inferred.raw.fns[fid.0];
                (
                    f.body.is_some(),
                    !f.generic_params.is_empty(),
                    f.owner_self_ty.clone(),
                    f.span,
                )
            };
            if !has_body || has_gp {
                continue;
            }
            if matches!(owner_self_ty, Some(InferTy::SelfTy)) {
                // Trait default template; instantiated per concrete impl
                continue;
            }
            let owner_self = owner_self_ty.map(|t| self.lower_ty(&t, &subst, span));
            let _ = self.get_or_enqueue_fn(fid, Vec::new(), owner_self);
        }
    }

    fn get_or_enqueue_fn(
        &mut self,
        raw_id: RawFnId,
        type_args: Vec<CheckedTy>,
        self_ty: Option<CheckedTy>,
    ) -> FnId {
        let key = (raw_id, type_args.clone(), self_ty.clone());
        if let Some(&id) = self.fn_map.get(&key) {
            return id;
        }
        let f = &self.inferred.raw.fns[raw_id.0];
        let out_id = FnId(self.functions.len());
        let name = if type_args.is_empty() {
            f.qual_name.clone()
        } else {
            format!("{}<{}>", f.qual_name, format_checked_tys(&type_args))
        };
        self.functions.push(CheckedFn {
            id: out_id,
            name,
            is_pub: f.is_pub,
            is_async: f.is_async,
            params: Vec::new(),
            ret_ty: CheckedTy::Unit,
            locals: Vec::new(),
            body: CheckedBlock {
                label: None,
                stmts: Vec::new(),
                tail_expr: None,
                ty: CheckedTy::Unit,
                span: f.span,
            },
            span: f.span,
        });
        self.fn_map.insert(key, out_id);
        self.worklist.push(MonoWorkItem::Fn {
            raw_id,
            type_args,
            out_id,
            self_ty,
        });
        out_id
    }

    fn drain_worklist(&mut self) {
        let mut processed = 0usize;
        while let Some(item) = self.worklist.pop() {
            processed += 1;
            if processed > 10_000 {
                self.diags.push(Diagnostic::new(
                    "T0105",
                    "monomorphization instantiation limit exceeded (possible infinite generic recursion)",
                    Span::dummy(),
                ));
                break;
            }
            match item {
                MonoWorkItem::Fn {
                    raw_id,
                    type_args,
                    out_id,
                    self_ty,
                } => {
                    let (owner_self_ty, f_span) = {
                        let f = &self.inferred.raw.fns[raw_id.0];
                        (f.owner_self_ty.clone(), f.span)
                    };
                    let effective_self = self_ty.or_else(|| {
                        owner_self_ty.as_ref().map(|t| {
                            let s = SubstCtx {
                                generics: type_args.clone(),
                                self_ty: None,
                                opaque_mode: false,
                                allow_opaque_mono: false,
                            };
                            self.lower_ty(t, &s, f_span)
                        })
                    });
                    let subst = SubstCtx {
                        generics: type_args,
                        self_ty: effective_self,
                        opaque_mode: false,
                        allow_opaque_mono: false,
                    };
                    let checked_fn = self.lower_fn_body(raw_id, out_id, &subst);
                    self.functions[out_id.0] = checked_fn;
                }
            }
        }
    }

    fn lower_uncalled_generic_templates(&mut self) -> Vec<CheckedFn> {
        let mut instantiated: BTreeSet<RawFnId> = BTreeSet::new();
        for (raw_id, _, _) in self.fn_map.keys() {
            instantiated.insert(*raw_id);
        }
        let mut out = Vec::new();
        let num_fns = self.inferred.raw.fns.len();
        for idx in 0..num_fns {
            let (fid, generics, owner_self_ty, f_span) = {
                let f = &self.inferred.raw.fns[idx];
                if f.body.is_none()
                    || f.generic_params.is_empty()
                    || instantiated.contains(&f.id)
                    || matches!(f.owner_self_ty, Some(InferTy::SelfTy))
                {
                    continue;
                }
                let generics: Vec<CheckedTy> = f
                    .generic_params
                    .iter()
                    .map(|g| {
                        let is_copy = g.bounds.iter().any(|b| {
                            matches!(
                                b.trait_target,
                                ResolvedTraitTarget::Builtin(crate::types::BuiltinTrait::Copy)
                            )
                        });
                        CheckedTy::OpaqueParam {
                            name: g.name.clone(),
                            is_copy,
                        }
                    })
                    .collect();
                (f.id, generics, f.owner_self_ty.clone(), f.span)
            };
            let subst = SubstCtx {
                generics: generics.clone(),
                self_ty: owner_self_ty.as_ref().map(|t| {
                    let s = SubstCtx {
                        generics: generics.clone(),
                        self_ty: None,
                        opaque_mode: true,
                        allow_opaque_mono: true,
                    };
                    self.lower_ty(t, &s, f_span)
                }),
                opaque_mode: true,
                allow_opaque_mono: true,
            };
            out.push(self.lower_fn_body(fid, FnId(0), &subst));
        }
        out
    }

    fn lower_fn_body(&mut self, raw_id: RawFnId, out_id: FnId, subst: &SubstCtx) -> CheckedFn {
        let prev_fn = self.current_fn_raw.replace(raw_id);
        let (qual_name, is_pub, is_async, f_span, keep_body) = {
            let f = &self.inferred.raw.fns[raw_id.0];
            (
                f.qual_name.clone(),
                f.is_pub,
                f.is_async,
                f.span,
                !f.generic_params.is_empty() || f.owner_self_ty.is_some(),
            )
        };
        let body_inf = self
            .inferred
            .fn_bodies
            .remove(&raw_id)
            .expect("function body should exist in InferredProgram");
        self.precheck_unresolved_lets_in_block(&body_inf.body);
        let mut var_map = BTreeMap::new();
        let mut next_var = 0usize;

        let mut params = Vec::with_capacity(body_inf.params.len());
        for (raw_vid, pname, pty, is_mut, ppat, pspan) in &body_inf.params {
            let vid = *var_map.entry(*raw_vid).or_insert_with(|| {
                let id = VarId(next_var);
                next_var += 1;
                id
            });
            let cty = self.lower_ty(pty, subst, *pspan);
            let cpat = self.lower_pat(ppat, subst, &mut var_map, &mut next_var);
            params.push(CheckedParam {
                var_id: vid,
                name: pname.clone(),
                ty: cty,
                is_mut: *is_mut,
                pat: cpat,
                span: *pspan,
            });
        }

        let mut locals = Vec::with_capacity(body_inf.locals.len());
        for l in &body_inf.locals {
            let vid = *var_map.entry(l.id).or_insert_with(|| {
                let id = VarId(next_var);
                next_var += 1;
                id
            });
            let cty = self.lower_ty(&l.ty, subst, l.span);
            locals.push(CheckedLocal {
                id: vid,
                name: l.name.clone(),
                ty: cty,
                is_mut: l.is_mut,
                span: l.span,
            });
        }

        let ret_ty = self.lower_ty(&body_inf.ret_ty, subst, f_span);
        let prev_ret = self.current_ret_ty.replace(ret_ty.clone());
        let prev_cl_map = std::mem::take(&mut self.current_closure_map);
        let body = self.lower_block(&body_inf.body, subst, &mut var_map, &mut next_var);
        for l in &mut locals {
            l.ty = remap_closure_ids_in_ty(&l.ty, &self.current_closure_map);
        }
        // Append any new VarIds created inside pattern bindings during lowering
        for (&raw_vid, &mapped_vid) in &var_map {
            if !locals.iter().any(|l| l.id == mapped_vid)
                && !params.iter().any(|p| p.var_id == mapped_vid)
                && let Some(orig) = body_inf.locals.iter().find(|l| l.id == raw_vid)
            {
                locals.push(CheckedLocal {
                    id: mapped_vid,
                    name: orig.name.clone(),
                    ty: self.lower_ty(&orig.ty, subst, orig.span),
                    is_mut: orig.is_mut,
                    span: orig.span,
                });
            }
        }
        self.current_closure_map = prev_cl_map;
        self.current_ret_ty = prev_ret;

        if keep_body {
            self.inferred.fn_bodies.insert(raw_id, body_inf);
        }
        self.current_fn_raw = prev_fn;

        let name = if subst.generics.is_empty() {
            qual_name
        } else {
            format!("{}<{}>", qual_name, format_checked_tys(&subst.generics))
        };

        CheckedFn {
            id: out_id,
            name,
            is_pub,
            is_async,
            params,
            ret_ty,
            locals,
            body,
            span: f_span,
        }
    }

    fn mono_struct(&mut self, sid: RawStructId, args: Vec<CheckedTy>, span: Span) -> StructId {
        let key = (sid, args.clone());
        if let Some(&id) = self.struct_map.get(&key) {
            return id;
        }
        let sdef = self.inferred.raw.structs[sid.0].clone();
        let id = StructId(self.structs.len());
        let name = if args.is_empty() {
            sdef.qual_name.clone()
        } else {
            format!("{}<{}>", sdef.qual_name, format_checked_tys(&args))
        };
        // Insert placeholder first for recursive structs (e.g. `Box<Node>`)
        self.structs.push(CheckedStruct {
            id,
            name: name.clone(),
            kind: CheckedStructKind::Unit,
            derives: sdef.derives.clone(),
            is_copy: false,
            display_fn: None,
            debug_fn: None,
            error_source_fn: None,
            iter_next_fn: None,
            iter_next_back_fn: None,
            iter_len_fn: None,
            span: sdef.span,
        });
        self.struct_map.insert(key, id);
        self.struct_args.insert(id, args.clone());

        if self.mono_depth < MAX_MONO_DEPTH {
            self.mono_depth += 1;
            let has_opaque = args.iter().any(checked_ty_contains_opaque);
            let subst = SubstCtx {
                generics: args.clone(),
                self_ty: Some(CheckedTy::Struct(id)),
                opaque_mode: has_opaque,
                allow_opaque_mono: has_opaque,
            };
            let kind = match &sdef.kind {
                RawStructKind::Named(fields) => CheckedStructKind::Named(
                    fields
                        .iter()
                        .map(|f| CheckedField {
                            name: f.name.clone(),
                            ty: self.lower_ty(&f.ty, &subst, f.span),
                            is_pub: f.is_pub,
                            span: f.span,
                        })
                        .collect(),
                ),
                RawStructKind::Tuple(elems) => CheckedStructKind::Tuple(
                    elems
                        .iter()
                        .map(|t| self.lower_ty(t, &subst, span))
                        .collect(),
                ),
                RawStructKind::Unit => CheckedStructKind::Unit,
            };
            let is_copy = sdef.derives.contains(&DeriveKind::Copy)
                && match &kind {
                    CheckedStructKind::Named(fields) => fields
                        .iter()
                        .all(|f| is_checked_ty_copy(&f.ty, &self.structs, &self.enums)),
                    CheckedStructKind::Tuple(elems) => elems
                        .iter()
                        .all(|t| is_checked_ty_copy(t, &self.structs, &self.enums)),
                    CheckedStructKind::Unit => true,
                };
            self.structs[id.0] = CheckedStruct {
                id,
                name,
                kind,
                derives: sdef.derives,
                is_copy,
                display_fn: None,
                debug_fn: None,
                error_source_fn: None,
                iter_next_fn: None,
                iter_next_back_fn: None,
                iter_len_fn: None,
                span: sdef.span,
            };
            let concrete_ty = CheckedTy::Struct(id);
            if !has_opaque {
                let display_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Display, "fmt");
                let debug_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Debug, "fmt");
                let error_source_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Error, "source");
                let iter_next_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Iterator, "next");
                let iter_next_back_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::DoubleEndedIterator, "next_back");
                let iter_len_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::ExactSizeIterator, "len");
                self.structs[id.0].display_fn = display_fn;
                self.structs[id.0].debug_fn = debug_fn;
                self.structs[id.0].error_source_fn = error_source_fn;
                self.structs[id.0].iter_next_fn = iter_next_fn;
                self.structs[id.0].iter_next_back_fn = iter_next_back_fn;
                self.structs[id.0].iter_len_fn = iter_len_fn;
            }
            self.mono_depth -= 1;
        }
        id
    }

    fn mono_enum(&mut self, eid: RawEnumId, args: Vec<CheckedTy>, span: Span) -> EnumId {
        let key = (eid, args.clone());
        if let Some(&id) = self.enum_map.get(&key) {
            return id;
        }
        let edef = self.inferred.raw.enums[eid.0].clone();
        let id = EnumId(self.enums.len());
        let name = if args.is_empty() {
            edef.qual_name.clone()
        } else {
            format!("{}<{}>", edef.qual_name, format_checked_tys(&args))
        };
        self.enums.push(CheckedEnum {
            id,
            name: name.clone(),
            variants: Vec::new(),
            derives: edef.derives.clone(),
            is_copy: false,
            display_fn: None,
            debug_fn: None,
            error_source_fn: None,
            iter_next_fn: None,
            iter_next_back_fn: None,
            iter_len_fn: None,
            span: edef.span,
        });
        self.enum_map.insert(key, id);
        self.enum_args.insert(id, args.clone());

        if self.mono_depth < MAX_MONO_DEPTH {
            self.mono_depth += 1;
            let has_opaque = args.iter().any(checked_ty_contains_opaque);
            let subst = SubstCtx {
                generics: args.clone(),
                self_ty: Some(CheckedTy::Enum(id)),
                opaque_mode: has_opaque,
                allow_opaque_mono: has_opaque,
            };
            let variants: Vec<CheckedVariant> = edef
                .variants
                .iter()
                .map(|v| {
                    let kind = match &v.kind {
                        RawStructKind::Named(fields) => CheckedStructKind::Named(
                            fields
                                .iter()
                                .map(|f| CheckedField {
                                    name: f.name.clone(),
                                    ty: self.lower_ty(&f.ty, &subst, f.span),
                                    is_pub: f.is_pub,
                                    span: f.span,
                                })
                                .collect(),
                        ),
                        RawStructKind::Tuple(elems) => CheckedStructKind::Tuple(
                            elems
                                .iter()
                                .map(|t| self.lower_ty(t, &subst, span))
                                .collect(),
                        ),
                        RawStructKind::Unit => CheckedStructKind::Unit,
                    };
                    CheckedVariant {
                        name: v.name.clone(),
                        kind,
                        discriminant: v.discriminant,
                        span: v.span,
                    }
                })
                .collect();
            let is_copy = edef.derives.contains(&DeriveKind::Copy)
                && variants.iter().all(|v| match &v.kind {
                    CheckedStructKind::Named(fields) => fields
                        .iter()
                        .all(|f| is_checked_ty_copy(&f.ty, &self.structs, &self.enums)),
                    CheckedStructKind::Tuple(elems) => elems
                        .iter()
                        .all(|t| is_checked_ty_copy(t, &self.structs, &self.enums)),
                    CheckedStructKind::Unit => true,
                });
            self.enums[id.0] = CheckedEnum {
                id,
                name,
                variants,
                derives: edef.derives,
                is_copy,
                display_fn: None,
                debug_fn: None,
                error_source_fn: None,
                iter_next_fn: None,
                iter_next_back_fn: None,
                iter_len_fn: None,
                span: edef.span,
            };
            let concrete_ty = CheckedTy::Enum(id);
            if !has_opaque {
                let display_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Display, "fmt");
                let debug_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Debug, "fmt");
                let error_source_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Error, "source");
                let iter_next_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::Iterator, "next");
                let iter_next_back_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::DoubleEndedIterator, "next_back");
                let iter_len_fn = self.find_builtin_trait_hook(&concrete_ty, &args, BuiltinTrait::ExactSizeIterator, "len");
                self.enums[id.0].display_fn = display_fn;
                self.enums[id.0].debug_fn = debug_fn;
                self.enums[id.0].error_source_fn = error_source_fn;
                self.enums[id.0].iter_next_fn = iter_next_fn;
                self.enums[id.0].iter_next_back_fn = iter_next_back_fn;
                self.enums[id.0].iter_len_fn = iter_len_fn;
            }
            self.mono_depth -= 1;
        }
        id
    }

    fn find_builtin_trait_hook(
        &mut self,
        concrete_ty: &CheckedTy,
        owner_args: &[CheckedTy],
        bt: BuiltinTrait,
        method: &str,
    ) -> Option<FnId> {
        let fid = self.inferred.raw.trait_impls.iter().find_map(|imp| {
            if imp.trait_target == ResolvedTraitTarget::Builtin(bt)
                && self.checked_matches_raw(concrete_ty, &imp.self_ty)
            {
                imp.methods.get(method).copied()
            } else {
                None
            }
        })?;
        Some(self.get_or_enqueue_fn(fid, owner_args.to_vec(), Some(concrete_ty.clone())))
    }

    fn resolve_from_impl(
        &mut self,
        src_ty: &CheckedTy,
        target_ty: &CheckedTy,
        span: Span,
    ) -> Option<FnId> {
        let fallback_args = self.owner_args_for_checked(target_ty);
        let mut matched = None;
        for idx in 0..self.inferred.raw.trait_impls.len() {
            let imp = &self.inferred.raw.trait_impls[idx];
            if imp.trait_target != ResolvedTraitTarget::Builtin(BuiltinTrait::From) {
                continue;
            }
            let mut bindings = BTreeMap::new();
            if !self.match_checked_to_raw_impl(target_ty, &imp.self_ty, &mut bindings) {
                continue;
            }
            let Some(&fid) = imp.methods.get("from") else {
                continue;
            };
            let Some(arg0) = imp.trait_args.first().cloned() else {
                continue;
            };
            let _ = self.match_checked_to_raw_impl(src_ty, &arg0, &mut bindings);
            let gp_len = imp.generic_params.len();
            let imp_args: Vec<CheckedTy> = (0..gp_len)
                .map(|i| {
                    bindings
                        .get(&i)
                        .cloned()
                        .or_else(|| fallback_args.get(i).cloned())
                        .unwrap_or(CheckedTy::Unit)
                })
                .collect();
            let tmp_subst = SubstCtx {
                generics: imp_args.clone(),
                self_ty: Some(target_ty.clone()),
                opaque_mode: false,
                allow_opaque_mono: false,
            };
            if self.lower_ty(&arg0, &tmp_subst, span) == *src_ty {
                matched = Some((fid, imp_args));
                break;
            }
        }
        matched.map(|(fid, imp_args)| self.get_or_enqueue_fn(fid, imp_args, Some(target_ty.clone())))
    }

    fn owner_args_for_checked(&self, ty: &CheckedTy) -> Vec<CheckedTy> {
        match ty {
            CheckedTy::Struct(sid) => self.struct_args.get(sid).cloned().unwrap_or_default(),
            CheckedTy::Enum(eid) => self.enum_args.get(eid).cloned().unwrap_or_default(),
            CheckedTy::Ref { inner, .. } => self.owner_args_for_checked(inner),
            _ => Vec::new(),
        }
    }

    fn get_or_enqueue_vtable(&mut self, rtid: RawTraitId, concrete_ty: CheckedTy) -> VtableId {
        let key = (rtid, concrete_ty.clone());
        if let Some(&id) = self.vtable_map.get(&key) {
            return id;
        }
        let tid = self.trait_map[&rtid];
        let vid = VtableId(self.vtables.len());
        self.vtable_map.insert(key, vid);

        let rtrait = self.inferred.raw.traits[rtid.0].clone();
        let mut method_fn_ids = Vec::new();
        let mut matched_bindings = BTreeMap::new();
        let matching_impl = self
            .inferred
            .raw
            .trait_impls
            .iter()
            .find(|imp| {
                if imp.trait_target != ResolvedTraitTarget::User(rtid) {
                    return false;
                }
                let mut candidate = BTreeMap::new();
                if self.match_checked_to_raw_impl(&concrete_ty, &imp.self_ty, &mut candidate) {
                    matched_bindings = candidate;
                    true
                } else {
                    false
                }
            })
            .cloned();

        if let Some(imp) = matching_impl {
            let fallback_args = self.owner_args_for_checked(&concrete_ty);
            let owner_args: Vec<CheckedTy> = if imp.generic_params.is_empty() {
                Vec::new()
            } else {
                (0..imp.generic_params.len())
                    .map(|idx| {
                        matched_bindings
                            .get(&idx)
                            .cloned()
                            .or_else(|| fallback_args.get(idx).cloned())
                            .unwrap_or(CheckedTy::Unit)
                    })
                    .collect()
            };
            for m in &rtrait.methods {
                if let Some(&fid) = imp.methods.get(&m.name) {
                    let fn_id =
                        self.get_or_enqueue_fn(fid, owner_args.clone(), Some(concrete_ty.clone()));
                    method_fn_ids.push(fn_id);
                } else {
                    self.diags.push(Diagnostic::new(
                        "T0107",
                        format!(
                            "not all trait items implemented, missing: `{}` in `impl {}`",
                            m.name, rtrait.name
                        ),
                        imp.span,
                    ));
                    method_fn_ids.push(FnId(0));
                }
            }
        }

        self.vtables.push(CheckedVtable {
            id: vid,
            trait_id: tid,
            concrete_ty,
            methods: method_fn_ids,
        });
        vid
    }

    fn get_or_create_dyn_fn_trait(
        &mut self,
        kind: ClosureKind,
        params: Vec<CheckedTy>,
        ret_ty: CheckedTy,
        span: Span,
    ) -> TraitId {
        let key = (kind, params.clone(), ret_ty.clone());
        if let Some(&tid) = self.dyn_fn_traits.get(&key) {
            return tid;
        }
        let tid = TraitId(self.traits.len());
        let (mname, receiver) = match kind {
            ClosureKind::Fn => ("call", MethodReceiverKind::Ref),
            ClosureKind::FnMut => ("call_mut", MethodReceiverKind::RefMut),
            ClosureKind::FnOnce => ("call_once", MethodReceiverKind::Value),
        };
        let name = format!(
            "{}({}) -> {:?}",
            kind.trait_name(),
            format_checked_tys(&params),
            ret_ty
        );
        self.traits.push(CheckedTrait {
            id: tid,
            name,
            methods: vec![CheckedTraitMethodSig {
                name: mname.to_string(),
                receiver,
                params,
                ret_ty,
            }],
            is_object_safe: true,
            fn_trait_kind: Some(kind),
            span,
        });
        self.dyn_fn_traits.insert(key, tid);
        tid
    }

    fn get_or_create_dyn_fn_vtable(
        &mut self,
        kind: ClosureKind,
        params: Vec<CheckedTy>,
        ret_ty: CheckedTy,
        concrete_ty: CheckedTy,
        span: Span,
    ) -> VtableId {
        let tid = self.get_or_create_dyn_fn_trait(kind, params.clone(), ret_ty.clone(), span);
        let key = (tid, concrete_ty.clone());
        if let Some(&vid) = self.dyn_fn_vtables.get(&key) {
            return vid;
        }
        let fn_id = FnId(self.functions.len());
        let self_param_ty = match kind {
            ClosureKind::Fn => CheckedTy::Ref {
                is_mut: false,
                inner: Box::new(concrete_ty.clone()),
            },
            ClosureKind::FnMut => CheckedTy::Ref {
                is_mut: true,
                inner: Box::new(concrete_ty.clone()),
            },
            ClosureKind::FnOnce => concrete_ty.clone(),
        };
        let mut fn_params = Vec::with_capacity(params.len() + 1);
        fn_params.push(CheckedParam {
            var_id: VarId(0),
            name: "__self_fn".to_string(),
            ty: self_param_ty.clone(),
            is_mut: false,
            pat: CheckedPat {
                kind: CheckedPatKind::Binding {
                    var_id: VarId(0),
                    name: "__self_fn".to_string(),
                    by_ref: None,
                    is_mut: false,
                    subpat: None,
                },
                ty: self_param_ty.clone(),
                span,
            },
            span,
        });
        let mut call_args = Vec::with_capacity(params.len());
        for (i, pty) in params.iter().enumerate() {
            let vid_p = VarId(1 + i);
            let pname = format!("_a{i}");
            fn_params.push(CheckedParam {
                var_id: vid_p,
                name: pname.clone(),
                ty: pty.clone(),
                is_mut: false,
                pat: CheckedPat {
                    kind: CheckedPatKind::Binding {
                        var_id: vid_p,
                        name: pname,
                        by_ref: None,
                        is_mut: false,
                        subpat: None,
                    },
                    ty: pty.clone(),
                    span,
                },
                span,
            });
            call_args.push(CheckedExpr {
                kind: CheckedExprKind::Var(vid_p),
                ty: pty.clone(),
                span,
            });
        }
        let raw_self = CheckedExpr {
            kind: CheckedExprKind::Var(VarId(0)),
            ty: self_param_ty,
            span,
        };
        let callee_expr = match kind {
            ClosureKind::Fn | ClosureKind::FnMut => CheckedExpr {
                kind: CheckedExprKind::AutoDeref(Box::new(raw_self)),
                ty: concrete_ty.clone(),
                span,
            },
            ClosureKind::FnOnce => raw_self,
        };
        let body_expr = CheckedExpr {
            kind: CheckedExprKind::CallClosure {
                callee: Box::new(callee_expr),
                args: call_args,
                kind,
            },
            ty: ret_ty.clone(),
            span,
        };
        self.functions.push(CheckedFn {
            id: fn_id,
            name: format!("__dyn_fn_trampoline_{}", fn_id.0),
            is_pub: false,
            is_async: false,
            params: fn_params,
            ret_ty: ret_ty.clone(),
            locals: Vec::new(),
            body: CheckedBlock {
                label: None,
                stmts: Vec::new(),
                tail_expr: Some(Box::new(body_expr)),
                ty: ret_ty,
                span,
            },
            span,
        });
        let vid = VtableId(self.vtables.len());
        self.vtables.push(CheckedVtable {
            id: vid,
            trait_id: tid,
            concrete_ty,
            methods: vec![fn_id],
        });
        self.dyn_fn_vtables.insert(key, vid);
        vid
    }

    fn get_or_create_dyn_fn_upcast(
        &mut self,
        from_kind: ClosureKind,
        to_kind: ClosureKind,
        params: Vec<CheckedTy>,
        ret_ty: CheckedTy,
        span: Span,
    ) -> FnId {
        let key = (from_kind, to_kind, params.clone(), ret_ty.clone());
        if let Some(&fid) = self.dyn_fn_upcasts.get(&key) {
            return fid;
        }
        let src_tid = self.get_or_create_dyn_fn_trait(from_kind, params.clone(), ret_ty.clone(), span);
        let dst_tid = self.get_or_create_dyn_fn_trait(to_kind, params.clone(), ret_ty.clone(), span);
        let src_box_ty = CheckedTy::Box(Box::new(CheckedTy::DynTrait(src_tid)));
        let dst_box_ty = CheckedTy::Box(Box::new(CheckedTy::DynTrait(dst_tid)));

        let cid = ClosureId(self.closures.len());
        let mut cl_params = Vec::with_capacity(params.len());
        let mut call_args = Vec::with_capacity(params.len());
        for (i, pty) in params.iter().enumerate() {
            let vid_p = VarId(1 + i);
            let pname = format!("_a{i}");
            cl_params.push(CheckedParam {
                var_id: vid_p,
                name: pname.clone(),
                ty: pty.clone(),
                is_mut: false,
                pat: CheckedPat {
                    kind: CheckedPatKind::Binding {
                        var_id: vid_p,
                        name: pname,
                        by_ref: None,
                        is_mut: false,
                        subpat: None,
                    },
                    ty: pty.clone(),
                    span,
                },
                span,
            });
            call_args.push(CheckedExpr {
                kind: CheckedExprKind::Var(vid_p),
                ty: pty.clone(),
                span,
            });
        }

        let from_is_mut = from_kind == ClosureKind::FnMut;
        let from_recv_kind = if from_is_mut {
            MethodReceiverKind::RefMut
        } else {
            MethodReceiverKind::Ref
        };
        let recv_expr = CheckedExpr {
            kind: CheckedExprKind::AutoRef {
                is_mut: from_is_mut,
                expr: Box::new(CheckedExpr {
                    kind: CheckedExprKind::AutoDeref(Box::new(CheckedExpr {
                        kind: CheckedExprKind::Var(VarId(0)),
                        ty: src_box_ty.clone(),
                        span,
                    })),
                    ty: CheckedTy::DynTrait(src_tid),
                    span,
                }),
            },
            ty: CheckedTy::Ref {
                is_mut: from_is_mut,
                inner: Box::new(CheckedTy::DynTrait(src_tid)),
            },
            span,
        };
        let cl_body = CheckedExpr {
            kind: CheckedExprKind::CallMethod {
                receiver: Box::new(recv_expr),
                receiver_kind: from_recv_kind,
                target: MethodTarget::TraitDyn {
                    trait_id: src_tid,
                    method_idx: 0,
                },
                args: call_args,
            },
            ty: ret_ty.clone(),
            span,
        };
        self.closures.push(CheckedClosure {
            id: cid,
            kind: from_kind,
            is_move: true,
            is_async: false,
            captures: vec![CheckedCapture {
                outer_var: VarId(0),
                inner_var: VarId(0),
                name: "__inner_fn".to_string(),
                ty: src_box_ty.clone(),
                mode: CaptureMode::ByValue,
                span,
            }],
            params: cl_params,
            ret_ty: ret_ty.clone(),
            locals: Vec::new(),
            body: cl_body,
            span,
        });

        let closure_ty = CheckedTy::Closure {
            id: cid,
            params: params.clone(),
            ret: Box::new(ret_ty.clone()),
        };
        let dst_vid = self.get_or_create_dyn_fn_vtable(to_kind, params, ret_ty, closure_ty.clone(), span);

        let fn_id = FnId(self.functions.len());
        let cl_expr = CheckedExpr {
            kind: CheckedExprKind::Closure(cid),
            ty: closure_ty.clone(),
            span,
        };
        let boxed_cl = CheckedExpr {
            kind: CheckedExprKind::CallBuiltin {
                path: "Box::new".to_string(),
                args: vec![cl_expr],
                type_args: vec![closure_ty.clone()],
            },
            ty: CheckedTy::Box(Box::new(closure_ty)),
            span,
        };
        let upcast_expr = CheckedExpr {
            kind: CheckedExprKind::Unsize {
                expr: Box::new(boxed_cl),
                kind: UnsizeKind::BoxToDyn { vtable_id: dst_vid },
            },
            ty: dst_box_ty.clone(),
            span,
        };
        self.functions.push(CheckedFn {
            id: fn_id,
            name: format!("__dyn_fn_upcast_{}", fn_id.0),
            is_pub: false,
            is_async: false,
            params: vec![CheckedParam {
                var_id: VarId(0),
                name: "__inner_fn".to_string(),
                ty: src_box_ty,
                is_mut: from_is_mut,
                pat: CheckedPat {
                    kind: CheckedPatKind::Binding {
                        var_id: VarId(0),
                        name: "__inner_fn".to_string(),
                        by_ref: None,
                        is_mut: from_is_mut,
                        subpat: None,
                    },
                    ty: CheckedTy::Box(Box::new(CheckedTy::DynTrait(src_tid))),
                    span,
                },
                span,
            }],
            ret_ty: dst_box_ty.clone(),
            locals: Vec::new(),
            body: CheckedBlock {
                label: None,
                stmts: Vec::new(),
                tail_expr: Some(Box::new(upcast_expr)),
                ty: dst_box_ty,
                span,
            },
            span,
        });
        self.dyn_fn_upcasts.insert(key, fn_id);
        fn_id
    }

    fn checked_matches_raw(&self, concrete: &CheckedTy, raw: &InferTy) -> bool {
        let mut bindings = BTreeMap::new();
        self.match_checked_to_raw_impl(concrete, raw, &mut bindings)
    }

    fn match_checked_to_raw_impl(
        &self,
        concrete: &CheckedTy,
        raw: &InferTy,
        bindings: &mut BTreeMap<usize, CheckedTy>,
    ) -> bool {
        match (concrete, raw) {
            (c, InferTy::GenericParam { index, .. }) => {
                if let Some(existing) = bindings.get(index) {
                    existing == c
                } else {
                    bindings.insert(*index, c.clone());
                    true
                }
            }
            (CheckedTy::Struct(sid), InferTy::Struct { id: rsid, args: rargs }) => {
                let Some(cargs) = self.struct_map.iter().find_map(|((k_sid, cargs), v_id)| {
                    if k_sid == rsid && v_id == sid {
                        Some(cargs)
                    } else {
                        None
                    }
                }) else {
                    return false;
                };
                if rargs.is_empty() {
                    cargs.is_empty()
                } else {
                    cargs.len() == rargs.len()
                        && cargs
                            .iter()
                            .zip(rargs.iter())
                            .all(|(ca, ra)| self.match_checked_to_raw_impl(ca, ra, bindings))
                }
            }
            (CheckedTy::Enum(eid), InferTy::Enum { id: reid, args: rargs }) => {
                let Some(cargs) = self.enum_map.iter().find_map(|((k_eid, cargs), v_id)| {
                    if k_eid == reid && v_id == eid {
                        Some(cargs)
                    } else {
                        None
                    }
                }) else {
                    return false;
                };
                if rargs.is_empty() {
                    cargs.is_empty()
                } else {
                    cargs.len() == rargs.len()
                        && cargs
                            .iter()
                            .zip(rargs.iter())
                            .all(|(ca, ra)| self.match_checked_to_raw_impl(ca, ra, bindings))
                }
            }
            (
                CheckedTy::Ref { is_mut: ma, inner: ia },
                InferTy::Ref { is_mut: mb, inner: ib },
            ) => ma == mb && self.match_checked_to_raw_impl(ia, ib, bindings),
            (CheckedTy::Slice(ca), InferTy::Slice(ra))
            | (CheckedTy::Vec(ca), InferTy::Vec(ra))
            | (CheckedTy::Option(ca), InferTy::Option(ra))
            | (CheckedTy::Box(ca), InferTy::Box(ra))
            | (CheckedTy::BTreeSet(ca), InferTy::BTreeSet(ra))
            | (CheckedTy::HashSet(ca), InferTy::HashSet(ra))
            | (CheckedTy::Rc(ca), InferTy::Rc(ra))
            | (CheckedTy::Weak(ca), InferTy::Weak(ra))
            | (CheckedTy::RefCell(ca), InferTy::RefCell(ra))
            | (CheckedTy::Cell(ca), InferTy::Cell(ra))
            | (CheckedTy::Range(ca), InferTy::Range(ra))
            | (CheckedTy::RangeInclusive(ca), InferTy::RangeInclusive(ra)) => {
                self.match_checked_to_raw_impl(ca, ra, bindings)
            }
            (
                CheckedTy::Array { elem: ca, len: cl },
                InferTy::Array { elem: ra, len: rl },
            ) => cl == rl && self.match_checked_to_raw_impl(ca, ra, bindings),
            (
                CheckedTy::Result { ok: co, err: ce },
                InferTy::Result { ok: ro, err: re },
            ) => {
                self.match_checked_to_raw_impl(co, ro, bindings)
                    && self.match_checked_to_raw_impl(ce, re, bindings)
            }
            (
                CheckedTy::BTreeMap { key: ck, val: cv },
                InferTy::BTreeMap { key: rk, val: rv },
            )
            | (
                CheckedTy::HashMap { key: ck, val: cv },
                InferTy::HashMap { key: rk, val: rv },
            ) => {
                self.match_checked_to_raw_impl(ck, rk, bindings)
                    && self.match_checked_to_raw_impl(cv, rv, bindings)
            }
            (CheckedTy::Tuple(ca), InferTy::Tuple(ra)) => {
                ca.len() == ra.len()
                    && ca
                        .iter()
                        .zip(ra.iter())
                        .all(|(c, r)| self.match_checked_to_raw_impl(c, r, bindings))
            }
            (CheckedTy::TineError, InferTy::TineError) => true,
            (CheckedTy::Bool, InferTy::Bool)
            | (CheckedTy::Char, InferTy::Char)
            | (CheckedTy::I8, InferTy::I8)
            | (CheckedTy::I16, InferTy::I16)
            | (CheckedTy::I32, InferTy::I32)
            | (CheckedTy::I64, InferTy::I64)
            | (CheckedTy::I128, InferTy::I128)
            | (CheckedTy::Isize, InferTy::Isize)
            | (CheckedTy::U8, InferTy::U8)
            | (CheckedTy::U16, InferTy::U16)
            | (CheckedTy::U32, InferTy::U32)
            | (CheckedTy::U64, InferTy::U64)
            | (CheckedTy::U128, InferTy::U128)
            | (CheckedTy::Usize, InferTy::Usize)
            | (CheckedTy::F32, InferTy::F32)
            | (CheckedTy::F64, InferTy::F64)
            | (CheckedTy::Unit, InferTy::Unit)
            | (CheckedTy::Str, InferTy::Str)
            | (CheckedTy::String, InferTy::String) => true,
            _ => false,
        }
    }

    fn lower_ty(&mut self, ty: &InferTy, subst: &SubstCtx, span: Span) -> CheckedTy {
        let resolved = self.inferred.tcx.resolve_deep(ty);
        match resolved {
            InferTy::GenericParam { index, name } => {
                if let Some(t) = subst.generics.get(index) {
                    t.clone()
                } else {
                    CheckedTy::OpaqueParam {
                        name,
                        is_copy: false,
                    }
                }
            }
            InferTy::SelfTy => subst.self_ty.clone().unwrap_or(CheckedTy::Unit),
            InferTy::Bool => CheckedTy::Bool,
            InferTy::Char => CheckedTy::Char,
            InferTy::I8 => CheckedTy::I8,
            InferTy::I16 => CheckedTy::I16,
            InferTy::I32 | InferTy::IntVar(_) => CheckedTy::I32,
            InferTy::I64 => CheckedTy::I64,
            InferTy::I128 => CheckedTy::I128,
            InferTy::Isize => CheckedTy::Isize,
            InferTy::U8 => CheckedTy::U8,
            InferTy::U16 => CheckedTy::U16,
            InferTy::U32 => CheckedTy::U32,
            InferTy::U64 => CheckedTy::U64,
            InferTy::U128 => CheckedTy::U128,
            InferTy::Usize => CheckedTy::Usize,
            InferTy::F32 => CheckedTy::F32,
            InferTy::F64 | InferTy::FloatVar(_) => CheckedTy::F64,
            InferTy::Unit | InferTy::Error => CheckedTy::Unit,
            InferTy::TyVar(id) => {
                if self.reported_ty_vars.insert((self.current_fn_raw, id)) {
                    self.diags.push(Diagnostic::new(
                        "T0105",
                        "type annotations needed",
                        span,
                    ));
                }
                CheckedTy::Unit
            }
            InferTy::Never => CheckedTy::Never,
            InferTy::Str => CheckedTy::Str,
            InferTy::String => CheckedTy::String,
            InferTy::Slice(t) => CheckedTy::Slice(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::Array { elem, len } => CheckedTy::Array {
                elem: Box::new(self.lower_ty(&elem, subst, span)),
                len,
            },
            InferTy::Ref { is_mut, inner } => CheckedTy::Ref {
                is_mut,
                inner: Box::new(self.lower_ty(&inner, subst, span)),
            },
            InferTy::Tuple(elems) => CheckedTy::Tuple(
                elems
                    .iter()
                    .map(|e| self.lower_ty(e, subst, span))
                    .collect(),
            ),
            InferTy::Vec(t) => CheckedTy::Vec(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::Option(t) => CheckedTy::Option(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::Result { ok, err } => CheckedTy::Result {
                ok: Box::new(self.lower_ty(&ok, subst, span)),
                err: Box::new(self.lower_ty(&err, subst, span)),
            },
            InferTy::Box(t) => CheckedTy::Box(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::Rc(t) => CheckedTy::Rc(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::Weak(t) => CheckedTy::Weak(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::RefCell(t) => CheckedTy::RefCell(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::Cell(t) => CheckedTy::Cell(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::RefGuard { mut_borrow, inner } => CheckedTy::RefGuard {
                mut_borrow,
                inner: Box::new(self.lower_ty(&inner, subst, span)),
            },
            InferTy::BorrowError => CheckedTy::BorrowError,
            InferTy::BorrowMutError => CheckedTy::BorrowMutError,
            InferTy::BTreeMap { key, val } => CheckedTy::BTreeMap {
                key: Box::new(self.lower_ty(&key, subst, span)),
                val: Box::new(self.lower_ty(&val, subst, span)),
            },
            InferTy::BTreeSet(t) => CheckedTy::BTreeSet(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::HashMap { key, val } => CheckedTy::HashMap {
                key: Box::new(self.lower_ty(&key, subst, span)),
                val: Box::new(self.lower_ty(&val, subst, span)),
            },
            InferTy::HashSet(t) => CheckedTy::HashSet(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::MapEntry { key, val, is_btree } => CheckedTy::MapEntry {
                key: Box::new(self.lower_ty(&key, subst, span)),
                val: Box::new(self.lower_ty(&val, subst, span)),
                is_btree,
            },
            InferTy::Range(t) => CheckedTy::Range(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::RangeInclusive(t) => {
                CheckedTy::RangeInclusive(Box::new(self.lower_ty(&t, subst, span)))
            }
            InferTy::Ordering => CheckedTy::Ordering,
            InferTy::Cap(c) => CheckedTy::Cap(c),
            InferTy::TineError => CheckedTy::TineError,
            InferTy::JsonValue => CheckedTy::JsonValue,
            InferTy::Regex => CheckedTy::Regex,
            InferTy::RegexMatch => CheckedTy::RegexMatch,
            InferTy::Captures => CheckedTy::Captures,
            InferTy::DiffLine => CheckedTy::DiffLine,
            InferTy::DiffTag => CheckedTy::DiffTag,
            InferTy::FmtFormatter => CheckedTy::FmtFormatter,
            InferTy::FmtError => CheckedTy::FmtError,
            InferTy::FmtAlignment => CheckedTy::FmtAlignment,
            InferTy::FmtDebugStruct => CheckedTy::FmtDebugStruct,
            InferTy::FmtDebugTuple => CheckedTy::FmtDebugTuple,
            InferTy::FmtDebugList => CheckedTy::FmtDebugList,
            InferTy::FmtDebugSet => CheckedTy::FmtDebugSet,
            InferTy::FmtDebugMap => CheckedTy::FmtDebugMap,
            InferTy::DynError => CheckedTy::DynError,
            InferTy::Struct { id, args } => {
                let cargs: Vec<CheckedTy> = args
                    .iter()
                    .map(|a| self.lower_ty(a, subst, span))
                    .collect();
                if subst.opaque_mode
                    && !subst.allow_opaque_mono
                    && cargs.iter().any(checked_ty_contains_opaque)
                {
                    let sdef = &self.inferred.raw.structs[id.0];
                    CheckedTy::OpaqueParam {
                        name: format!("{}<{}>", sdef.qual_name, format_checked_tys(&cargs)),
                        is_copy: false,
                    }
                } else {
                    CheckedTy::Struct(self.mono_struct(id, cargs, span))
                }
            }
            InferTy::Enum { id, args } => {
                let cargs: Vec<CheckedTy> = args
                    .iter()
                    .map(|a| self.lower_ty(a, subst, span))
                    .collect();
                if subst.opaque_mode
                    && !subst.allow_opaque_mono
                    && cargs.iter().any(checked_ty_contains_opaque)
                {
                    let edef = &self.inferred.raw.enums[id.0];
                    CheckedTy::OpaqueParam {
                        name: format!("{}<{}>", edef.qual_name, format_checked_tys(&cargs)),
                        is_copy: false,
                    }
                } else {
                    CheckedTy::Enum(self.mono_enum(id, cargs, span))
                }
            }
            InferTy::DynTrait { id, .. } => CheckedTy::DynTrait(self.trait_map[&id]),
            InferTy::DynFn { kind, params, ret } | InferTy::ImplFn { kind, params, ret } => {
                let cparams: Vec<CheckedTy> = params
                    .iter()
                    .map(|p| self.lower_ty(p, subst, span))
                    .collect();
                let cret = self.lower_ty(&ret, subst, span);
                let tid = self.get_or_create_dyn_fn_trait(kind, cparams, cret, span);
                CheckedTy::DynTrait(tid)
            }
            InferTy::FnDef { params, ret, .. }
            | InferTy::BuiltinFnDef { params, ret, .. }
            | InferTy::FnPtr { params, ret } => CheckedTy::FnPtr {
                params: params
                    .iter()
                    .map(|p| self.lower_ty(p, subst, span))
                    .collect(),
                ret: Box::new(self.lower_ty(&ret, subst, span)),
            },
            InferTy::Closure { id, params, ret, .. } => CheckedTy::Closure {
                id: self
                    .current_closure_map
                    .get(&id)
                    .copied()
                    .unwrap_or(ClosureId(id.0)),
                params: params
                    .iter()
                    .map(|p| self.lower_ty(p, subst, span))
                    .collect(),
                ret: Box::new(self.lower_ty(&ret, subst, span)),
            },
            InferTy::Iterator { item, kind, .. } => CheckedTy::Iterator {
                item: Box::new(self.lower_ty(&item, subst, span)),
                kind,
            },
            InferTy::ImplIter { item, .. } => CheckedTy::Iterator {
                item: Box::new(self.lower_ty(&item, subst, span)),
                kind: IterKind::OpaqueFnIter,
            },
            InferTy::Future(t) => CheckedTy::Future(Box::new(self.lower_ty(&t, subst, span))),
            InferTy::ImplInto(t) => self.lower_ty(&t, subst, span),
        }
    }

    fn precheck_unresolved_lets_in_block(&mut self, block: &InferredBlock) {
        for stmt in &block.stmts {
            match stmt {
                InferredStmt::Let {
                    pat,
                    ty,
                    init,
                    else_branch,
                    span,
                } => {
                    if let Some(init_expr) = init {
                        self.precheck_unresolved_lets_in_expr(init_expr);
                    }
                    if let Some(eb) = else_branch {
                        self.precheck_unresolved_lets_in_block(eb);
                    }
                    let diverging_or_err = init.as_ref().is_some_and(|e| {
                        matches!(
                            self.inferred.tcx.resolve_shallow(&e.ty),
                            InferTy::Error | InferTy::Never
                        )
                    });
                    if diverging_or_err {
                        let mut vars = Vec::new();
                        collect_ty_vars(&mut self.inferred.tcx, ty, &mut vars);
                        for id in vars {
                            self.reported_ty_vars.insert((self.current_fn_raw, id));
                        }
                        continue;
                    }
                    let is_json = init.as_ref().is_some_and(expr_originates_from_json);
                    self.report_unresolved_let_pat(pat, ty, is_json, *span);
                }
                InferredStmt::Expr { expr, .. } => self.precheck_unresolved_lets_in_expr(expr),
            }
        }
        if let Some(tail) = &block.tail_expr {
            self.precheck_unresolved_lets_in_expr(tail);
        }
    }

    fn report_unresolved_let_pat(
        &mut self,
        pat: &InferredPat,
        let_ty: &InferTy,
        is_json: bool,
        stmt_span: Span,
    ) {
        let mut binding_vars: Vec<(Option<String>, Span, Vec<usize>)> = Vec::new();
        collect_pat_binding_ty_vars(&mut self.inferred.tcx, pat, &mut binding_vars);
        for (name_opt, bspan, vars) in binding_vars {
            let clean_name = name_opt.filter(|n| n != "_");
            for id in vars {
                if self.reported_ty_vars.insert((self.current_fn_raw, id)) {
                    let msg = match &clean_name {
                        Some(name) => format!("type annotations needed for `{name}`"),
                        None => "type annotations needed".to_string(),
                    };
                    let mut diag = Diagnostic::new("T0105", msg, bspan);
                    if is_json {
                        let help = match &clean_name {
                            Some(name) => format!("consider giving `{name}` the explicit type `JsonValue`"),
                            None => "consider giving the binding the explicit type `JsonValue`".to_string(),
                        };
                        diag = diag.with_help(help);
                    }
                    self.diags.push(diag);
                }
            }
        }
        let mut remaining = Vec::new();
        collect_ty_vars(&mut self.inferred.tcx, let_ty, &mut remaining);
        let fallback_name = first_binding_name(pat).filter(|n| n != "_");
        for id in remaining {
            if self.reported_ty_vars.insert((self.current_fn_raw, id)) {
                let msg = match &fallback_name {
                    Some(name) => format!("type annotations needed for `{name}`"),
                    None => "type annotations needed".to_string(),
                };
                let mut diag = Diagnostic::new("T0105", msg, stmt_span);
                if is_json {
                    let help = match &fallback_name {
                        Some(name) => format!("consider giving `{name}` the explicit type `JsonValue`"),
                        None => "consider giving the binding the explicit type `JsonValue`".to_string(),
                    };
                    diag = diag.with_help(help);
                }
                self.diags.push(diag);
            }
        }
    }

    fn precheck_unresolved_lets_in_expr(&mut self, expr: &InferredExpr) {
        match &expr.kind {
            InferredExprKind::Lit(_)
            | InferredExprKind::Var(_)
            | InferredExprKind::Const(_)
            | InferredExprKind::FnRef { .. }
            | InferredExprKind::BuiltinFnRef { .. }
            | InferredExprKind::Continue { .. }
            | InferredExprKind::Closure(_)
            | InferredExprKind::AsyncBlock(_) => {}
            InferredExprKind::Tuple(elems)
            | InferredExprKind::Array(elems)
            | InferredExprKind::VecLit(elems) => {
                for e in elems {
                    self.precheck_unresolved_lets_in_expr(e);
                }
            }
            InferredExprKind::ArrayRepeat { value, .. }
            | InferredExprKind::Field { base: value, .. }
            | InferredExprKind::Unary { expr: value, .. }
            | InferredExprKind::Ref { expr: value, .. }
            | InferredExprKind::AutoRef { expr: value, .. }
            | InferredExprKind::AutoDeref(value)
            | InferredExprKind::Unsize { expr: value, .. }
            | InferredExprKind::Cast { expr: value, .. }
            | InferredExprKind::Try { expr: value, .. }
            | InferredExprKind::Await(value)
            | InferredExprKind::Let {
                scrutinee: value, ..
            } => {
                self.precheck_unresolved_lets_in_expr(value);
            }
            InferredExprKind::StructLit { fields, rest, .. } => {
                for (_, e) in fields {
                    self.precheck_unresolved_lets_in_expr(e);
                }
                if let Some(r) = rest {
                    self.precheck_unresolved_lets_in_expr(r);
                }
            }
            InferredExprKind::CapStructLit { fields, .. } => {
                for (_, e) in fields {
                    self.precheck_unresolved_lets_in_expr(e);
                }
            }
            InferredExprKind::BuiltinVariantLit { fields, .. } => {
                for (_, e) in fields {
                    self.precheck_unresolved_lets_in_expr(e);
                }
            }
            InferredExprKind::EnumVariantLit { fields, .. } => {
                for (_, e) in fields {
                    self.precheck_unresolved_lets_in_expr(e);
                }
            }
            InferredExprKind::Index {
                base: a, index: b, ..
            }
            | InferredExprKind::Binary {
                lhs: a, rhs: b, ..
            }
            | InferredExprKind::Assign {
                target: a,
                value: b,
                ..
            }
            | InferredExprKind::VecRepeat { value: a, count: b } => {
                self.precheck_unresolved_lets_in_expr(a);
                self.precheck_unresolved_lets_in_expr(b);
            }
            InferredExprKind::CallFn { args, .. } | InferredExprKind::CallBuiltin { args, .. } => {
                for a in args {
                    self.precheck_unresolved_lets_in_expr(a);
                }
            }
            InferredExprKind::CallMethod { receiver, args, .. } => {
                self.precheck_unresolved_lets_in_expr(receiver);
                for a in args {
                    self.precheck_unresolved_lets_in_expr(a);
                }
            }
            InferredExprKind::CallClosure { callee, args, .. } => {
                self.precheck_unresolved_lets_in_expr(callee);
                for a in args {
                    self.precheck_unresolved_lets_in_expr(a);
                }
            }
            InferredExprKind::Range { start, end, .. } => {
                if let Some(s) = start {
                    self.precheck_unresolved_lets_in_expr(s);
                }
                if let Some(e) = end {
                    self.precheck_unresolved_lets_in_expr(e);
                }
            }
            InferredExprKind::Block(b) | InferredExprKind::Loop { body: b, .. } => {
                self.precheck_unresolved_lets_in_block(b);
            }
            InferredExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                self.precheck_unresolved_lets_in_expr(cond);
                self.precheck_unresolved_lets_in_block(then_branch);
                if let Some(eb) = else_branch {
                    self.precheck_unresolved_lets_in_expr(eb);
                }
            }
            InferredExprKind::IfLet {
                scrutinee,
                then_branch,
                else_branch,
                ..
            } => {
                self.precheck_unresolved_lets_in_expr(scrutinee);
                self.precheck_unresolved_lets_in_block(then_branch);
                if let Some(eb) = else_branch {
                    self.precheck_unresolved_lets_in_expr(eb);
                }
            }
            InferredExprKind::Match { scrutinee, arms } => {
                self.precheck_unresolved_lets_in_expr(scrutinee);
                for a in arms {
                    if let Some(g) = &a.guard {
                        self.precheck_unresolved_lets_in_expr(g);
                    }
                    self.precheck_unresolved_lets_in_expr(&a.body);
                }
            }
            InferredExprKind::While { cond, body, .. } => {
                self.precheck_unresolved_lets_in_expr(cond);
                self.precheck_unresolved_lets_in_block(body);
            }
            InferredExprKind::WhileLet {
                scrutinee, body, ..
            } => {
                self.precheck_unresolved_lets_in_expr(scrutinee);
                self.precheck_unresolved_lets_in_block(body);
            }
            InferredExprKind::For { iter, body, .. } => {
                self.precheck_unresolved_lets_in_expr(iter);
                self.precheck_unresolved_lets_in_block(body);
            }
            InferredExprKind::Break { value, .. } | InferredExprKind::Return { value } => {
                if let Some(v) = value {
                    self.precheck_unresolved_lets_in_expr(v);
                }
            }
            InferredExprKind::Matches { expr, guard, .. } => {
                self.precheck_unresolved_lets_in_expr(expr);
                if let Some(g) = guard {
                    self.precheck_unresolved_lets_in_expr(g);
                }
            }
            InferredExprKind::FormatCall { writer, args, .. } => {
                if let Some(w) = writer {
                    self.precheck_unresolved_lets_in_expr(w);
                }
                for a in args {
                    self.precheck_unresolved_lets_in_expr(&a.expr);
                }
            }
            InferredExprKind::Assert { cond, message } => {
                self.precheck_unresolved_lets_in_expr(cond);
                if let Some((_, args)) = message {
                    for a in args {
                        self.precheck_unresolved_lets_in_expr(&a.expr);
                    }
                }
            }
            InferredExprKind::AssertEq {
                left,
                right,
                message,
                ..
            } => {
                self.precheck_unresolved_lets_in_expr(left);
                self.precheck_unresolved_lets_in_expr(right);
                if let Some((_, args)) = message {
                    for a in args {
                        self.precheck_unresolved_lets_in_expr(&a.expr);
                    }
                }
            }
            InferredExprKind::AssertMatches {
                expr,
                guard,
                message,
                ..
            } => {
                self.precheck_unresolved_lets_in_expr(expr);
                if let Some(g) = guard {
                    self.precheck_unresolved_lets_in_expr(g);
                }
                if let Some((_, args)) = message {
                    for a in args {
                        self.precheck_unresolved_lets_in_expr(&a.expr);
                    }
                }
            }
            InferredExprKind::Panic { message, .. } => {
                if let Some((_, args)) = message {
                    for a in args {
                        self.precheck_unresolved_lets_in_expr(&a.expr);
                    }
                }
            }
        }
    }

    fn lower_block(
        &mut self,
        block: &InferredBlock,
        subst: &SubstCtx,
        var_map: &mut BTreeMap<usize, VarId>,
        next_var: &mut usize,
    ) -> CheckedBlock {
        let stmts = block
            .stmts
            .iter()
            .map(|s| match s {
                InferredStmt::Let {
                    pat,
                    ty,
                    init,
                    else_branch,
                    span,
                } => {
                    let lowered_init = init
                        .as_ref()
                        .map(|e| self.lower_expr(e, subst, var_map));
                    let lowered_else = else_branch
                        .as_ref()
                        .map(|b| self.lower_block(b, subst, var_map, next_var));
                    let lowered_pat = self.lower_pat(pat, subst, var_map, next_var);
                    let lowered_ty = self.lower_ty(ty, subst, *span);
                    CheckedStmt::Let(CheckedLetStmt {
                        pat: lowered_pat,
                        ty: lowered_ty,
                        init: lowered_init,
                        else_branch: lowered_else,
                        span: *span,
                    })
                }
                InferredStmt::Expr { expr, has_semi } => CheckedStmt::Expr {
                    expr: self.lower_expr(expr, subst, var_map),
                    has_semi: *has_semi,
                },
            })
            .collect();
        let tail_expr = block
            .tail_expr
            .as_ref()
            .map(|t| Box::new(self.lower_expr(t, subst, var_map)));
        CheckedBlock {
            label: block.label.clone(),
            stmts,
            tail_expr,
            ty: self.lower_ty(&block.ty, subst, block.span),
            span: block.span,
        }
    }

    fn lower_pat(
        &mut self,
        pat: &InferredPat,
        subst: &SubstCtx,
        var_map: &mut BTreeMap<usize, VarId>,
        next_var: &mut usize,
    ) -> CheckedPat {
        let ty = self.lower_ty(&pat.ty, subst, pat.span);
        let kind = match &pat.kind {
            InferredPatKind::Wildcard => CheckedPatKind::Wildcard,
            InferredPatKind::Rest => CheckedPatKind::Rest,
            InferredPatKind::Binding {
                var_id,
                name,
                is_mut,
                by_ref,
                subpat,
            } => {
                let vid = *var_map.entry(*var_id).or_insert_with(|| {
                    let id = VarId(*next_var);
                    *next_var += 1;
                    id
                });
                CheckedPatKind::Binding {
                    var_id: vid,
                    name: name.clone(),
                    is_mut: *is_mut,
                    by_ref: *by_ref,
                    subpat: subpat
                        .as_ref()
                        .map(|sp| Box::new(self.lower_pat(sp, subst, var_map, next_var))),
                }
            }
            InferredPatKind::Lit { lit } => CheckedPatKind::Lit {
                lit: lower_lit(lit, &ty),
            },
            InferredPatKind::Tuple(elems) => CheckedPatKind::Tuple(
                elems
                    .iter()
                    .map(|p| self.lower_pat(p, subst, var_map, next_var))
                    .collect(),
            ),
            InferredPatKind::Slice(elems) => CheckedPatKind::Slice(
                elems
                    .iter()
                    .map(|p| self.lower_pat(p, subst, var_map, next_var))
                    .collect(),
            ),
            InferredPatKind::Struct {
                struct_id,
                fields,
                has_rest,
            } => {
                let mut base_ty = &ty;
                while let CheckedTy::Ref { inner, .. } = base_ty {
                    base_ty = inner;
                }
                let c_sid = match base_ty {
                    CheckedTy::Struct(id) => *id,
                    _ => self.mono_struct(*struct_id, Vec::new(), pat.span),
                };
                CheckedPatKind::Struct {
                    struct_id: c_sid,
                    fields: fields
                        .iter()
                        .map(|(i, p)| (*i, self.lower_pat(p, subst, var_map, next_var)))
                        .collect(),
                    has_rest: *has_rest,
                }
            }
            InferredPatKind::CapStruct {
                cap_type,
                fields,
                has_rest,
            } => CheckedPatKind::CapStruct {
                cap_type: *cap_type,
                fields: fields
                    .iter()
                    .map(|(n, p)| (n.clone(), self.lower_pat(p, subst, var_map, next_var)))
                    .collect(),
                has_rest: *has_rest,
            },
            InferredPatKind::EnumVariant {
                enum_id,
                variant_idx,
                fields,
                has_rest,
            } => {
                let mut base_ty = &ty;
                while let CheckedTy::Ref { inner, .. } = base_ty {
                    base_ty = inner;
                }
                let c_eid = match base_ty {
                    CheckedTy::Enum(id) => *id,
                    _ => self.mono_enum(*enum_id, Vec::new(), pat.span),
                };
                CheckedPatKind::EnumVariant {
                    enum_id: c_eid,
                    variant_idx: *variant_idx,
                    fields: fields
                        .iter()
                        .map(|(i, p)| (*i, self.lower_pat(p, subst, var_map, next_var)))
                        .collect(),
                    has_rest: *has_rest,
                }
            }
            InferredPatKind::BuiltinVariant {
                kind,
                fields,
                has_rest,
            } => CheckedPatKind::BuiltinVariant {
                kind: kind.clone(),
                fields: fields
                    .iter()
                    .map(|(n, p)| (n.clone(), self.lower_pat(p, subst, var_map, next_var)))
                    .collect(),
                has_rest: *has_rest,
            },
            InferredPatKind::Or(alts) => CheckedPatKind::Or(
                alts.iter()
                    .map(|p| self.lower_pat(p, subst, var_map, next_var))
                    .collect(),
            ),
            InferredPatKind::Range {
                start,
                end,
                inclusive,
            } => CheckedPatKind::Range {
                start: start
                    .as_ref()
                    .map(|p| Box::new(self.lower_pat(p, subst, var_map, next_var))),
                end: end
                    .as_ref()
                    .map(|p| Box::new(self.lower_pat(p, subst, var_map, next_var))),
                inclusive: *inclusive,
            },
            InferredPatKind::Ref { is_mut, pat: inner } => CheckedPatKind::Ref {
                is_mut: *is_mut,
                pat: Box::new(self.lower_pat(inner, subst, var_map, next_var)),
            },
        };
        CheckedPat {
            kind,
            ty,
            span: pat.span,
        }
    }

    fn lower_expr(
        &mut self,
        expr: &InferredExpr,
        subst: &SubstCtx,
        var_map: &mut BTreeMap<usize, VarId>,
    ) -> CheckedExpr {
        if expr_originates_from_json(expr) {
            let mut tvars = Vec::new();
            collect_ty_vars(&mut self.inferred.tcx, &expr.ty, &mut tvars);
            for id in tvars {
                if self.reported_ty_vars.insert((self.current_fn_raw, id)) {
                    self.diags.push(
                        Diagnostic::new("T0105", "type annotations needed", expr.span)
                            .with_help("consider giving the expression the explicit type `JsonValue`"),
                    );
                }
            }
        }
        let ty = self.lower_ty(&expr.ty, subst, expr.span);
        let kind = match &expr.kind {
            InferredExprKind::Lit(l) => CheckedExprKind::Lit(lower_lit(l, &ty)),
            InferredExprKind::Var(vid) => {
                let mapped = *var_map.get(vid).unwrap_or(&VarId(*vid));
                CheckedExprKind::Var(mapped)
            }
            InferredExprKind::Const(cid) => CheckedExprKind::Const(self.const_map[cid]),
            InferredExprKind::FnRef { fn_id, type_args } => {
                let cargs: Vec<CheckedTy> = type_args
                    .iter()
                    .map(|t| self.lower_ty(t, subst, expr.span))
                    .collect();
                if subst.opaque_mode && cargs.iter().any(checked_ty_contains_opaque) {
                    let existing = self
                        .fn_map
                        .iter()
                        .find_map(|((rid, ta, _), id)| (*rid == *fn_id && *ta == cargs).then_some(*id))
                        .unwrap_or(FnId(usize::MAX));
                    CheckedExprKind::FnRef(existing)
                } else {
                    let fn_self_ty =
                        self.inferred.raw.fns[fn_id.0]
                            .owner_self_ty
                            .clone()
                            .map(|raw_st| {
                                let tmp_subst = SubstCtx {
                                    generics: cargs.clone(),
                                    self_ty: None,
                                    opaque_mode: subst.opaque_mode,
                                    allow_opaque_mono: subst.allow_opaque_mono,
                                };
                                self.lower_ty(&raw_st, &tmp_subst, expr.span)
                            });
                    CheckedExprKind::FnRef(self.get_or_enqueue_fn(*fn_id, cargs, fn_self_ty))
                }
            }
            InferredExprKind::BuiltinFnRef { path, type_args } => CheckedExprKind::BuiltinFnRef {
                path: path.clone(),
                type_args: type_args
                    .iter()
                    .map(|t| self.lower_ty(t, subst, expr.span))
                    .collect(),
            },
            InferredExprKind::Tuple(elems) => CheckedExprKind::Tuple(
                elems
                    .iter()
                    .map(|e| self.lower_expr(e, subst, var_map))
                    .collect(),
            ),
            InferredExprKind::Array(elems) => CheckedExprKind::Array(
                elems
                    .iter()
                    .map(|e| self.lower_expr(e, subst, var_map))
                    .collect(),
            ),
            InferredExprKind::ArrayRepeat { value, count } => CheckedExprKind::ArrayRepeat {
                value: Box::new(self.lower_expr(value, subst, var_map)),
                count: *count,
            },
            InferredExprKind::StructLit {
                struct_id,
                type_args,
                fields,
                rest,
            } => {
                let cargs: Vec<CheckedTy> = type_args
                    .iter()
                    .map(|t| self.lower_ty(t, subst, expr.span))
                    .collect();
                let c_sid = if subst.opaque_mode
                    && !subst.allow_opaque_mono
                    && cargs.iter().any(checked_ty_contains_opaque)
                {
                    StructId(usize::MAX)
                } else {
                    self.mono_struct(*struct_id, cargs, expr.span)
                };
                CheckedExprKind::StructLit {
                    struct_id: c_sid,
                    fields: fields
                        .iter()
                        .map(|(i, e)| (*i, self.lower_expr(e, subst, var_map)))
                        .collect(),
                    rest: rest
                        .as_ref()
                        .map(|r| Box::new(self.lower_expr(r, subst, var_map))),
                }
            }
            InferredExprKind::CapStructLit { cap_type, fields } => CheckedExprKind::CapStructLit {
                cap_type: *cap_type,
                fields: fields
                    .iter()
                    .map(|(n, e)| (n.clone(), self.lower_expr(e, subst, var_map)))
                    .collect(),
            },
            InferredExprKind::EnumVariantLit {
                enum_id,
                type_args,
                variant_idx,
                fields,
            } => {
                let cargs: Vec<CheckedTy> = type_args
                    .iter()
                    .map(|t| self.lower_ty(t, subst, expr.span))
                    .collect();
                let c_eid = if subst.opaque_mode
                    && !subst.allow_opaque_mono
                    && cargs.iter().any(checked_ty_contains_opaque)
                {
                    EnumId(usize::MAX)
                } else {
                    self.mono_enum(*enum_id, cargs, expr.span)
                };
                CheckedExprKind::EnumVariantLit {
                    enum_id: c_eid,
                    variant_idx: *variant_idx,
                    fields: fields
                        .iter()
                        .map(|(i, e)| (*i, self.lower_expr(e, subst, var_map)))
                        .collect(),
                }
            }
            InferredExprKind::BuiltinVariantLit { kind, fields } => {
                CheckedExprKind::BuiltinVariantLit {
                    kind: kind.clone(),
                    fields: fields
                        .iter()
                        .map(|(n, e)| (n.clone(), self.lower_expr(e, subst, var_map)))
                        .collect(),
                }
            }
            InferredExprKind::Field {
                base,
                field_name,
                field_idx,
            } => CheckedExprKind::Field {
                base: Box::new(self.lower_expr(base, subst, var_map)),
                field_name: field_name.clone(),
                field_idx: *field_idx,
            },
            InferredExprKind::Index { base, index, kind } => CheckedExprKind::Index {
                base: Box::new(self.lower_expr(base, subst, var_map)),
                index: Box::new(self.lower_expr(index, subst, var_map)),
                kind: *kind,
            },
            InferredExprKind::Unary { op, expr: inner } => CheckedExprKind::Unary {
                op: *op,
                expr: Box::new(self.lower_expr(inner, subst, var_map)),
            },
            InferredExprKind::Ref { is_mut, expr: inner } => CheckedExprKind::Ref {
                is_mut: *is_mut,
                expr: Box::new(self.lower_expr(inner, subst, var_map)),
            },
            InferredExprKind::AutoRef { is_mut, expr: inner } => CheckedExprKind::AutoRef {
                is_mut: *is_mut,
                expr: Box::new(self.lower_expr(inner, subst, var_map)),
            },
            InferredExprKind::AutoDeref(inner) => {
                CheckedExprKind::AutoDeref(Box::new(self.lower_expr(inner, subst, var_map)))
            }
            InferredExprKind::Unsize { expr: inner, kind } => {
                match kind {
                    InferredUnsize::BoxToDyn {
                        trait_id,
                        concrete_ty,
                    } => {
                        let cty = self.lower_ty(concrete_ty, subst, expr.span);
                        let vid = if subst.opaque_mode {
                            VtableId(0)
                        } else {
                            self.get_or_enqueue_vtable(*trait_id, cty)
                        };
                        CheckedExprKind::Unsize {
                            expr: Box::new(self.lower_expr(inner, subst, var_map)),
                            kind: UnsizeKind::BoxToDyn { vtable_id: vid },
                        }
                    }
                    InferredUnsize::BoxToDynFn {
                        kind,
                        params,
                        ret,
                        concrete_ty,
                    } => {
                        let lowered_inner = self.lower_expr(inner, subst, var_map);
                        let actual_concrete = match &lowered_inner.ty {
                            CheckedTy::Box(b) => (**b).clone(),
                            _ => self.lower_ty(concrete_ty, subst, expr.span),
                        };
                        let vid = if subst.opaque_mode {
                            VtableId(0)
                        } else {
                            let cparams: Vec<CheckedTy> = params
                                .iter()
                                .map(|p| self.lower_ty(p, subst, expr.span))
                                .collect();
                            let cret = self.lower_ty(ret, subst, expr.span);
                            self.get_or_create_dyn_fn_vtable(
                                *kind,
                                cparams,
                                cret,
                                actual_concrete,
                                expr.span,
                            )
                        };
                        CheckedExprKind::Unsize {
                            expr: Box::new(lowered_inner),
                            kind: UnsizeKind::BoxToDyn { vtable_id: vid },
                        }
                    }
                    InferredUnsize::UpcastDynFn {
                        from_kind,
                        to_kind,
                        params,
                        ret,
                    } => {
                        let lowered_inner = self.lower_expr(inner, subst, var_map);
                        if subst.opaque_mode {
                            CheckedExprKind::Unsize {
                                expr: Box::new(lowered_inner),
                                kind: UnsizeKind::BoxToDyn {
                                    vtable_id: VtableId(0),
                                },
                            }
                        } else {
                            let cparams: Vec<CheckedTy> = params
                                .iter()
                                .map(|p| self.lower_ty(p, subst, expr.span))
                                .collect();
                            let cret = self.lower_ty(ret, subst, expr.span);
                            let upcast_fid = self.get_or_create_dyn_fn_upcast(
                                *from_kind,
                                *to_kind,
                                cparams,
                                cret,
                                expr.span,
                            );
                            let mut ty = remap_closure_ids_in_ty(&ty, &self.current_closure_map);
                            let _ = &mut ty;
                            return CheckedExpr {
                                kind: CheckedExprKind::CallFn {
                                    fn_id: upcast_fid,
                                    args: vec![lowered_inner],
                                },
                                ty,
                                span: expr.span,
                            };
                        }
                    }
                    InferredUnsize::ArrayToSlice => CheckedExprKind::Unsize {
                        expr: Box::new(self.lower_expr(inner, subst, var_map)),
                        kind: UnsizeKind::ArrayToSlice,
                    },
                    InferredUnsize::DerefStr => CheckedExprKind::Unsize {
                        expr: Box::new(self.lower_expr(inner, subst, var_map)),
                        kind: UnsizeKind::DerefStr,
                    },
                    InferredUnsize::DerefSlice => CheckedExprKind::Unsize {
                        expr: Box::new(self.lower_expr(inner, subst, var_map)),
                        kind: UnsizeKind::DerefSlice,
                    },
                    InferredUnsize::RefMutToRef => CheckedExprKind::Unsize {
                        expr: Box::new(self.lower_expr(inner, subst, var_map)),
                        kind: UnsizeKind::RefMutToRef,
                    },
                    InferredUnsize::ToDynError => CheckedExprKind::Unsize {
                        expr: Box::new(self.lower_expr(inner, subst, var_map)),
                        kind: UnsizeKind::ToDynError,
                    },
                }
            }
            InferredExprKind::Binary { op, lhs, rhs } => CheckedExprKind::Binary {
                op: *op,
                lhs: Box::new(self.lower_expr(lhs, subst, var_map)),
                rhs: Box::new(self.lower_expr(rhs, subst, var_map)),
            },
            InferredExprKind::Assign { target, op, value } => CheckedExprKind::Assign {
                target: Box::new(self.lower_expr(target, subst, var_map)),
                op: *op,
                value: Box::new(self.lower_expr(value, subst, var_map)),
            },
            InferredExprKind::Cast {
                expr: inner,
                target_ty,
            } => CheckedExprKind::Cast {
                expr: Box::new(self.lower_expr(inner, subst, var_map)),
                target_ty: self.lower_ty(target_ty, subst, expr.span),
            },
            InferredExprKind::Try { expr: inner, kind } => {
                let lowered_inner = self.lower_expr(inner, subst, var_map);
                let resolved_kind = match *kind {
                    TryKind::Result {
                        convert_err_from: true,
                        from_fn: None,
                    } if !subst.opaque_mode => {
                        let from_fn = if let CheckedTy::Result { err: src_err, .. } = &lowered_inner.ty
                            && let Some(CheckedTy::Result { err: ret_err, .. }) = self.current_ret_ty.clone()
                            && **src_err != *ret_err
                        {
                            self.resolve_from_impl(src_err, &ret_err, expr.span)
                        } else {
                            None
                        };
                        TryKind::Result {
                            convert_err_from: true,
                            from_fn,
                        }
                    }
                    other => other,
                };
                CheckedExprKind::Try {
                    expr: Box::new(lowered_inner),
                    kind: resolved_kind,
                }
            }
            InferredExprKind::Await(inner) => {
                CheckedExprKind::Await(Box::new(self.lower_expr(inner, subst, var_map)))
            }
            InferredExprKind::CallFn {
                fn_id,
                type_args,
                args,
            } => {
                let cargs: Vec<CheckedTy> = type_args
                    .iter()
                    .map(|t| self.lower_ty(t, subst, expr.span))
                    .collect();
                let mono_fid = if subst.opaque_mode && cargs.iter().any(checked_ty_contains_opaque) {
                    self.fn_map
                        .iter()
                        .find_map(|((rid, ta, _), id)| (*rid == *fn_id && *ta == cargs).then_some(*id))
                        .unwrap_or(FnId(usize::MAX))
                } else {
                    let fn_self_ty =
                        self.inferred.raw.fns[fn_id.0]
                            .owner_self_ty
                            .clone()
                            .map(|raw_st| {
                                let tmp_subst = SubstCtx {
                                    generics: cargs.clone(),
                                    self_ty: None,
                                    opaque_mode: subst.opaque_mode,
                                    allow_opaque_mono: subst.allow_opaque_mono,
                                };
                                self.lower_ty(&raw_st, &tmp_subst, expr.span)
                            });
                    self.get_or_enqueue_fn(*fn_id, cargs, fn_self_ty)
                };
                CheckedExprKind::CallFn {
                    fn_id: mono_fid,
                    args: args
                        .iter()
                        .map(|a| self.lower_expr(a, subst, var_map))
                        .collect(),
                }
            }
            InferredExprKind::CallBuiltin {
                path,
                args,
                type_args,
            } => {
                if path == "Box::new" && args.len() == 1 {
                    let a0 = self.lower_expr(&args[0], subst, var_map);
                    let box_ty = CheckedTy::Box(Box::new(a0.ty.clone()));
                    return CheckedExpr {
                        kind: CheckedExprKind::CallBuiltin {
                            path: path.clone(),
                            type_args: vec![a0.ty.clone()],
                            args: vec![a0],
                        },
                        ty: box_ty,
                        span: expr.span,
                    };
                }
                CheckedExprKind::CallBuiltin {
                    path: path.clone(),
                    args: args
                        .iter()
                        .map(|a| self.lower_expr(a, subst, var_map))
                        .collect(),
                    type_args: type_args
                        .iter()
                        .map(|t| self.lower_ty(t, subst, expr.span))
                        .collect(),
                }
            }
            InferredExprKind::CallMethod {
                receiver,
                receiver_kind,
                target,
                args,
            } => {
                let recv_out = self.lower_expr(receiver, subst, var_map);
                let args_out: Vec<CheckedExpr> = args
                    .iter()
                    .map(|a| self.lower_expr(a, subst, var_map))
                    .collect();
                if let InferredMethodTarget::Builtin {
                    owner,
                    method,
                    type_args,
                } = target
                    && owner == "Into"
                    && method == "into"
                {
                    let from_ty = type_args
                        .first()
                        .map(|t| self.lower_ty(t, subst, expr.span))
                        .unwrap_or_else(|| recv_out.ty.clone());
                    if !subst.opaque_mode && from_ty == ty {
                        let ty = remap_closure_ids_in_ty(&ty, &self.current_closure_map);
                        return CheckedExpr {
                            kind: recv_out.kind,
                            ty,
                            span: expr.span,
                        };
                    }
                    if !subst.opaque_mode
                        && let Some(mono_fid) = self.resolve_from_impl(&from_ty, &ty, expr.span)
                    {
                        let ty = remap_closure_ids_in_ty(&ty, &self.current_closure_map);
                        return CheckedExpr {
                            kind: CheckedExprKind::CallFn {
                                fn_id: mono_fid,
                                args: vec![recv_out],
                            },
                            ty,
                            span: expr.span,
                        };
                    }
                    let ty = remap_closure_ids_in_ty(&ty, &self.current_closure_map);
                    return CheckedExpr {
                        kind: CheckedExprKind::CallBuiltin {
                            path: "From::from".to_string(),
                            args: vec![recv_out],
                            type_args: vec![from_ty, ty.clone()],
                        },
                        ty,
                        span: expr.span,
                    };
                }
                let ctarget = match target {
                    InferredMethodTarget::Fn { fn_id, type_args } => {
                        let cargs: Vec<CheckedTy> = type_args
                            .iter()
                            .map(|t| self.lower_ty(t, subst, expr.span))
                            .collect();
                        if subst.opaque_mode && cargs.iter().any(checked_ty_contains_opaque) {
                            let existing = self
                                .fn_map
                                .iter()
                                .find_map(|((rid, ta, _), id)| {
                                    (*rid == *fn_id && *ta == cargs).then_some(*id)
                                })
                                .unwrap_or(FnId(usize::MAX));
                            MethodTarget::Fn(existing)
                        } else {
                            let recv_self = peel_ref_checked(&recv_out.ty);
                            MethodTarget::Fn(self.get_or_enqueue_fn(*fn_id, cargs, Some(recv_self)))
                        }
                    }
                    InferredMethodTarget::TraitMethod {
                        trait_id,
                        method_idx,
                        ..
                    } => MethodTarget::TraitDyn {
                        trait_id: self.trait_map[trait_id],
                        method_idx: *method_idx,
                    },
                    InferredMethodTarget::GenericBoundMethod {
                        param_index,
                        trait_target,
                        method_name,
                    } => {
                        if let Some(concrete) = subst.generics.get(*param_index).cloned()
                            && !matches!(concrete, CheckedTy::OpaqueParam { .. })
                            && let ResolvedTraitTarget::User(rtid) = trait_target
                        {
                            let vid = self.get_or_enqueue_vtable(*rtid, concrete);
                            let rtrait = &self.inferred.raw.traits[rtid.0];
                            let midx = rtrait
                                .methods
                                .iter()
                                .position(|m| m.name == *method_name)
                                .unwrap_or(0);
                            if let Some(&fn_id) = self.vtables[vid.0].methods.get(midx) {
                                MethodTarget::Fn(fn_id)
                            } else {
                                MethodTarget::TraitDyn {
                                    trait_id: self.trait_map[rtid],
                                    method_idx: midx,
                                }
                            }
                        } else {
                            MethodTarget::Builtin {
                                owner: "GenericBound".to_string(),
                                method: method_name.clone(),
                                type_args: Vec::new(),
                            }
                        }
                    }
                    InferredMethodTarget::CapMethod {
                        cap_type,
                        method,
                        is_async,
                        host_method,
                    } => MethodTarget::CapMethod {
                        cap_type: cap_type.clone(),
                        method: method.clone(),
                        is_async: *is_async,
                        host_method: host_method.clone(),
                    },
                    InferredMethodTarget::DynFnCall { kind, params, ret } => {
                        let cparams: Vec<CheckedTy> = params
                            .iter()
                            .map(|p| self.lower_ty(p, subst, expr.span))
                            .collect();
                        let cret = self.lower_ty(ret, subst, expr.span);
                        let trait_id = self.get_or_create_dyn_fn_trait(*kind, cparams, cret, expr.span);
                        MethodTarget::TraitDyn {
                            trait_id,
                            method_idx: 0,
                        }
                    }
                    InferredMethodTarget::Builtin {
                        owner,
                        method,
                        type_args,
                    } => MethodTarget::Builtin {
                        owner: owner.clone(),
                        method: if owner == "Slice" {
                            match method.as_str() {
                                "sort_unstable" => "sort".to_string(),
                                "sort_unstable_by" => "sort_by".to_string(),
                                "sort_unstable_by_key" => "sort_by_key".to_string(),
                                _ => method.clone(),
                            }
                        } else {
                            method.clone()
                        },
                        type_args: type_args
                            .iter()
                            .map(|t| self.lower_ty(t, subst, expr.span))
                            .collect(),
                    },
                };
                if !subst.opaque_mode
                    && let InferredMethodTarget::Builtin { owner, method, .. } = target
                    && owner == "Iterator"
                    && method == "collect"
                    && matches!(ty, CheckedTy::Struct(_) | CheckedTy::Enum(_))
                    && let Some(fid) = self.inferred.raw.trait_impls.iter().find_map(|imp| {
                        if imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::FromIterator)
                            && self.checked_matches_raw(&ty, &imp.self_ty)
                        {
                            imp.methods.get("from_iter").copied()
                        } else {
                            None
                        }
                    })
                {
                    let mut cargs = self.owner_args_for_checked(&ty);
                    let fdef_gp_len = self.inferred.raw.fns[fid.0].generic_params.len();
                    if fdef_gp_len > cargs.len() {
                        cargs.push(recv_out.ty.clone());
                    }
                    let mono_fid = self.get_or_enqueue_fn(fid, cargs, Some(ty.clone()));
                    let ty = remap_closure_ids_in_ty(&ty, &self.current_closure_map);
                    return CheckedExpr {
                        kind: CheckedExprKind::CallFn {
                            fn_id: mono_fid,
                            args: vec![recv_out],
                        },
                        ty,
                        span: expr.span,
                    };
                }
                CheckedExprKind::CallMethod {
                    receiver: Box::new(recv_out),
                    receiver_kind: *receiver_kind,
                    target: ctarget,
                    args: args_out,
                }
            }
            InferredExprKind::CallClosure { callee, args, kind } => {
                let lowered_callee = self.lower_expr(callee, subst, var_map);
                let lowered_args = args
                    .iter()
                    .map(|a| self.lower_expr(a, subst, var_map))
                    .collect();
                let effective_kind = match &lowered_callee.ty {
                    CheckedTy::Closure { id, .. } => self
                        .closures
                        .get(id.0)
                        .map(|c| c.kind)
                        .or(*kind)
                        .unwrap_or(ClosureKind::Fn),
                    CheckedTy::FnPtr { .. } => ClosureKind::Fn,
                    _ => kind.unwrap_or(ClosureKind::Fn),
                };
                CheckedExprKind::CallClosure {
                    callee: Box::new(lowered_callee),
                    args: lowered_args,
                    kind: effective_kind,
                }
            }
            InferredExprKind::Closure(rcid) => {
                let cid = self.lower_closure(*rcid, subst, var_map);
                self.current_closure_map.insert(*rcid, cid);
                let out_ty = match remap_closure_ids_in_ty(&ty, &self.current_closure_map) {
                    CheckedTy::Closure { params, ret, .. } => CheckedTy::Closure {
                        id: cid,
                        params,
                        ret,
                    },
                    other => other,
                };
                return CheckedExpr {
                    kind: CheckedExprKind::Closure(cid),
                    ty: out_ty,
                    span: expr.span,
                };
            }
            InferredExprKind::AsyncBlock(rcid) => {
                let cid = self.lower_closure(*rcid, subst, var_map);
                self.current_closure_map.insert(*rcid, cid);
                CheckedExprKind::AsyncBlock(cid)
            }
            InferredExprKind::Range {
                start,
                end,
                inclusive,
            } => CheckedExprKind::Range {
                start: start
                    .as_ref()
                    .map(|s| Box::new(self.lower_expr(s, subst, var_map))),
                end: end
                    .as_ref()
                    .map(|e| Box::new(self.lower_expr(e, subst, var_map))),
                inclusive: *inclusive,
            },
            InferredExprKind::Block(b) => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                CheckedExprKind::Block(self.lower_block(b, subst, var_map, &mut next_var))
            }
            InferredExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                CheckedExprKind::If {
                    cond: Box::new(self.lower_expr(cond, subst, var_map)),
                    then_branch: self.lower_block(then_branch, subst, var_map, &mut next_var),
                    else_branch: else_branch
                        .as_ref()
                        .map(|eb| Box::new(self.lower_expr(eb, subst, var_map))),
                }
            }
            InferredExprKind::IfLet {
                pat,
                scrutinee,
                then_branch,
                else_branch,
            } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                let scrut_out = self.lower_expr(scrutinee, subst, var_map);
                let pat_out = self.lower_pat(pat, subst, var_map, &mut next_var);
                CheckedExprKind::IfLet {
                    pat: pat_out,
                    scrutinee: Box::new(scrut_out),
                    then_branch: self.lower_block(then_branch, subst, var_map, &mut next_var),
                    else_branch: else_branch
                        .as_ref()
                        .map(|eb| Box::new(self.lower_expr(eb, subst, var_map))),
                }
            }
            InferredExprKind::Let { pat, scrutinee } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                let scrut_out = self.lower_expr(scrutinee, subst, var_map);
                let pat_out = self.lower_pat(pat, subst, var_map, &mut next_var);
                CheckedExprKind::Let {
                    pat: pat_out,
                    scrutinee: Box::new(scrut_out),
                }
            }
            InferredExprKind::Match { scrutinee, arms } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                let scrut_out = self.lower_expr(scrutinee, subst, var_map);
                let arms_out = arms
                    .iter()
                    .map(|a| CheckedMatchArm {
                        pat: self.lower_pat(&a.pat, subst, var_map, &mut next_var),
                        guard: a
                            .guard
                            .as_ref()
                            .map(|g| self.lower_expr(g, subst, var_map)),
                        body: self.lower_expr(&a.body, subst, var_map),
                        span: a.span,
                    })
                    .collect();
                CheckedExprKind::Match {
                    scrutinee: Box::new(scrut_out),
                    arms: arms_out,
                }
            }
            InferredExprKind::Loop { label, body } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                CheckedExprKind::Loop {
                    label: label.clone(),
                    body: self.lower_block(body, subst, var_map, &mut next_var),
                }
            }
            InferredExprKind::While { label, cond, body } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                CheckedExprKind::While {
                    label: label.clone(),
                    cond: Box::new(self.lower_expr(cond, subst, var_map)),
                    body: self.lower_block(body, subst, var_map, &mut next_var),
                }
            }
            InferredExprKind::WhileLet {
                label,
                pat,
                scrutinee,
                body,
            } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                let scrut_out = self.lower_expr(scrutinee, subst, var_map);
                let pat_out = self.lower_pat(pat, subst, var_map, &mut next_var);
                CheckedExprKind::WhileLet {
                    label: label.clone(),
                    pat: pat_out,
                    scrutinee: Box::new(scrut_out),
                    body: self.lower_block(body, subst, var_map, &mut next_var),
                }
            }
            InferredExprKind::For {
                label,
                pat,
                iter,
                body,
            } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                let mut iter_out = self.lower_expr(iter, subst, var_map);
                if !subst.opaque_mode
                    && !matches!(iter_out.ty, CheckedTy::Iterator { .. })
                    && let Some((fid, recv_k, into_iter_raw)) = self.inferred.raw.trait_impls.iter().find_map(|imp| {
                        if imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::IntoIterator)
                            && self.checked_matches_raw(&iter_out.ty, &imp.self_ty)
                            && let Some(&fid) = imp.methods.get("into_iter")
                        {
                            let r = to_method_recv(self.inferred.raw.fns[fid.0].receiver);
                            let ii = imp.assoc_types.get("IntoIter").cloned().unwrap_or(InferTy::Error);
                            Some((fid, r, ii))
                        } else {
                            None
                        }
                    })
                {
                    let oargs = self.owner_args_for_checked(&iter_out.ty);
                    let mono_fid = self.get_or_enqueue_fn(fid, oargs.clone(), Some(iter_out.ty.clone()));
                    let tmp_subst = SubstCtx {
                        generics: oargs,
                        self_ty: Some(iter_out.ty.clone()),
                        opaque_mode: false,
                        allow_opaque_mono: false,
                    };
                    let ii_ty = self.lower_ty(&into_iter_raw, &tmp_subst, expr.span);
                    iter_out = CheckedExpr {
                        kind: CheckedExprKind::CallMethod {
                            receiver: Box::new(iter_out),
                            receiver_kind: recv_k,
                            target: MethodTarget::Fn(mono_fid),
                            args: Vec::new(),
                        },
                        ty: ii_ty,
                        span: expr.span,
                    };
                }
                let pat_out = self.lower_pat(pat, subst, var_map, &mut next_var);
                CheckedExprKind::For {
                    label: label.clone(),
                    pat: pat_out,
                    iter: Box::new(iter_out),
                    body: self.lower_block(body, subst, var_map, &mut next_var),
                }
            }
            InferredExprKind::Break { label, value } => CheckedExprKind::Break {
                label: label.clone(),
                value: value
                    .as_ref()
                    .map(|v| Box::new(self.lower_expr(v, subst, var_map))),
            },
            InferredExprKind::Continue { label } => CheckedExprKind::Continue {
                label: label.clone(),
            },
            InferredExprKind::Return { value } => CheckedExprKind::Return {
                value: value
                    .as_ref()
                    .map(|v| Box::new(self.lower_expr(v, subst, var_map))),
            },
            InferredExprKind::VecLit(elems) => CheckedExprKind::VecLit(
                elems
                    .iter()
                    .map(|e| self.lower_expr(e, subst, var_map))
                    .collect(),
            ),
            InferredExprKind::VecRepeat { value, count } => CheckedExprKind::VecRepeat {
                value: Box::new(self.lower_expr(value, subst, var_map)),
                count: Box::new(self.lower_expr(count, subst, var_map)),
            },
            InferredExprKind::Matches { expr: e, pat, guard } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                CheckedExprKind::Matches {
                    expr: Box::new(self.lower_expr(e, subst, var_map)),
                    pat: self.lower_pat(pat, subst, var_map, &mut next_var),
                    guard: guard
                        .as_ref()
                        .map(|g| Box::new(self.lower_expr(g, subst, var_map))),
                }
            }
            InferredExprKind::FormatCall {
                kind,
                writer,
                template,
                args,
            } => CheckedExprKind::FormatCall {
                kind: *kind,
                writer: writer
                    .as_ref()
                    .map(|w| Box::new(self.lower_expr(w, subst, var_map))),
                template: template.clone(),
                args: self.lower_format_args(args, subst, var_map),
            },
            InferredExprKind::Assert { cond, message } => CheckedExprKind::Assert {
                cond: Box::new(self.lower_expr(cond, subst, var_map)),
                message: message
                    .as_ref()
                    .map(|(t, a)| (t.clone(), self.lower_format_args(a, subst, var_map))),
            },
            InferredExprKind::AssertEq {
                negate,
                left,
                right,
                message,
            } => CheckedExprKind::AssertEq {
                negate: *negate,
                left: Box::new(self.lower_expr(left, subst, var_map)),
                right: Box::new(self.lower_expr(right, subst, var_map)),
                message: message
                    .as_ref()
                    .map(|(t, a)| (t.clone(), self.lower_format_args(a, subst, var_map))),
            },
            InferredExprKind::AssertMatches {
                expr: e,
                pat,
                guard,
                pat_text,
                message,
            } => {
                let mut next_var = var_map.values().map(|v| v.0 + 1).max().unwrap_or(0);
                CheckedExprKind::AssertMatches {
                    expr: Box::new(self.lower_expr(e, subst, var_map)),
                    pat: self.lower_pat(pat, subst, var_map, &mut next_var),
                    guard: guard
                        .as_ref()
                        .map(|g| Box::new(self.lower_expr(g, subst, var_map))),
                    pat_text: pat_text.clone(),
                    message: message
                        .as_ref()
                        .map(|(t, a)| (t.clone(), self.lower_format_args(a, subst, var_map))),
                }
            }
            InferredExprKind::Panic { kind, message } => CheckedExprKind::Panic {
                kind: *kind,
                message: message
                    .as_ref()
                    .map(|(t, a)| (t.clone(), self.lower_format_args(a, subst, var_map))),
            },
        };
        let ty = remap_closure_ids_in_ty(&ty, &self.current_closure_map);
        CheckedExpr {
            kind,
            ty,
            span: expr.span,
        }
    }

    fn lower_format_args(
        &mut self,
        args: &[InferredFormatArg],
        subst: &SubstCtx,
        var_map: &mut BTreeMap<usize, VarId>,
    ) -> Vec<CheckedFormatArg> {
        args.iter()
            .map(|a| CheckedFormatArg {
                name: a.name.clone(),
                expr: self.lower_expr(&a.expr, subst, var_map),
                is_captured: a.is_captured,
                spec: a.spec.clone(),
            })
            .collect()
    }

    fn lower_closure(
        &mut self,
        rcid: RawClosureId,
        subst: &SubstCtx,
        outer_var_map: &mut BTreeMap<usize, VarId>,
    ) -> ClosureId {
        let rcl = self.inferred.closures[rcid.0].clone();
        self.precheck_unresolved_lets_in_expr(&rcl.body);
        let mut inner_var_map = BTreeMap::new();
        let mut next_var = 0usize;

        let mut captures: Vec<CheckedCapture> = rcl
            .captures
            .iter()
            .map(|c| {
                let outer_vid = *outer_var_map.get(&c.outer_var).unwrap_or(&VarId(c.outer_var));
                let inner_vid = *inner_var_map.entry(c.inner_var).or_insert_with(|| {
                    let id = VarId(next_var);
                    next_var += 1;
                    id
                });
                let cty = self.lower_ty(&c.ty, subst, c.span);
                let mode = if c.is_by_value {
                    CaptureMode::ByValue
                } else if c.is_mut_borrow {
                    CaptureMode::ByRefMut
                } else {
                    CaptureMode::ByRef
                };
                CheckedCapture {
                    outer_var: outer_vid,
                    inner_var: inner_vid,
                    name: c.name.clone(),
                    ty: cty,
                    mode,
                    span: c.span,
                }
            })
            .collect();

        let params: Vec<CheckedParam> = rcl
            .params
            .iter()
            .map(|(raw_vid, pname, pty, is_mut, ppat, pspan)| {
                let vid = *inner_var_map.entry(*raw_vid).or_insert_with(|| {
                    let id = VarId(next_var);
                    next_var += 1;
                    id
                });
                let cty = self.lower_ty(pty, subst, *pspan);
                let cpat = self.lower_pat(ppat, subst, &mut inner_var_map, &mut next_var);
                CheckedParam {
                    var_id: vid,
                    name: pname.clone(),
                    ty: cty,
                    is_mut: *is_mut,
                    pat: cpat,
                    span: *pspan,
                }
            })
            .collect();

        let mut locals: Vec<CheckedLocal> = rcl
            .locals
            .iter()
            .map(|l| {
                let vid = *inner_var_map.entry(l.id).or_insert_with(|| {
                    let id = VarId(next_var);
                    next_var += 1;
                    id
                });
                CheckedLocal {
                    id: vid,
                    name: l.name.clone(),
                    ty: self.lower_ty(&l.ty, subst, l.span),
                    is_mut: l.is_mut,
                    span: l.span,
                }
            })
            .collect();

        let ret_ty = self.lower_ty(&rcl.ret_ty, subst, rcl.span);
        let prev_ret = self.current_ret_ty.replace(ret_ty.clone());
        let body = self.lower_expr(&rcl.body, subst, &mut inner_var_map);
        for l in &mut locals {
            l.ty = remap_closure_ids_in_ty(&l.ty, &self.current_closure_map);
        }
        self.current_ret_ty = prev_ret;
        for (&raw_vid, &mapped_vid) in &inner_var_map {
            if !locals.iter().any(|l| l.id == mapped_vid)
                && !params.iter().any(|p| p.var_id == mapped_vid)
                && !captures.iter().any(|c| c.inner_var == mapped_vid)
                && let Some(orig) = rcl.locals.iter().find(|l| l.id == raw_vid)
            {
                locals.push(CheckedLocal {
                    id: mapped_vid,
                    name: orig.name.clone(),
                    ty: self.lower_ty(&orig.ty, subst, orig.span),
                    is_mut: orig.is_mut,
                    span: orig.span,
                });
            }
        }

        let mut cl_kind = rcl.kind;
        for cap in &mut captures {
            if !is_checked_ty_copy(&cap.ty, &self.structs, &self.enums)
                && expr_consumes_var(
                    &body,
                    cap.inner_var,
                    &self.closures,
                    &self.structs,
                    &self.enums,
                )
            {
                cap.mode = CaptureMode::ByValue;
                cl_kind = ClosureKind::FnOnce;
            }
        }

        let cid = ClosureId(self.closures.len());
        self.closures.push(CheckedClosure {
            id: cid,
            kind: cl_kind,
            is_move: rcl.is_move,
            is_async: rcl.is_async,
            captures,
            params,
            ret_ty,
            locals,
            body,
            span: rcl.span,
        });
        cid
    }
}

fn expr_consumes_var(
    expr: &CheckedExpr,
    target: VarId,
    closures: &[CheckedClosure],
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> bool {
    expr_consumes_var_mode(expr, target, true, closures, structs, enums)
}

fn block_consumes_var(
    block: &CheckedBlock,
    target: VarId,
    closures: &[CheckedClosure],
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> bool {
    for st in &block.stmts {
        match st {
            CheckedStmt::Let(ls) => {
                if let Some(init) = &ls.init
                    && expr_consumes_var_mode(init, target, true, closures, structs, enums)
                {
                    return true;
                }
                if let Some(eb) = &ls.else_branch
                    && block_consumes_var(eb, target, closures, structs, enums)
                {
                    return true;
                }
            }
            CheckedStmt::Expr { expr, has_semi } => {
                let consume = *has_semi && !matches!(expr.kind, CheckedExprKind::Var(_));
                if expr_consumes_var_mode(expr, target, consume, closures, structs, enums) {
                    return true;
                }
            }
        }
    }
    if let Some(tail) = &block.tail_expr {
        expr_consumes_var_mode(tail, target, true, closures, structs, enums)
    } else {
        false
    }
}

fn expr_consumes_var_mode(
    expr: &CheckedExpr,
    target: VarId,
    consume: bool,
    closures: &[CheckedClosure],
    structs: &[CheckedStruct],
    enums: &[CheckedEnum],
) -> bool {
    match &expr.kind {
        CheckedExprKind::Var(vid) => consume && *vid == target,
        CheckedExprKind::Closure(cid) | CheckedExprKind::AsyncBlock(cid) => {
            closures.get(cid.0).is_some_and(|cl| {
                cl.captures
                    .iter()
                    .any(|c| c.outer_var == target && c.mode == CaptureMode::ByValue)
            })
        }
        CheckedExprKind::Tuple(es)
        | CheckedExprKind::Array(es)
        | CheckedExprKind::VecLit(es) => es
            .iter()
            .any(|e| expr_consumes_var_mode(e, target, true, closures, structs, enums)),
        CheckedExprKind::ArrayRepeat { value, .. } => {
            expr_consumes_var_mode(value, target, true, closures, structs, enums)
        }
        CheckedExprKind::VecRepeat { value, count } => {
            expr_consumes_var_mode(value, target, true, closures, structs, enums)
                || expr_consumes_var_mode(count, target, true, closures, structs, enums)
        }
        CheckedExprKind::StructLit { fields, rest, .. } => {
            fields
                .iter()
                .any(|(_, e)| expr_consumes_var_mode(e, target, true, closures, structs, enums))
                || rest.as_ref().is_some_and(|r| {
                    expr_consumes_var_mode(r, target, false, closures, structs, enums)
                })
        }
        CheckedExprKind::CapStructLit { fields, .. } => fields
            .iter()
            .any(|(_, e)| expr_consumes_var_mode(e, target, true, closures, structs, enums)),
        CheckedExprKind::EnumVariantLit { fields, .. } => fields
            .iter()
            .any(|(_, e)| expr_consumes_var_mode(e, target, true, closures, structs, enums)),
        CheckedExprKind::BuiltinVariantLit { fields, .. } => fields
            .iter()
            .any(|(_, e)| expr_consumes_var_mode(e, target, true, closures, structs, enums)),
        CheckedExprKind::Field { base, .. } => {
            let field_copy = is_checked_ty_copy(&expr.ty, structs, enums);
            expr_consumes_var_mode(base, target, consume && !field_copy, closures, structs, enums)
        }
        CheckedExprKind::Index { base, index, .. } => {
            let elem_copy = is_checked_ty_copy(&expr.ty, structs, enums);
            expr_consumes_var_mode(base, target, consume && !elem_copy, closures, structs, enums)
                || expr_consumes_var_mode(index, target, true, closures, structs, enums)
        }
        CheckedExprKind::Unary { op, expr: inner } => match op {
            tine_syntax::ast::UnaryOp::Deref => {
                let inner_copy = is_checked_ty_copy(&expr.ty, structs, enums);
                expr_consumes_var_mode(
                    inner,
                    target,
                    consume && !inner_copy && matches!(inner.ty, CheckedTy::Box(_)),
                    closures,
                    structs,
                    enums,
                )
            }
            _ => expr_consumes_var_mode(inner, target, false, closures, structs, enums),
        },
        CheckedExprKind::Ref { .. } | CheckedExprKind::AutoRef { .. } => false,
        CheckedExprKind::AutoDeref(inner) => {
            if matches!(inner.ty, CheckedTy::Ref { .. }) {
                false
            } else {
                expr_consumes_var_mode(inner, target, consume, closures, structs, enums)
            }
        }
        CheckedExprKind::Unsize { expr: inner, .. }
        | CheckedExprKind::Try { expr: inner, .. }
        | CheckedExprKind::Await(inner) => {
            expr_consumes_var_mode(inner, target, consume, closures, structs, enums)
        }
        CheckedExprKind::Cast { expr: inner, .. } => {
            expr_consumes_var_mode(inner, target, true, closures, structs, enums)
        }
        CheckedExprKind::Binary { op, lhs, rhs } => {
            let c = !op.is_comparison();
            expr_consumes_var_mode(lhs, target, c, closures, structs, enums)
                || expr_consumes_var_mode(rhs, target, c, closures, structs, enums)
        }
        CheckedExprKind::Assign { value, .. } => {
            expr_consumes_var_mode(value, target, true, closures, structs, enums)
        }
        CheckedExprKind::CallFn { args, .. } | CheckedExprKind::CallBuiltin { args, .. } => args
            .iter()
            .any(|a| expr_consumes_var_mode(a, target, true, closures, structs, enums)),
        CheckedExprKind::CallMethod {
            receiver,
            receiver_kind,
            target: mtarget,
            args,
        } => {
            let recv_consume = *receiver_kind == MethodReceiverKind::Value
                && !matches!(
                    mtarget,
                    MethodTarget::Builtin { method, .. } if method == "clone"
                );
            expr_consumes_var_mode(receiver, target, recv_consume, closures, structs, enums)
                || args
                    .iter()
                    .any(|a| expr_consumes_var_mode(a, target, true, closures, structs, enums))
        }
        CheckedExprKind::CallClosure { callee, args, kind } => {
            expr_consumes_var_mode(
                callee,
                target,
                *kind == ClosureKind::FnOnce,
                closures,
                structs,
                enums,
            ) || args
                .iter()
                .any(|a| expr_consumes_var_mode(a, target, true, closures, structs, enums))
        }
        CheckedExprKind::Block(b) => block_consumes_var(b, target, closures, structs, enums),
        CheckedExprKind::If {
            cond,
            then_branch,
            else_branch,
        } => {
            expr_consumes_var_mode(cond, target, false, closures, structs, enums)
                || block_consumes_var(then_branch, target, closures, structs, enums)
                || else_branch
                    .as_ref()
                    .is_some_and(|e| expr_consumes_var_mode(e, target, true, closures, structs, enums))
        }
        CheckedExprKind::IfLet {
            scrutinee,
            then_branch,
            else_branch,
            ..
        } => {
            expr_consumes_var_mode(scrutinee, target, false, closures, structs, enums)
                || block_consumes_var(then_branch, target, closures, structs, enums)
                || else_branch
                    .as_ref()
                    .is_some_and(|e| expr_consumes_var_mode(e, target, true, closures, structs, enums))
        }
        CheckedExprKind::Match {
            scrutinee, arms, ..
        } => {
            expr_consumes_var_mode(scrutinee, target, false, closures, structs, enums)
                || arms.iter().any(|arm| {
                    arm.guard
                        .as_ref()
                        .is_some_and(|g| expr_consumes_var_mode(g, target, false, closures, structs, enums))
                        || expr_consumes_var_mode(&arm.body, target, true, closures, structs, enums)
                })
        }
        CheckedExprKind::While { cond, body, .. } => {
            expr_consumes_var_mode(cond, target, false, closures, structs, enums)
                || block_consumes_var(body, target, closures, structs, enums)
        }
        CheckedExprKind::WhileLet {
            scrutinee, body, ..
        } => {
            expr_consumes_var_mode(scrutinee, target, false, closures, structs, enums)
                || block_consumes_var(body, target, closures, structs, enums)
        }
        CheckedExprKind::Loop { body, .. } => block_consumes_var(body, target, closures, structs, enums),
        CheckedExprKind::For { iter, body, .. } => {
            expr_consumes_var_mode(iter, target, true, closures, structs, enums)
                || block_consumes_var(body, target, closures, structs, enums)
        }
        CheckedExprKind::Break { value, .. } | CheckedExprKind::Return { value } => value
            .as_ref()
            .is_some_and(|v| expr_consumes_var_mode(v, target, true, closures, structs, enums)),
        CheckedExprKind::Matches { expr: inner, guard, .. } => {
            expr_consumes_var_mode(inner, target, false, closures, structs, enums)
                || guard
                    .as_ref()
                    .is_some_and(|g| expr_consumes_var_mode(g, target, false, closures, structs, enums))
        }
        _ => false,
    }
}

fn lower_lit(lit: &InferredLit, ty: &CheckedTy) -> CheckedLit {
    match lit {
        InferredLit::Bool(b) => CheckedLit::Bool(*b),
        InferredLit::Char(c) => CheckedLit::Char(*c),
        InferredLit::Int { val, raw_u128, .. } => match ty {
            CheckedTy::U128 => CheckedLit::UInt(*raw_u128),
            _ => CheckedLit::Int {
                val: *val,
                ty: ty.clone(),
            },
        },
        InferredLit::Float { val, val32 } => match ty {
            CheckedTy::F32 => CheckedLit::Float32(*val32),
            _ => CheckedLit::Float(*val),
        },
        InferredLit::Str(s) => CheckedLit::Str(s.clone()),
        InferredLit::Byte(b) => CheckedLit::Byte(*b),
        InferredLit::ByteStr(bs) => CheckedLit::ByteStr(bs.clone()),
    }
}

fn to_method_recv(rk: crate::generated_caps::ReceiverKind) -> MethodReceiverKind {
    match rk {
        crate::generated_caps::ReceiverKind::None => MethodReceiverKind::None,
        crate::generated_caps::ReceiverKind::Value => MethodReceiverKind::Value,
        crate::generated_caps::ReceiverKind::Ref => MethodReceiverKind::Ref,
        crate::generated_caps::ReceiverKind::RefMut => MethodReceiverKind::RefMut,
    }
}

fn peel_ref_checked(ty: &CheckedTy) -> CheckedTy {
    let mut cur = ty;
    while let CheckedTy::Ref { inner, .. }
    | CheckedTy::Box(inner)
    | CheckedTy::Rc(inner)
    | CheckedTy::RefGuard { inner, .. } = cur
    {
        cur = inner;
    }
    cur.clone()
}

fn collect_ty_vars(tcx: &mut TypeCtx, ty: &InferTy, out: &mut Vec<usize>) {
    match tcx.resolve_deep(ty) {
        InferTy::TyVar(id) => {
            if !out.contains(&id) {
                out.push(id);
            }
        }
        InferTy::Slice(t)
        | InferTy::Vec(t)
        | InferTy::Option(t)
        | InferTy::Box(t)
        | InferTy::Rc(t)
        | InferTy::Weak(t)
        | InferTy::RefCell(t)
        | InferTy::Cell(t)
        | InferTy::BTreeSet(t)
        | InferTy::HashSet(t)
        | InferTy::Range(t)
        | InferTy::RangeInclusive(t)
        | InferTy::Future(t)
        | InferTy::ImplInto(t)
        | InferTy::Array { elem: t, .. }
        | InferTy::Ref { inner: t, .. }
        | InferTy::RefGuard { inner: t, .. }
        | InferTy::Iterator { item: t, .. }
        | InferTy::ImplIter { item: t, .. } => collect_ty_vars(tcx, &t, out),
        InferTy::Result { ok, err } => {
            collect_ty_vars(tcx, &ok, out);
            collect_ty_vars(tcx, &err, out);
        }
        InferTy::BTreeMap { key, val }
        | InferTy::HashMap { key, val }
        | InferTy::MapEntry { key, val, .. } => {
            collect_ty_vars(tcx, &key, out);
            collect_ty_vars(tcx, &val, out);
        }
        InferTy::Tuple(elems) => {
            for e in &elems {
                collect_ty_vars(tcx, e, out);
            }
        }
        InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => {
            for a in &args {
                collect_ty_vars(tcx, a, out);
            }
        }
        InferTy::FnDef { params, ret, .. }
        | InferTy::BuiltinFnDef { params, ret, .. }
        | InferTy::FnPtr { params, ret }
        | InferTy::DynFn { params, ret, .. }
        | InferTy::ImplFn { params, ret, .. }
        | InferTy::Closure { params, ret, .. } => {
            for p in &params {
                collect_ty_vars(tcx, p, out);
            }
            collect_ty_vars(tcx, &ret, out);
        }
        InferTy::GenericParam { .. }
        | InferTy::SelfTy
        | InferTy::Bool
        | InferTy::Char
        | InferTy::I8
        | InferTy::I16
        | InferTy::I32
        | InferTy::IntVar(_)
        | InferTy::I64
        | InferTy::I128
        | InferTy::Isize
        | InferTy::U8
        | InferTy::U16
        | InferTy::U32
        | InferTy::U64
        | InferTy::U128
        | InferTy::Usize
        | InferTy::F32
        | InferTy::F64
        | InferTy::FloatVar(_)
        | InferTy::Unit
        | InferTy::Never
        | InferTy::Str
        | InferTy::String
        | InferTy::Ordering
        | InferTy::BorrowError
        | InferTy::BorrowMutError
        | InferTy::Cap(_)
        | InferTy::TineError
        | InferTy::JsonValue
        | InferTy::Regex
        | InferTy::RegexMatch
        | InferTy::Captures
        | InferTy::DiffLine
        | InferTy::DiffTag
        | InferTy::FmtFormatter
        | InferTy::FmtError
        | InferTy::FmtAlignment
        | InferTy::FmtDebugStruct
        | InferTy::FmtDebugTuple
        | InferTy::FmtDebugList
        | InferTy::FmtDebugSet
        | InferTy::FmtDebugMap
        | InferTy::DynError
        | InferTy::DynTrait { .. }
        | InferTy::Error => {}
    }
}

fn collect_pat_binding_ty_vars(
    tcx: &mut TypeCtx,
    pat: &InferredPat,
    out: &mut Vec<(Option<String>, Span, Vec<usize>)>,
) {
    match &pat.kind {
        InferredPatKind::Binding {
            name, subpat, ..
        } => {
            let mut vars = Vec::new();
            collect_ty_vars(tcx, &pat.ty, &mut vars);
            if !vars.is_empty() {
                out.push((Some(name.clone()), pat.span, vars));
            }
            if let Some(sp) = subpat {
                collect_pat_binding_ty_vars(tcx, sp, out);
            }
        }
        InferredPatKind::Tuple(ps) | InferredPatKind::Slice(ps) | InferredPatKind::Or(ps) => {
            for p in ps {
                collect_pat_binding_ty_vars(tcx, p, out);
            }
        }
        InferredPatKind::Struct { fields, .. } | InferredPatKind::EnumVariant { fields, .. } => {
            for (_, p) in fields {
                collect_pat_binding_ty_vars(tcx, p, out);
            }
        }
        InferredPatKind::CapStruct { fields, .. } => {
            for (_, p) in fields {
                collect_pat_binding_ty_vars(tcx, p, out);
            }
        }
        InferredPatKind::BuiltinVariant { fields, .. } => {
            for (_, p) in fields {
                collect_pat_binding_ty_vars(tcx, p, out);
            }
        }
        InferredPatKind::Ref { pat: inner, .. } => {
            collect_pat_binding_ty_vars(tcx, inner, out);
        }
        InferredPatKind::Range { start, end, .. } => {
            if let Some(s) = start {
                collect_pat_binding_ty_vars(tcx, s, out);
            }
            if let Some(e) = end {
                collect_pat_binding_ty_vars(tcx, e, out);
            }
        }
        InferredPatKind::Wildcard | InferredPatKind::Rest | InferredPatKind::Lit { .. } => {}
    }
}

fn first_binding_name(pat: &InferredPat) -> Option<String> {
    match &pat.kind {
        InferredPatKind::Binding { name, .. } => Some(name.clone()),
        InferredPatKind::Tuple(ps) | InferredPatKind::Slice(ps) | InferredPatKind::Or(ps) => {
            ps.iter().find_map(first_binding_name)
        }
        InferredPatKind::Struct { fields, .. } | InferredPatKind::EnumVariant { fields, .. } => {
            fields.iter().find_map(|(_, p)| first_binding_name(p))
        }
        InferredPatKind::CapStruct { fields, .. } => {
            fields.iter().find_map(|(_, p)| first_binding_name(p))
        }
        InferredPatKind::BuiltinVariant { fields, .. } => {
            fields.iter().find_map(|(_, p)| first_binding_name(p))
        }
        InferredPatKind::Ref { pat: inner, .. } => first_binding_name(inner),
        _ => None,
    }
}

fn expr_originates_from_json(expr: &InferredExpr) -> bool {
    match &expr.kind {
        InferredExprKind::CallBuiltin { path, .. } => {
            path == "from_json"
                || path == "from_json_str"
                || path.ends_with("::from_json")
                || path.ends_with("::from_json_str")
        }
        InferredExprKind::Try { expr: inner, .. }
        | InferredExprKind::Await(inner)
        | InferredExprKind::AutoRef { expr: inner, .. }
        | InferredExprKind::AutoDeref(inner)
        | InferredExprKind::Ref { expr: inner, .. }
        | InferredExprKind::Unsize { expr: inner, .. }
        | InferredExprKind::Cast { expr: inner, .. } => expr_originates_from_json(inner),
        InferredExprKind::CallMethod { receiver, .. } => expr_originates_from_json(receiver),
        InferredExprKind::Block(b) => b.tail_expr.as_deref().is_some_and(expr_originates_from_json),
        InferredExprKind::If {
            then_branch,
            else_branch,
            ..
        } => {
            then_branch
                .tail_expr
                .as_deref()
                .is_some_and(expr_originates_from_json)
                || else_branch.as_deref().is_some_and(expr_originates_from_json)
        }
        InferredExprKind::IfLet {
            then_branch,
            else_branch,
            ..
        } => {
            then_branch
                .tail_expr
                .as_deref()
                .is_some_and(expr_originates_from_json)
                || else_branch.as_deref().is_some_and(expr_originates_from_json)
        }
        InferredExprKind::Match {
            scrutinee, arms, ..
        } => expr_originates_from_json(scrutinee)
            || arms.iter().any(|a| expr_originates_from_json(&a.body)),
        _ => false,
    }
}

fn format_checked_tys(tys: &[CheckedTy]) -> String {
    tys.iter()
        .map(|t| format!("{t:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn check_exhaustiveness_program(program: &CheckedProgram, diags: &mut Vec<Diagnostic>) {
    for f in &program.functions {
        for p in &f.params {
            if !is_irrefutable(&p.pat, &p.ty, &program.structs, &program.enums) {
                diags.push(Diagnostic::new(
                    "T0121",
                    "refutable pattern in function parameter",
                    p.span,
                ));
            }
        }
        check_exhaust_block(&f.body, program, diags);
    }
    for c in &program.closures {
        for p in &c.params {
            if !is_irrefutable(&p.pat, &p.ty, &program.structs, &program.enums) {
                diags.push(Diagnostic::new(
                    "T0121",
                    "refutable pattern in closure parameter",
                    p.span,
                ));
            }
        }
        check_exhaust_expr(&c.body, program, diags);
    }
}

fn check_exhaust_block(block: &CheckedBlock, program: &CheckedProgram, diags: &mut Vec<Diagnostic>) {
    for stmt in &block.stmts {
        match stmt {
            CheckedStmt::Let(ls) => {
                if ls.else_branch.is_none()
                    && !is_irrefutable(&ls.pat, &ls.ty, &program.structs, &program.enums)
                {
                    diags.push(
                        Diagnostic::new(
                            "T0121",
                            "refutable pattern in local `let` binding",
                            ls.pat.span,
                        )
                        .with_help("use `if let`, `match`, or `let ... else { ... }`"),
                    );
                }
                if let Some(init) = &ls.init {
                    check_exhaust_expr(init, program, diags);
                }
                if let Some(eb) = &ls.else_branch {
                    check_exhaust_block(eb, program, diags);
                }
            }
            CheckedStmt::Expr { expr, .. } => check_exhaust_expr(expr, program, diags),
        }
    }
    if let Some(tail) = &block.tail_expr {
        check_exhaust_expr(tail, program, diags);
    }
}

fn check_exhaust_expr(expr: &CheckedExpr, program: &CheckedProgram, diags: &mut Vec<Diagnostic>) {
    match &expr.kind {
        CheckedExprKind::Match { scrutinee, arms } => {
            check_exhaust_expr(scrutinee, program, diags);
            check_match_exhaustiveness(
                &scrutinee.ty,
                arms,
                &program.structs,
                &program.enums,
                expr.span,
                diags,
            );
            for arm in arms {
                if let Some(g) = &arm.guard {
                    check_exhaust_expr(g, program, diags);
                }
                check_exhaust_expr(&arm.body, program, diags);
            }
        }
        CheckedExprKind::For { pat, iter, body, .. } => {
            if !is_irrefutable(pat, &pat.ty, &program.structs, &program.enums) {
                diags.push(Diagnostic::new(
                    "T0121",
                    "refutable pattern in `for` loop binding",
                    pat.span,
                ));
            }
            check_exhaust_expr(iter, program, diags);
            check_exhaust_block(body, program, diags);
        }
        CheckedExprKind::Block(b) | CheckedExprKind::Loop { body: b, .. } => {
            check_exhaust_block(b, program, diags);
        }
        CheckedExprKind::If {
            cond,
            then_branch,
            else_branch,
        } => {
            check_exhaust_expr(cond, program, diags);
            check_exhaust_block(then_branch, program, diags);
            if let Some(eb) = else_branch {
                check_exhaust_expr(eb, program, diags);
            }
        }
        CheckedExprKind::IfLet {
            scrutinee,
            then_branch,
            else_branch,
            ..
        } => {
            check_exhaust_expr(scrutinee, program, diags);
            check_exhaust_block(then_branch, program, diags);
            if let Some(eb) = else_branch {
                check_exhaust_expr(eb, program, diags);
            }
        }
        CheckedExprKind::Let { scrutinee, .. } => {
            check_exhaust_expr(scrutinee, program, diags);
        }
        CheckedExprKind::While { cond, body, .. } => {
            check_exhaust_expr(cond, program, diags);
            check_exhaust_block(body, program, diags);
        }
        CheckedExprKind::WhileLet {
            scrutinee, body, ..
        } => {
            check_exhaust_expr(scrutinee, program, diags);
            check_exhaust_block(body, program, diags);
        }
        CheckedExprKind::Tuple(es) | CheckedExprKind::Array(es) | CheckedExprKind::VecLit(es) => {
            for e in es {
                check_exhaust_expr(e, program, diags);
            }
        }
        CheckedExprKind::CallFn { args, .. } | CheckedExprKind::CallBuiltin { args, .. } => {
            for a in args {
                check_exhaust_expr(a, program, diags);
            }
        }
        CheckedExprKind::CallMethod { receiver, args, .. } => {
            check_exhaust_expr(receiver, program, diags);
            for a in args {
                check_exhaust_expr(a, program, diags);
            }
        }
        CheckedExprKind::CallClosure { callee, args, .. } => {
            check_exhaust_expr(callee, program, diags);
            for a in args {
                check_exhaust_expr(a, program, diags);
            }
        }
        CheckedExprKind::Field { base, .. }
        | CheckedExprKind::Unary { expr: base, .. }
        | CheckedExprKind::Ref { expr: base, .. }
        | CheckedExprKind::AutoRef { expr: base, .. }
        | CheckedExprKind::AutoDeref(base)
        | CheckedExprKind::Unsize { expr: base, .. }
        | CheckedExprKind::Cast { expr: base, .. }
        | CheckedExprKind::Try { expr: base, .. }
        | CheckedExprKind::Await(base) => check_exhaust_expr(base, program, diags),
        CheckedExprKind::Binary { lhs, rhs, .. } => {
            check_exhaust_expr(lhs, program, diags);
            check_exhaust_expr(rhs, program, diags);
        }
        CheckedExprKind::Assign { target, value, .. } => {
            check_exhaust_expr(target, program, diags);
            check_exhaust_expr(value, program, diags);
        }
        CheckedExprKind::Index { base, index, .. } => {
            check_exhaust_expr(base, program, diags);
            check_exhaust_expr(index, program, diags);
        }
        CheckedExprKind::Break { value: Some(v), .. }
        | CheckedExprKind::Return { value: Some(v) } => check_exhaust_expr(v, program, diags),
        CheckedExprKind::Matches { expr: e, guard, .. } => {
            check_exhaust_expr(e, program, diags);
            if let Some(g) = guard {
                check_exhaust_expr(g, program, diags);
            }
        }
        CheckedExprKind::AssertMatches {
            expr: e,
            guard,
            message,
            ..
        } => {
            check_exhaust_expr(e, program, diags);
            if let Some(g) = guard {
                check_exhaust_expr(g, program, diags);
            }
            if let Some((_, args)) = message {
                for a in args {
                    check_exhaust_expr(&a.expr, program, diags);
                }
            }
        }
        CheckedExprKind::Closure(cid) | CheckedExprKind::AsyncBlock(cid) => {
            if let Some(cl) = program.closures.get(cid.0).cloned() {
                check_exhaust_expr(&cl.body, program, diags);
            }
        }
        _ => {}
    }
}

fn find_entrypoint_id(inferred: &InferredProgram, program: &CheckedProgram) -> Option<FnId> {
    let raw_fid = inferred.raw.modules[ModuleId(0).0].fns.get("run").map(|(id, _)| *id)?;
    program
        .functions
        .iter()
        .find(|f| f.name == "run" && f.span == inferred.raw.fns[raw_fid.0].span)
        .map(|f| f.id)
}

fn verify_entrypoint(
    inferred: &InferredProgram,
    program: &CheckedProgram,
    diags: &mut Vec<Diagnostic>,
) -> Option<FnId> {
    let Some(fid) = find_entrypoint_id(inferred, program) else {
        diags.push(
            Diagnostic::new(
                "T0130",
                "missing required entrypoint `pub async fn run(cx: Cx) -> Result<()>`",
                Span::dummy(),
            )
            .with_help("define `pub async fn run(cx: Cx) -> Result<()>` at crate root"),
        );
        return None;
    };
    let f = &program.functions[fid.0];
    let raw_f = inferred
        .raw
        .fns
        .iter()
        .find(|rf| rf.module_id == ModuleId(0) && rf.name == "run")
        .unwrap();

    let expected_ret = CheckedTy::Result {
        ok: Box::new(CheckedTy::Unit),
        err: Box::new(CheckedTy::TineError),
    };
    let sig_ok = f.is_pub
        && f.is_async
        && raw_f.generic_params.is_empty()
        && f.params.len() == 1
        && f.params[0].ty == CheckedTy::Cap(CapTyKind::Cx)
        && f.ret_ty == expected_ret;

    if !sig_ok {
        diags.push(
            Diagnostic::new(
                "T0130",
                "entrypoint `run` must have exact signature `pub async fn run(cx: Cx) -> Result<()>`",
                f.span,
            )
            .with_help("update `run` to `pub async fn run(cx: Cx) -> Result<()>`"),
        );
    }
    Some(fid)
}

fn checked_ty_contains_opaque(ty: &CheckedTy) -> bool {
    match ty {
        CheckedTy::OpaqueParam { .. } => true,
        CheckedTy::Ref { inner, .. }
        | CheckedTy::Slice(inner)
        | CheckedTy::Array { elem: inner, .. }
        | CheckedTy::Vec(inner)
        | CheckedTy::Option(inner)
        | CheckedTy::Box(inner)
        | CheckedTy::Rc(inner)
        | CheckedTy::Weak(inner)
        | CheckedTy::RefCell(inner)
        | CheckedTy::Cell(inner)
        | CheckedTy::RefGuard { inner, .. }
        | CheckedTy::BTreeSet(inner)
        | CheckedTy::HashSet(inner)
        | CheckedTy::Range(inner)
        | CheckedTy::RangeInclusive(inner)
        | CheckedTy::Iterator { item: inner, .. }
        | CheckedTy::Future(inner) => checked_ty_contains_opaque(inner),
        CheckedTy::Result { ok, err } => {
            checked_ty_contains_opaque(ok) || checked_ty_contains_opaque(err)
        }
        CheckedTy::BTreeMap { key, val }
        | CheckedTy::HashMap { key, val }
        | CheckedTy::MapEntry { key, val, .. } => {
            checked_ty_contains_opaque(key) || checked_ty_contains_opaque(val)
        }
        CheckedTy::Tuple(ts) => ts.iter().any(checked_ty_contains_opaque),
        CheckedTy::FnPtr { params, ret } | CheckedTy::Closure { params, ret, .. } => {
            params.iter().any(checked_ty_contains_opaque) || checked_ty_contains_opaque(ret)
        }
        _ => false,
    }
}

fn remap_closure_ids_in_ty(ty: &CheckedTy, map: &BTreeMap<RawClosureId, ClosureId>) -> CheckedTy {
    if map.is_empty() {
        return ty.clone();
    }
    match ty {
        CheckedTy::Closure { id, params, ret } => CheckedTy::Closure {
            id: map.get(&RawClosureId(id.0)).copied().unwrap_or(*id),
            params: params
                .iter()
                .map(|p| remap_closure_ids_in_ty(p, map))
                .collect(),
            ret: Box::new(remap_closure_ids_in_ty(ret, map)),
        },
        CheckedTy::FnPtr { params, ret } => CheckedTy::FnPtr {
            params: params
                .iter()
                .map(|p| remap_closure_ids_in_ty(p, map))
                .collect(),
            ret: Box::new(remap_closure_ids_in_ty(ret, map)),
        },
        CheckedTy::Ref { is_mut, inner } => CheckedTy::Ref {
            is_mut: *is_mut,
            inner: Box::new(remap_closure_ids_in_ty(inner, map)),
        },
        CheckedTy::Slice(t) => CheckedTy::Slice(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Array { elem, len } => CheckedTy::Array {
            elem: Box::new(remap_closure_ids_in_ty(elem, map)),
            len: *len,
        },
        CheckedTy::Box(t) => CheckedTy::Box(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Rc(t) => CheckedTy::Rc(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Weak(t) => CheckedTy::Weak(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::RefCell(t) => CheckedTy::RefCell(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Cell(t) => CheckedTy::Cell(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::RefGuard { mut_borrow, inner } => CheckedTy::RefGuard {
            mut_borrow: *mut_borrow,
            inner: Box::new(remap_closure_ids_in_ty(inner, map)),
        },
        CheckedTy::Option(t) => CheckedTy::Option(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Vec(t) => CheckedTy::Vec(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::BTreeSet(t) => CheckedTy::BTreeSet(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::HashSet(t) => CheckedTy::HashSet(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Range(t) => CheckedTy::Range(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::RangeInclusive(t) => {
            CheckedTy::RangeInclusive(Box::new(remap_closure_ids_in_ty(t, map)))
        }
        CheckedTy::Future(t) => CheckedTy::Future(Box::new(remap_closure_ids_in_ty(t, map))),
        CheckedTy::Iterator { item, kind } => CheckedTy::Iterator {
            item: Box::new(remap_closure_ids_in_ty(item, map)),
            kind: kind.clone(),
        },
        CheckedTy::BTreeMap { key, val } => CheckedTy::BTreeMap {
            key: Box::new(remap_closure_ids_in_ty(key, map)),
            val: Box::new(remap_closure_ids_in_ty(val, map)),
        },
        CheckedTy::HashMap { key, val } => CheckedTy::HashMap {
            key: Box::new(remap_closure_ids_in_ty(key, map)),
            val: Box::new(remap_closure_ids_in_ty(val, map)),
        },
        CheckedTy::MapEntry { key, val, is_btree } => CheckedTy::MapEntry {
            key: Box::new(remap_closure_ids_in_ty(key, map)),
            val: Box::new(remap_closure_ids_in_ty(val, map)),
            is_btree: *is_btree,
        },
        CheckedTy::Tuple(ts) => CheckedTy::Tuple(
            ts.iter()
                .map(|t| remap_closure_ids_in_ty(t, map))
                .collect(),
        ),
        CheckedTy::Result { ok, err } => CheckedTy::Result {
            ok: Box::new(remap_closure_ids_in_ty(ok, map)),
            err: Box::new(remap_closure_ids_in_ty(err, map)),
        },
        _ => ty.clone(),
    }
}


