use std::collections::{BTreeMap, BTreeSet};
use tine_proto::CapProfile;
use tine_syntax::Span;
use tine_syntax::ast::{
    self, ArrayKind, BinOp, Block, Expr, FormatArg, GenericArg, Lit, MacroArgs, MacroCall, Pat,
    Path, PathArgs, Stmt, UnaryOp,
};

use crate::diag::Diagnostic;
use crate::format::{FormatPlaceholderTarget, parse_format_template};
use crate::generated_caps::ReceiverKind;
use crate::hir::{
    BuiltinVariantKind, CapTyKind, ClosureKind, DeriveKind, FormatMacroKind, FormatMode,
    FormatSpec, IndexKind, IterKind, MethodReceiverKind, PanicKind, TryKind,
};
use crate::resolve::{
    BuiltinTypeTarget, BuiltinVariantRef, MethodOwnerKey, ModuleId, RawConstId, RawFnDef,
    RawGenericParam, RawStructKind, ResolvedModTarget, ResolvedProgram, ResolvedTraitTarget,
    ResolvedTypeTarget, ResolvedValueTarget, lookup_builtin_enum_variant,
    lookup_builtin_type_name,
};
use crate::types::{
    BuiltinTrait, InferTy, RawClosureId, RawEnumId, RawFnId, RawStructId, RawTraitId, TypeCtx,
    builtins, format_infer_ty, substitute_infer_ty,
};

/// Pre-monomorphization typed IR produced by [`infer_program`].
pub struct InferredProgram {
    pub raw: ResolvedProgram,
    pub tcx: TypeCtx,
    pub fn_bodies: BTreeMap<RawFnId, InferredFnBody>,
    pub closures: Vec<InferredClosure>,
    pub const_exprs: BTreeMap<RawConstId, InferredExpr>,
}

#[derive(Debug, Clone)]
pub struct InferredLocal {
    pub id: usize,
    pub name: String,
    pub ty: InferTy,
    pub is_mut: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct InferredCapture {
    pub outer_var: usize,
    pub inner_var: usize,
    pub name: String,
    pub ty: InferTy,
    pub is_mut_borrow: bool,
    pub is_by_value: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct InferredClosure {
    pub id: RawClosureId,
    pub owner_fn: RawFnId,
    pub kind: ClosureKind,
    pub is_move: bool,
    pub is_async: bool,
    pub captures: Vec<InferredCapture>,
    pub params: Vec<(usize, String, InferTy, bool, InferredPat, Span)>,
    pub ret_ty: InferTy,
    pub locals: Vec<InferredLocal>,
    pub body: InferredExpr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct InferredFnBody {
    pub fn_id: RawFnId,
    pub params: Vec<(usize, String, InferTy, bool, InferredPat, Span)>,
    pub ret_ty: InferTy,
    pub locals: Vec<InferredLocal>,
    pub body: InferredBlock,
}

#[derive(Debug, Clone)]
pub struct InferredBlock {
    pub label: Option<String>,
    pub stmts: Vec<InferredStmt>,
    pub tail_expr: Option<Box<InferredExpr>>,
    pub ty: InferTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum InferredStmt {
    Let {
        pat: InferredPat,
        ty: InferTy,
        init: Option<InferredExpr>,
        else_branch: Option<InferredBlock>,
        span: Span,
    },
    Expr {
        expr: InferredExpr,
        has_semi: bool,
    },
}

#[derive(Debug, Clone)]
pub struct InferredExpr {
    pub kind: InferredExprKind,
    pub ty: InferTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum InferredLit {
    Bool(bool),
    Char(char),
    Int { val: i128, raw_u128: u128, is_neg: bool },
    Float { val: f64, val32: f32 },
    Str(String),
    Byte(u8),
    ByteStr(Vec<u8>),
}

#[derive(Debug, Clone)]
pub enum InferredMethodTarget {
    Fn {
        fn_id: RawFnId,
        type_args: Vec<InferTy>,
    },
    TraitMethod {
        trait_id: RawTraitId,
        method_idx: usize,
        self_ty: InferTy,
        method_name: String,
    },
    GenericBoundMethod {
        param_index: usize,
        trait_target: ResolvedTraitTarget,
        method_name: String,
    },
    CapMethod {
        cap_type: String,
        method: String,
        is_async: bool,
        host_method: Option<String>,
    },
    Builtin {
        owner: String,
        method: String,
        type_args: Vec<InferTy>,
    },
    DynFnCall {
        kind: ClosureKind,
        params: Vec<InferTy>,
        ret: InferTy,
    },
}

#[derive(Debug, Clone)]
pub enum InferredUnsize {
    BoxToDyn {
        trait_id: RawTraitId,
        concrete_ty: InferTy,
    },
    BoxToDynFn {
        kind: ClosureKind,
        params: Vec<InferTy>,
        ret: InferTy,
        concrete_ty: InferTy,
    },
    UpcastDynFn {
        from_kind: ClosureKind,
        to_kind: ClosureKind,
        params: Vec<InferTy>,
        ret: InferTy,
    },
    ArrayToSlice,
    DerefStr,
    DerefSlice,
    RefMutToRef,
    ToDynError,
}

#[derive(Debug, Clone)]
pub struct InferredFormatArg {
    pub name: Option<String>,
    pub expr: InferredExpr,
    pub is_captured: bool,
    pub spec: FormatSpec,
}

#[derive(Debug, Clone)]
pub enum InferredExprKind {
    Lit(InferredLit),
    Var(usize),
    Const(RawConstId),
    FnRef {
        fn_id: RawFnId,
        type_args: Vec<InferTy>,
    },
    BuiltinFnRef {
        path: String,
        type_args: Vec<InferTy>,
    },
    Tuple(Vec<InferredExpr>),
    Array(Vec<InferredExpr>),
    ArrayRepeat {
        value: Box<InferredExpr>,
        count: usize,
    },
    StructLit {
        struct_id: RawStructId,
        type_args: Vec<InferTy>,
        fields: Vec<(usize, InferredExpr)>,
        rest: Option<Box<InferredExpr>>,
    },
    CapStructLit {
        cap_type: CapTyKind,
        fields: Vec<(String, InferredExpr)>,
    },
    EnumVariantLit {
        enum_id: RawEnumId,
        type_args: Vec<InferTy>,
        variant_idx: usize,
        fields: Vec<(usize, InferredExpr)>,
    },
    BuiltinVariantLit {
        kind: BuiltinVariantKind,
        fields: Vec<(Option<String>, InferredExpr)>,
    },
    Field {
        base: Box<InferredExpr>,
        field_name: String,
        field_idx: Option<usize>,
    },
    Index {
        base: Box<InferredExpr>,
        index: Box<InferredExpr>,
        kind: IndexKind,
    },
    Unary {
        op: UnaryOp,
        expr: Box<InferredExpr>,
    },
    Ref {
        is_mut: bool,
        expr: Box<InferredExpr>,
    },
    AutoRef {
        is_mut: bool,
        expr: Box<InferredExpr>,
    },
    AutoDeref(Box<InferredExpr>),
    Unsize {
        expr: Box<InferredExpr>,
        kind: InferredUnsize,
    },
    Binary {
        op: BinOp,
        lhs: Box<InferredExpr>,
        rhs: Box<InferredExpr>,
    },
    Assign {
        target: Box<InferredExpr>,
        op: Option<BinOp>,
        value: Box<InferredExpr>,
    },
    Cast {
        expr: Box<InferredExpr>,
        target_ty: InferTy,
    },
    Try {
        expr: Box<InferredExpr>,
        kind: TryKind,
    },
    Await(Box<InferredExpr>),
    CallFn {
        fn_id: RawFnId,
        type_args: Vec<InferTy>,
        args: Vec<InferredExpr>,
    },
    CallBuiltin {
        path: String,
        args: Vec<InferredExpr>,
        type_args: Vec<InferTy>,
    },
    CallMethod {
        receiver: Box<InferredExpr>,
        receiver_kind: MethodReceiverKind,
        target: InferredMethodTarget,
        args: Vec<InferredExpr>,
    },
    CallClosure {
        callee: Box<InferredExpr>,
        args: Vec<InferredExpr>,
        kind: Option<ClosureKind>,
    },
    Closure(RawClosureId),
    AsyncBlock(RawClosureId),
    Range {
        start: Option<Box<InferredExpr>>,
        end: Option<Box<InferredExpr>>,
        inclusive: bool,
    },
    Block(InferredBlock),
    If {
        cond: Box<InferredExpr>,
        then_branch: InferredBlock,
        else_branch: Option<Box<InferredExpr>>,
    },
    IfLet {
        pat: InferredPat,
        scrutinee: Box<InferredExpr>,
        then_branch: InferredBlock,
        else_branch: Option<Box<InferredExpr>>,
    },
    Let {
        pat: InferredPat,
        scrutinee: Box<InferredExpr>,
    },
    Match {
        scrutinee: Box<InferredExpr>,
        arms: Vec<InferredMatchArm>,
    },
    Loop {
        label: Option<String>,
        body: InferredBlock,
    },
    While {
        label: Option<String>,
        cond: Box<InferredExpr>,
        body: InferredBlock,
    },
    WhileLet {
        label: Option<String>,
        pat: InferredPat,
        scrutinee: Box<InferredExpr>,
        body: InferredBlock,
    },
    For {
        label: Option<String>,
        pat: InferredPat,
        iter: Box<InferredExpr>,
        body: InferredBlock,
    },
    Break {
        label: Option<String>,
        value: Option<Box<InferredExpr>>,
    },
    Continue {
        label: Option<String>,
    },
    Return {
        value: Option<Box<InferredExpr>>,
    },
    VecLit(Vec<InferredExpr>),
    VecRepeat {
        value: Box<InferredExpr>,
        count: Box<InferredExpr>,
    },
    Matches {
        expr: Box<InferredExpr>,
        pat: InferredPat,
        guard: Option<Box<InferredExpr>>,
    },
    FormatCall {
        kind: FormatMacroKind,
        writer: Option<Box<InferredExpr>>,
        template: crate::hir::CheckedFormatTemplate,
        args: Vec<InferredFormatArg>,
    },
    Assert {
        cond: Box<InferredExpr>,
        message: Option<(crate::hir::CheckedFormatTemplate, Vec<InferredFormatArg>)>,
    },
    AssertEq {
        negate: bool,
        left: Box<InferredExpr>,
        right: Box<InferredExpr>,
        message: Option<(crate::hir::CheckedFormatTemplate, Vec<InferredFormatArg>)>,
    },
    AssertMatches {
        expr: Box<InferredExpr>,
        pat: InferredPat,
        guard: Option<Box<InferredExpr>>,
        pat_text: String,
        message: Option<(crate::hir::CheckedFormatTemplate, Vec<InferredFormatArg>)>,
    },
    Panic {
        kind: PanicKind,
        message: Option<(crate::hir::CheckedFormatTemplate, Vec<InferredFormatArg>)>,
    },
}

#[derive(Debug, Clone)]
pub struct InferredMatchArm {
    pub pat: InferredPat,
    pub guard: Option<InferredExpr>,
    pub body: InferredExpr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct InferredPat {
    pub kind: InferredPatKind,
    pub ty: InferTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum InferredPatKind {
    Wildcard,
    Binding {
        var_id: usize,
        name: String,
        is_mut: bool,
        by_ref: Option<bool>,
        subpat: Option<Box<InferredPat>>,
    },
    Lit {
        lit: InferredLit,
    },
    Tuple(Vec<InferredPat>),
    Slice(Vec<InferredPat>),
    Struct {
        struct_id: RawStructId,
        fields: Vec<(usize, InferredPat)>,
        has_rest: bool,
    },
    CapStruct {
        cap_type: CapTyKind,
        fields: Vec<(String, InferredPat)>,
        has_rest: bool,
    },
    EnumVariant {
        enum_id: RawEnumId,
        variant_idx: usize,
        fields: Vec<(usize, InferredPat)>,
        has_rest: bool,
    },
    BuiltinVariant {
        kind: BuiltinVariantKind,
        fields: Vec<(Option<String>, InferredPat)>,
        has_rest: bool,
    },
    Or(Vec<InferredPat>),
    Rest,
    Range {
        start: Option<Box<InferredPat>>,
        end: Option<Box<InferredPat>>,
        inclusive: bool,
    },
    Ref {
        is_mut: bool,
        pat: Box<InferredPat>,
    },
}

enum Obligation {
    BuiltinTrait {
        ty: InferTy,
        tr: BuiltinTrait,
        span: Span,
    },
    UserTrait {
        ty: InferTy,
        trait_id: RawTraitId,
        span: Span,
    },
    FnTraitCall {
        callee_ty: InferTy,
        arg_tys: Vec<InferTy>,
        ret_ty: InferTy,
        span: Span,
    },
    FnTraitBound {
        ty: InferTy,
        req_kind: ClosureKind,
        params: Vec<InferTy>,
        ret: InferTy,
        span: Span,
    },
    FormatMode {
        ty: InferTy,
        mode: FormatMode,
        span: Span,
    },
    Collect {
        item_ty: InferTy,
        target_ty: InferTy,
        span: Span,
    },
    Sum {
        item_ty: InferTy,
        target_ty: InferTy,
        span: Span,
    },
    Parse {
        target_ty: InferTy,
        span: Span,
    },
    MapKeyLookup {
        map_key: InferTy,
        lookup_ty: InferTy,
        span: Span,
    },
    IntRange {
        val: u128,
        is_neg: bool,
        ty: InferTy,
        span: Span,
    },
    FloatRange {
        value_str: String,
        f64_ok: bool,
        ty: InferTy,
        span: Span,
    },
    FromConversion {
        from: InferTy,
        into: InferTy,
        span: Span,
    },
    JoinTarget {
        elem_ty: InferTy,
        span: Span,
    },
    Cast {
        from: InferTy,
        to: InferTy,
        span: Span,
    },
    MapSetKey {
        ty: InferTy,
        is_btree: bool,
        span: Span,
    },
}

#[derive(Clone)]
struct LocalBinding {
    var_id: usize,
    ty: InferTy,
    is_mut: bool,
    closure_depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BreakKind {
    Loop,
    Block,
    WhileOrFor,
}

struct BreakTarget {
    label: Option<String>,
    kind: BreakKind,
    result_ty: InferTy,
}

struct ClosureScopeState {
    owner_fn: RawFnId,
    locals: Vec<InferredLocal>,
    next_var_id: usize,
    captures: Vec<InferredCapture>,
    capture_map: BTreeMap<usize, usize>, // outer_var -> inner_var
    is_move: bool,
    kind: ClosureKind,
}

pub fn infer_program(raw: ResolvedProgram, diags: &mut Vec<Diagnostic>) -> InferredProgram {
    infer_program_with_profile(raw, CapProfile::default(), diags)
}

pub fn infer_program_with_profile(
    raw: ResolvedProgram,
    profile: CapProfile,
    diags: &mut Vec<Diagnostic>,
) -> InferredProgram {
    let mut tcx = TypeCtx::new();
    let mut fn_bodies = BTreeMap::new();
    let mut closures = Vec::new();
    let mut const_exprs = BTreeMap::new();
    let mut reported_disabled_caps: BTreeSet<String> = BTreeSet::new();

    for idx in 0..raw.consts.len() {
        let Some(ref expr) = raw.consts[idx].value_expr else {
            continue;
        };
        let (c_id, c_mod_id, c_ty, c_span) = {
            let c = &raw.consts[idx];
            (c.id, c.module_id, c.ty.clone(), c.span)
        };
        let mut bc = BodyChecker::new(
            &raw,
            &mut tcx,
            &mut closures,
            diags,
            &mut reported_disabled_caps,
            profile,
            c_mod_id,
            RawFnId(0),
            Vec::new(),
            None,
            c_ty.clone(),
            None,
            BTreeMap::new(),
        );
        bc.check_map_set_ty_refs(&c_ty, c_span);
        let checked = bc.check_expr_expect(expr, Some(&c_ty));
        bc.coerce_or_unify(&checked.ty, &c_ty, expr.span());
        bc.solve_obligations();
        bc.tcx.default_numeric_vars();
        bc.solve_obligations();
        const_exprs.insert(c_id, checked);
    }

    for idx in 0..raw.fns.len() {
        {
            let f = &raw.fns[idx];
            let f_mod_id = f.module_id;
            let f_id = f.id;
            let f_generics = f.generic_params.clone();
            let f_owner_self = f.owner_self_ty.clone();
            let f_ret_ty = f.ret_ty.clone();
            let f_impl_iter = f.impl_iter_ret.clone();
            let f_assoc_types = f.assoc_types.clone();
            let f_span = f.span;
            let param_checks: Vec<(InferTy, Span)> =
                f.params.iter().map(|p| (p.ty.clone(), p.span)).collect();
            let mut sig_bc = BodyChecker::new(
                &raw,
                &mut tcx,
                &mut closures,
                diags,
                &mut reported_disabled_caps,
                profile,
                f_mod_id,
                f_id,
                f_generics,
                f_owner_self,
                f_ret_ty.clone(),
                f_impl_iter,
                f_assoc_types,
            );
            for (pty, pspan) in param_checks {
                sig_bc.check_map_set_ty_refs(&pty, pspan);
            }
            sig_bc.check_map_set_ty_refs(&f_ret_ty, f_span);
        }
        let Some(ref body_ast) = raw.fns[idx].body else {
            continue;
        };
        let (f_id, f_mod_id, f_generics, f_owner_self, f_ret_ty, f_impl_iter, f_assoc_types) = {
            let f = &raw.fns[idx];
            (
                f.id,
                f.module_id,
                f.generic_params.clone(),
                f.owner_self_ty.clone(),
                f.ret_ty.clone(),
                f.impl_iter_ret.clone(),
                f.assoc_types.clone(),
            )
        };
        let f_params = &raw.fns[idx].params;
        let mut bc = BodyChecker::new(
            &raw,
            &mut tcx,
            &mut closures,
            diags,
            &mut reported_disabled_caps,
            profile,
            f_mod_id,
            f_id,
            f_generics,
            f_owner_self,
            f_ret_ty.clone(),
            f_impl_iter.clone(),
            f_assoc_types,
        );

        let mut params_out = Vec::with_capacity(f_params.len());
        for p in f_params {
            let pat_out = bc.bind_pat(&p.pat, &p.ty, p.is_mut, None, true);
            let var_id = first_pat_var(&pat_out).unwrap_or_else(|| bc.alloc_var(p.name.clone(), p.ty.clone(), p.is_mut, p.span));
            params_out.push((var_id, p.name.clone(), p.ty.clone(), p.is_mut, pat_out, p.span));
        }

        let mut body_out = bc.check_block(body_ast, Some(&f_ret_ty));
        let final_ret_ty = if let Some((_, item_ty)) = &f_impl_iter {
            // Ensure body evaluates to an Iterator with Item == item_ty
            let item = bc.tcx.resolve_deep(&body_out.ty);
            match &item {
                InferTy::Iterator { item: got, .. } | InferTy::ImplIter { item: got, .. } => {
                    bc.unify(got, item_ty, body_ast.span);
                }
                InferTy::Never | InferTy::Error => {}
                other => {
                    bc.emit(
                        "T0105",
                        format!(
                            "expected `impl Iterator<Item = {}>`, found `{}`",
                            format_infer_ty(item_ty),
                            format_infer_ty(other)
                        ),
                        body_ast.span,
                    );
                }
            }
            if matches!(item, InferTy::Iterator { .. }) {
                item
            } else {
                f_ret_ty.clone()
            }
        } else {
            bc.coerce_block_tail(&mut body_out, &f_ret_ty);
            bc.coerce_or_unify(&body_out.ty, &f_ret_ty, body_ast.span);
            f_ret_ty.clone()
        };

        bc.solve_obligations();
        bc.tcx.default_numeric_vars();
        bc.solve_obligations();

        let locals = bc.take_top_locals();
        fn_bodies.insert(
            f_id,
            InferredFnBody {
                fn_id: f_id,
                params: params_out,
                ret_ty: final_ret_ty,
                locals,
                body: body_out,
            },
        );
    }

    validate_derive_field_bounds(&raw, &mut tcx, diags);
    validate_trait_impl_supertraits(&raw, &mut tcx, diags);

    InferredProgram {
        raw,
        tcx,
        fn_bodies,
        closures,
        const_exprs,
    }
}

struct BodyChecker<'a> {
    raw: &'a ResolvedProgram,
    tcx: &'a mut TypeCtx,
    closures: &'a mut Vec<InferredClosure>,
    diags: &'a mut Vec<Diagnostic>,
    reported_disabled_caps: &'a mut BTreeSet<String>,
    profile: CapProfile,
    mod_id: ModuleId,
    fn_id: RawFnId,
    generic_params: Vec<RawGenericParam>,
    self_ty: Option<InferTy>,
    ret_ty: InferTy,
    impl_iter_ret: Option<(usize, InferTy)>,
    impl_iter_concrete: Option<InferTy>,
    assoc_types: BTreeMap<String, InferTy>,
    scopes: Vec<BTreeMap<String, LocalBinding>>,
    top_locals: Vec<InferredLocal>,
    top_next_var: usize,
    closure_stack: Vec<ClosureScopeState>,
    break_stack: Vec<BreakTarget>,
    obligations: Vec<Obligation>,
    reported_ref_map_spans: Vec<Span>,
}

impl<'a> BodyChecker<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        raw: &'a ResolvedProgram,
        tcx: &'a mut TypeCtx,
        closures: &'a mut Vec<InferredClosure>,
        diags: &'a mut Vec<Diagnostic>,
        reported_disabled_caps: &'a mut BTreeSet<String>,
        profile: CapProfile,
        mod_id: ModuleId,
        fn_id: RawFnId,
        generic_params: Vec<RawGenericParam>,
        self_ty: Option<InferTy>,
        ret_ty: InferTy,
        impl_iter_ret: Option<(usize, InferTy)>,
        assoc_types: BTreeMap<String, InferTy>,
    ) -> Self {
        Self {
            raw,
            tcx,
            closures,
            diags,
            reported_disabled_caps,
            profile,
            mod_id,
            fn_id,
            generic_params,
            self_ty,
            ret_ty,
            impl_iter_ret,
            impl_iter_concrete: None,
            assoc_types,
            scopes: vec![BTreeMap::new()],
            top_locals: Vec::new(),
            top_next_var: 0,
            closure_stack: Vec::new(),
            break_stack: Vec::new(),
            obligations: Vec::new(),
            reported_ref_map_spans: Vec::new(),
        }
    }

    fn take_top_locals(&mut self) -> Vec<InferredLocal> {
        std::mem::take(&mut self.top_locals)
    }

    fn cur_closure_depth(&self) -> usize {
        self.closure_stack.len()
    }

    fn alloc_var(&mut self, name: String, ty: InferTy, is_mut: bool, span: Span) -> usize {
        if let Some(cs) = self.closure_stack.last_mut() {
            let id = cs.next_var_id;
            cs.next_var_id += 1;
            cs.locals.push(InferredLocal {
                id,
                name,
                ty,
                is_mut,
                span,
            });
            id
        } else {
            let id = self.top_next_var;
            self.top_next_var += 1;
            self.top_locals.push(InferredLocal {
                id,
                name,
                ty,
                is_mut,
                span,
            });
            id
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn insert_local(&mut self, name: String, ty: InferTy, is_mut: bool, span: Span) -> usize {
        let id = self.alloc_var(name.clone(), ty.clone(), is_mut, span);
        let depth = self.cur_closure_depth();
        if let Some(top) = self.scopes.last_mut() {
            top.insert(
                name,
                LocalBinding {
                    var_id: id,
                    ty,
                    is_mut,
                    closure_depth: depth,
                },
            );
        }
        id
    }

    fn lookup_local(&mut self, name: &str, span: Span) -> Option<(usize, InferTy, bool)> {
        for scope in self.scopes.iter().rev() {
            if let Some(binding) = scope.get(name).cloned() {
                let cur_depth = self.cur_closure_depth();
                if binding.closure_depth == cur_depth {
                    return Some((binding.var_id, binding.ty, binding.is_mut));
                }
                // Captured across closure boundary(ies)!
                return Some(self.capture_through_closures(
                    name,
                    binding.var_id,
                    binding.ty,
                    binding.is_mut,
                    binding.closure_depth,
                    span,
                ));
            }
        }
        None
    }

    fn capture_through_closures(
        &mut self,
        name: &str,
        mut outer_var: usize,
        ty: InferTy,
        is_mut: bool,
        start_depth: usize,
        span: Span,
    ) -> (usize, InferTy, bool) {
        for cs in &mut self.closure_stack[start_depth..] {
            if let Some(&inner) = cs.capture_map.get(&outer_var) {
                outer_var = inner;
                continue;
            }
            let inner_id = cs.next_var_id;
            cs.next_var_id += 1;
            let is_by_value = cs.is_move;
            cs.captures.push(InferredCapture {
                outer_var,
                inner_var: inner_id,
                name: name.to_string(),
                ty: ty.clone(),
                is_mut_borrow: false,
                is_by_value,
                span,
            });
            cs.capture_map.insert(outer_var, inner_id);
            outer_var = inner_id;
        }
        (outer_var, ty, is_mut)
    }

    fn mark_var_mutated(&mut self, var_id: usize) {
        let mut cur = var_id;
        for cs in self.closure_stack.iter_mut().rev() {
            if let Some(cap) = cs.captures.iter_mut().find(|c| c.inner_var == cur) {
                if cs.kind == ClosureKind::Fn {
                    cs.kind = ClosureKind::FnMut;
                }
                if cap.is_by_value {
                    break;
                }
                cap.is_mut_borrow = true;
                cur = cap.outer_var;
            }
        }
    }

    fn emit(&mut self, code: &str, msg: impl Into<String>, span: Span) {
        self.diags.push(Diagnostic::new(code, msg, span));
    }

    fn unify(&mut self, a: &InferTy, b: &InferTy, span: Span) {
        if let Err(err) = self.tcx.unify(a, b) {
            self.emit("T0105", err, span);
        }
    }

    fn coerce_or_unify(&mut self, actual: &InferTy, expected: &InferTy, span: Span) {
        let a = self.tcx.resolve_shallow(actual);
        let e = self.tcx.resolve_shallow(expected);
        if self.can_coerce_without_wrap(&a, &e, span) {
            return;
        }
        self.unify(&a, &e, span);
    }

    fn can_coerce_without_wrap(&mut self, a: &InferTy, e: &InferTy, span: Span) -> bool {
        if matches!(a, InferTy::Never | InferTy::Error) || matches!(e, InferTy::Error) {
            return true;
        }
        match (a, e) {
            (
                InferTy::Ref {
                    is_mut: true,
                    inner: ai,
                },
                InferTy::Ref {
                    is_mut: false,
                    inner: ei,
                },
            ) => self.tcx.unify(ai, ei).is_ok() || self.can_deref_ref(ai, ei),
            (
                InferTy::Ref {
                    is_mut: false,
                    inner: ai,
                },
                InferTy::Ref {
                    is_mut: false,
                    inner: ei,
                },
            ) => self.can_deref_ref(ai, ei),
            (InferTy::Box(inner_a), InferTy::Box(inner_e))
                if matches!(
                    self.tcx.resolve_shallow(inner_e),
                    InferTy::DynTrait { .. } | InferTy::DynFn { .. }
                ) =>
            {
                match self.tcx.resolve_shallow(inner_e) {
                    InferTy::DynTrait { id, .. } => {
                        self.obligations.push(Obligation::UserTrait {
                            ty: (**inner_a).clone(),
                            trait_id: id,
                            span,
                        });
                        true
                    }
                    InferTy::DynFn {
                        kind: exp_kind,
                        params: ep,
                        ret: er,
                    } => {
                        let inner_as = self.tcx.resolve_shallow(inner_a);
                        match inner_as {
                            InferTy::DynFn {
                                kind: act_kind,
                                params: ap,
                                ret: ar,
                            } => {
                                act_kind.can_upcast_to(exp_kind)
                                    && ap.len() == ep.len()
                                    && ap
                                        .iter()
                                        .zip(ep.iter())
                                        .all(|(x, y)| self.tcx.unify(x, y).is_ok())
                                    && self.tcx.unify(&ar, &er).is_ok()
                            }
                            InferTy::Closure {
                                kind: act_kind,
                                params: ap,
                                ret: ar,
                                ..
                            } => {
                                act_kind.can_upcast_to(exp_kind)
                                    && ap.len() == ep.len()
                                    && ap
                                        .iter()
                                        .zip(ep.iter())
                                        .all(|(x, y)| self.tcx.unify(x, y).is_ok())
                                    && self.tcx.unify(&ar, &er).is_ok()
                            }
                            InferTy::FnPtr {
                                params: ap,
                                ret: ar,
                            }
                            | InferTy::FnDef {
                                params: ap,
                                ret: ar,
                                ..
                            } => {
                                ap.len() == ep.len()
                                    && ap
                                        .iter()
                                        .zip(ep.iter())
                                        .all(|(x, y)| self.tcx.unify(x, y).is_ok())
                                    && self.tcx.unify(&ar, &er).is_ok()
                            }
                            InferTy::BuiltinFnDef {
                                params: ap,
                                ret: ar,
                                ..
                            } => {
                                if ap.len() != ep.len() {
                                    false
                                } else if ap.iter().any(|p| matches!(p, InferTy::ImplInto(_))) {
                                    self.try_coerce_builtin_impl_into_fn(
                                        &ap, &ar, &ep, &er, span, false,
                                    )
                                } else {
                                    ap.iter()
                                        .zip(ep.iter())
                                        .all(|(x, y)| self.tcx.unify(x, y).is_ok())
                                        && self.tcx.unify(&ar, &er).is_ok()
                                }
                            }
                            InferTy::TyVar(_) | InferTy::Never | InferTy::Error => true,
                            _ => false,
                        }
                    }
                    _ => false,
                }
            }
            (_, InferTy::ImplInto(inner)) => {
                let inner_res = self.tcx.resolve_shallow(inner);
                if self.tcx.unify(a, &inner_res).is_ok() {
                    return true;
                }
                self.obligations.push(Obligation::FromConversion {
                    from: a.clone(),
                    into: inner_res,
                    span,
                });
                true
            }
            (
                InferTy::BuiltinFnDef {
                    params: a_params,
                    ret: a_ret,
                    ..
                },
                InferTy::FnPtr {
                    params: e_params,
                    ret: e_ret,
                }
                | InferTy::ImplFn {
                    params: e_params,
                    ret: e_ret,
                    ..
                },
            ) if a_params.len() == e_params.len()
                && a_params
                    .iter()
                    .any(|p| matches!(p, InferTy::ImplInto(_))) =>
            {
                self.try_coerce_builtin_impl_into_fn(
                    a_params,
                    a_ret,
                    e_params,
                    e_ret,
                    span,
                    false,
                )
            }
            (
                InferTy::Closure {
                    kind: act_kind,
                    params: ap,
                    ret: ar,
                    ..
                },
                InferTy::ImplFn {
                    kind: exp_kind,
                    params: ep,
                    ret: er,
                },
            ) => {
                act_kind.can_upcast_to(*exp_kind)
                    && ap.len() == ep.len()
                    && ap
                        .iter()
                        .zip(ep.iter())
                        .all(|(x, y)| self.tcx.unify(x, y).is_ok())
                    && self.tcx.unify(ar, er).is_ok()
            }
            (
                InferTy::FnPtr {
                    params: ap,
                    ret: ar,
                }
                | InferTy::FnDef {
                    params: ap,
                    ret: ar,
                    ..
                }
                | InferTy::BuiltinFnDef {
                    params: ap,
                    ret: ar,
                    ..
                },
                InferTy::ImplFn {
                    params: ep,
                    ret: er,
                    ..
                },
            ) => {
                ap.len() == ep.len()
                    && ap
                        .iter()
                        .zip(ep.iter())
                        .all(|(x, y)| self.tcx.unify(x, y).is_ok())
                    && self.tcx.unify(ar, er).is_ok()
            }
            _ => false,
        }
    }

    fn can_deref_ref(&mut self, ai: &InferTy, ei: &InferTy) -> bool {
        let ai_s = self.tcx.resolve_shallow(ai);
        let ei_s = self.tcx.resolve_shallow(ei);
        if matches!(ei_s, InferTy::TyVar(_)) {
            return false;
        }
        match (&ai_s, &ei_s) {
            (InferTy::String, InferTy::Str) => true,
            (InferTy::Vec(x), InferTy::Slice(y)) => self.tcx.unify(x, y).is_ok(),
            (InferTy::Array { elem, .. }, InferTy::Slice(y)) => self.tcx.unify(elem, y).is_ok(),
            (InferTy::Ref { inner: inner_a, .. }, _) => {
                self.tcx.unify(inner_a, &ei_s).is_ok() || self.can_deref_ref(inner_a, &ei_s)
            }
            (InferTy::Box(inner_a), _)
            | (InferTy::Rc(inner_a), _)
            | (InferTy::RefGuard { inner: inner_a, .. }, _) => {
                self.tcx.unify(inner_a, &ei_s).is_ok()
            }
            _ => false,
        }
    }

    /// Coerces an expression to `expected` if needed, wrapping in `Unsize` / `AutoDeref`.
    fn coerce_expr(&mut self, expr: InferredExpr, expected: &InferTy) -> InferredExpr {
        let a = self.tcx.resolve_shallow(&expr.ty);
        let e = self.tcx.resolve_shallow(expected);
        let span = expr.span;

        if matches!(a, InferTy::Error) {
            if let InferTy::TyVar(id) = e {
                self.tcx.bind_error_var(id);
            }
            return expr;
        }
        if matches!(a, InferTy::Never) || matches!(e, InferTy::Error) {
            return expr;
        }

        // Box<Concrete> -> Box<dyn Trait> or Box<dyn Fn*> or Box<dyn Fn> -> Box<dyn FnMut/FnOnce>
        if let (InferTy::Box(inner_a), InferTy::Box(inner_e)) = (&a, &e) {
            let inner_e_s = self.tcx.resolve_shallow(inner_e);
            if let InferTy::DynTrait { id: tid, .. } = inner_e_s {
                let concrete = self.tcx.resolve_shallow(inner_a);
                if !matches!(concrete, InferTy::DynTrait { .. }) {
                    self.obligations.push(Obligation::UserTrait {
                        ty: concrete.clone(),
                        trait_id: tid,
                        span,
                    });
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::BoxToDyn {
                                trait_id: tid,
                                concrete_ty: concrete,
                            },
                        },
                        ty: e,
                        span,
                    };
                }
            } else if let InferTy::DynFn {
                kind: exp_kind,
                params: ep,
                ret: er,
            } = inner_e_s
            {
                return self.coerce_box_to_dyn_fn(expr, inner_a, exp_kind, &ep, &er, e, span);
            }
        }

        // &Concrete / &mut Concrete / Box<Concrete> -> &DynError / Box<DynError>
        if let (InferTy::Box(inner_a), InferTy::Box(inner_e)) = (&a, &e) {
            let inner_e_s = self.tcx.resolve_shallow(inner_e);
            if inner_e_s == InferTy::DynError {
                let concrete = self.tcx.resolve_shallow(inner_a);
                if concrete != InferTy::DynError {
                    self.obligations.push(Obligation::BuiltinTrait {
                        ty: concrete,
                        tr: BuiltinTrait::Error,
                        span,
                    });
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::ToDynError,
                        },
                        ty: e,
                        span,
                    };
                }
            }
        }

        // &String -> &str, &Vec<T> -> &[T], &[T; N] -> &[T], &mut T -> &T, &&T -> &T, &Err -> &dyn Error
        if let (
            InferTy::Ref {
                is_mut: mut_a,
                inner: inner_a,
            },
            InferTy::Ref {
                is_mut: mut_e,
                inner: inner_e,
            },
        ) = (&a, &e)
        {
            if *mut_a && !*mut_e {
                let inner_as = self.tcx.resolve_shallow(inner_a);
                let inner_es = self.tcx.resolve_shallow(inner_e);
                if inner_es == InferTy::DynError && inner_as != InferTy::DynError {
                    self.obligations.push(Obligation::BuiltinTrait {
                        ty: inner_as,
                        tr: BuiltinTrait::Error,
                        span,
                    });
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::ToDynError,
                        },
                        ty: e,
                        span,
                    };
                }
                if matches!((&inner_as, &inner_es), (InferTy::String, InferTy::Str)) {
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::DerefStr,
                        },
                        ty: e,
                        span,
                    };
                }
                if let (InferTy::Vec(x), InferTy::Slice(y)) = (&inner_as, &inner_es) {
                    self.unify(x, y, span);
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::DerefSlice,
                        },
                        ty: e,
                        span,
                    };
                }
                if let (InferTy::Array { elem, .. }, InferTy::Slice(y)) = (&inner_as, &inner_es) {
                    self.unify(elem, y, span);
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::ArrayToSlice,
                        },
                        ty: e,
                        span,
                    };
                }
                if self.tcx.unify(&inner_as, &inner_es).is_ok() {
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::RefMutToRef,
                        },
                        ty: e,
                        span,
                    };
                }
            }
            if *mut_a == *mut_e {
                let inner_as = self.tcx.resolve_shallow(inner_a);
                let inner_es = self.tcx.resolve_shallow(inner_e);
                if !*mut_e && inner_es == InferTy::DynError && inner_as != InferTy::DynError {
                    self.obligations.push(Obligation::BuiltinTrait {
                        ty: inner_as,
                        tr: BuiltinTrait::Error,
                        span,
                    });
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::ToDynError,
                        },
                        ty: e,
                        span,
                    };
                }
                if matches!((&inner_as, &inner_es), (InferTy::String, InferTy::Str)) && !*mut_a {
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::DerefStr,
                        },
                        ty: e,
                        span,
                    };
                }
                if let (InferTy::Vec(x), InferTy::Slice(y)) = (&inner_as, &inner_es) {
                    self.unify(x, y, span);
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::DerefSlice,
                        },
                        ty: e,
                        span,
                    };
                }
                if let (InferTy::Array { elem, .. }, InferTy::Slice(y)) = (&inner_as, &inner_es) {
                    self.unify(elem, y, span);
                    return InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::ArrayToSlice,
                        },
                        ty: e,
                        span,
                    };
                }
                if !matches!(inner_es, InferTy::TyVar(_)) {
                    if let InferTy::Ref {
                        inner: double_inner,
                        ..
                    } = &inner_as
                        && !*mut_e
                        && (self.tcx.unify(double_inner, &inner_es).is_ok()
                            || self.can_deref_ref(double_inner, &inner_es))
                    {
                        let derefed = InferredExpr {
                            kind: InferredExprKind::AutoDeref(Box::new(expr)),
                            ty: (**inner_a).clone(),
                            span,
                        };
                        return self.coerce_expr(derefed, &e);
                    }
                    if let InferTy::Box(inner_v)
                    | InferTy::Rc(inner_v)
                    | InferTy::RefGuard { inner: inner_v, .. } = &inner_as
                        && !*mut_e
                        && self.tcx.unify(inner_v, &inner_es).is_ok()
                    {
                        let inner_d = InferredExpr {
                            kind: InferredExprKind::AutoDeref(Box::new(expr)),
                            ty: inner_as.clone(),
                            span,
                        };
                        let val_d = InferredExpr {
                            kind: InferredExprKind::AutoDeref(Box::new(inner_d)),
                            ty: (**inner_v).clone(),
                            span,
                        };
                        return InferredExpr {
                            kind: InferredExprKind::AutoRef {
                                is_mut: false,
                                expr: Box::new(val_d),
                            },
                            ty: e,
                            span,
                        };
                    }
                    if *mut_e
                        && let InferTy::Box(inner_v)
                        | InferTy::RefGuard {
                            mut_borrow: true,
                            inner: inner_v,
                        } = &inner_as
                        && self.tcx.unify(inner_v, &inner_es).is_ok()
                    {
                        let inner_d = InferredExpr {
                            kind: InferredExprKind::AutoDeref(Box::new(expr)),
                            ty: inner_as.clone(),
                            span,
                        };
                        let val_d = InferredExpr {
                            kind: InferredExprKind::AutoDeref(Box::new(inner_d)),
                            ty: (**inner_v).clone(),
                            span,
                        };
                        return InferredExpr {
                            kind: InferredExprKind::AutoRef {
                                is_mut: true,
                                expr: Box::new(val_d),
                            },
                            ty: e,
                            span,
                        };
                    }
                }
            }
        }

        // Handle `BuiltinFnDef` with `impl Into<T>` parameters (e.g. `String::from`, `i64::from`) coerced to `fn(A) -> R`
        if let (
            InferTy::BuiltinFnDef {
                params: a_params,
                ret: a_ret,
                ..
            },
            InferTy::FnPtr {
                params: e_params,
                ret: e_ret,
            },
        ) = (&a, &e)
            && a_params.len() == e_params.len()
            && a_params
                .iter()
                .any(|p| matches!(p, InferTy::ImplInto(_)))
        {
            let _ = self.try_coerce_builtin_impl_into_fn(a_params, a_ret, e_params, e_ret, span, true);
            return InferredExpr {
                kind: expr.kind,
                ty: e,
                span,
            };
        }

        // Handle `ImplFn` expected signature on built-in higher-order methods and `Box::new` propagation
        if let InferTy::ImplFn {
            kind: exp_kind,
            params: ep,
            ret: er,
        } = &e
        {
            return self.coerce_to_impl_fn(expr, *exp_kind, ep, er, span, true);
        }

        // Handle `impl Into<T>` parameter coercion (e.g. `Task::new(&str)` or `Task::grant(FileCap)`)
        if let InferTy::ImplInto(target_inner) = &e {
            let target_s = self.tcx.resolve_shallow(target_inner);
            if self.tcx.unify(&a, &target_s).is_err() {
                self.obligations.push(Obligation::FromConversion {
                    from: a,
                    into: target_s,
                    span,
                });
            }
            return expr;
        }

        self.unify(&a, &e, span);
        expr
    }

    fn try_coerce_builtin_impl_into_fn(
        &mut self,
        a_params: &[InferTy],
        a_ret: &InferTy,
        e_params: &[InferTy],
        e_ret: &InferTy,
        span: Span,
        emit_diags: bool,
    ) -> bool {
        if a_params.len() != e_params.len() {
            return false;
        }
        for (ap, ep) in a_params.iter().zip(e_params.iter()) {
            let ap_s = self.tcx.resolve_shallow(ap);
            let ep_s = self.tcx.resolve_shallow(ep);
            if let InferTy::ImplInto(target_inner) = ap_s {
                let target_s = self.tcx.resolve_shallow(&target_inner);
                self.obligations.push(Obligation::FromConversion {
                    from: ep_s,
                    into: target_s,
                    span,
                });
            } else if emit_diags {
                self.unify(&ap_s, &ep_s, span);
            } else if self.tcx.unify(&ap_s, &ep_s).is_err() {
                return false;
            }
        }
        if emit_diags {
            self.unify(a_ret, e_ret, span);
            true
        } else {
            self.tcx.unify(a_ret, e_ret).is_ok()
        }
    }

    fn unify_callable_sig(
        &mut self,
        ap: &[InferTy],
        ar: &InferTy,
        ep: &[InferTy],
        er: &InferTy,
        span: Span,
    ) {
        if ap.len() != ep.len() {
            self.emit(
                "T0105",
                format!(
                    "function arity mismatch: expected {} params, found {}",
                    ep.len(),
                    ap.len()
                ),
                span,
            );
            return;
        }
        for (x, y) in ap.iter().zip(ep.iter()) {
            self.unify(x, y, span);
        }
        self.unify(ar, er, span);
    }

    fn coerce_to_impl_fn(
        &mut self,
        expr: InferredExpr,
        exp_kind: ClosureKind,
        ep: &[InferTy],
        er: &InferTy,
        span: Span,
        check_kind: bool,
    ) -> InferredExpr {
        let a = self.tcx.resolve_shallow(&expr.ty);
        match a {
            InferTy::Error | InferTy::Never => expr,
            InferTy::Closure {
                kind: act_kind,
                params: ap,
                ret: ar,
                ..
            } => {
                if check_kind && !act_kind.can_upcast_to(exp_kind) {
                    self.emit(
                        "T0105",
                        format!(
                            "expected a closure that implements `{}`, but this closure only implements `{}`",
                            exp_kind.trait_name(),
                            act_kind.trait_name()
                        ),
                        span,
                    );
                }
                self.unify_callable_sig(&ap, &ar, ep, er, span);
                expr
            }
            InferTy::FnPtr {
                params: ap,
                ret: ar,
            }
            | InferTy::FnDef {
                params: ap,
                ret: ar,
                ..
            } => {
                self.unify_callable_sig(&ap, &ar, ep, er, span);
                expr
            }
            InferTy::BuiltinFnDef {
                params: ap,
                ret: ar,
                ..
            } => {
                if ap.len() != ep.len() {
                    self.unify_callable_sig(&ap, &ar, ep, er, span);
                    expr
                } else if ap.iter().any(|p| matches!(p, InferTy::ImplInto(_))) {
                    let _ = self.try_coerce_builtin_impl_into_fn(&ap, &ar, ep, er, span, true);
                    InferredExpr {
                        kind: expr.kind,
                        ty: InferTy::FnPtr {
                            params: ep.to_vec(),
                            ret: Box::new(er.clone()),
                        },
                        span,
                    }
                } else {
                    self.unify_callable_sig(&ap, &ar, ep, er, span);
                    expr
                }
            }
            InferTy::TyVar(_) => {
                let fn_ptr = InferTy::FnPtr {
                    params: ep.to_vec(),
                    ret: Box::new(er.clone()),
                };
                self.unify(&a, &fn_ptr, span);
                expr
            }
            other => {
                let exp_ty = InferTy::ImplFn {
                    kind: exp_kind,
                    params: ep.to_vec(),
                    ret: Box::new(er.clone()),
                };
                self.emit(
                    "T0105",
                    format!(
                        "expected callable matching `{}`, found `{}`",
                        format_infer_ty(&exp_ty),
                        format_infer_ty(&other)
                    ),
                    span,
                );
                expr
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn coerce_box_to_dyn_fn(
        &mut self,
        expr: InferredExpr,
        inner_a: &InferTy,
        exp_kind: ClosureKind,
        ep: &[InferTy],
        er: &InferTy,
        expected_box_ty: InferTy,
        span: Span,
    ) -> InferredExpr {
        let concrete = self.tcx.resolve_shallow(inner_a);
        match concrete {
            InferTy::Error | InferTy::Never => expr,
            InferTy::DynFn {
                kind: act_kind,
                params: ap,
                ret: ar,
            } => {
                if act_kind == exp_kind {
                    self.unify_callable_sig(&ap, &ar, ep, er, span);
                    expr
                } else if act_kind.can_upcast_to(exp_kind) {
                    self.unify_callable_sig(&ap, &ar, ep, er, span);
                    InferredExpr {
                        kind: InferredExprKind::Unsize {
                            expr: Box::new(expr),
                            kind: InferredUnsize::UpcastDynFn {
                                from_kind: act_kind,
                                to_kind: exp_kind,
                                params: ep.to_vec(),
                                ret: er.clone(),
                            },
                        },
                        ty: expected_box_ty,
                        span,
                    }
                } else {
                    let exp_dyn = InferTy::DynFn {
                        kind: exp_kind,
                        params: ep.to_vec(),
                        ret: Box::new(er.clone()),
                    };
                    let act_dyn = InferTy::DynFn {
                        kind: act_kind,
                        params: ap,
                        ret: ar,
                    };
                    self.emit(
                        "T0105",
                        format!(
                            "cannot coerce `Box<{}>` to `Box<{}>`",
                            format_infer_ty(&act_dyn),
                            format_infer_ty(&exp_dyn)
                        ),
                        span,
                    );
                    expr
                }
            }
            InferTy::Closure {
                kind: act_kind,
                params: ref ap,
                ret: ref ar,
                ..
            } => {
                if !act_kind.can_upcast_to(exp_kind) {
                    self.emit(
                        "T0105",
                        format!(
                            "expected a closure that implements `{}`, but this closure only implements `{}`",
                            exp_kind.trait_name(),
                            act_kind.trait_name()
                        ),
                        span,
                    );
                }
                self.unify_callable_sig(ap, ar, ep, er, span);
                let resolved_concrete = self.tcx.resolve_deep(&concrete);
                InferredExpr {
                    kind: InferredExprKind::Unsize {
                        expr: Box::new(expr),
                        kind: InferredUnsize::BoxToDynFn {
                            kind: exp_kind,
                            params: ep.to_vec(),
                            ret: er.clone(),
                            concrete_ty: resolved_concrete,
                        },
                    },
                    ty: expected_box_ty,
                    span,
                }
            }
            InferTy::FnPtr {
                params: ref ap,
                ret: ref ar,
            }
            | InferTy::FnDef {
                params: ref ap,
                ret: ref ar,
                ..
            } => {
                self.unify_callable_sig(ap, ar, ep, er, span);
                let resolved_concrete = self.tcx.resolve_deep(&concrete);
                InferredExpr {
                    kind: InferredExprKind::Unsize {
                        expr: Box::new(expr),
                        kind: InferredUnsize::BoxToDynFn {
                            kind: exp_kind,
                            params: ep.to_vec(),
                            ret: er.clone(),
                            concrete_ty: resolved_concrete,
                        },
                    },
                    ty: expected_box_ty,
                    span,
                }
            }
            InferTy::BuiltinFnDef {
                params: ref ap,
                ret: ref ar,
                ..
            } => {
                let out_concrete = if ap.len() == ep.len()
                    && ap.iter().any(|p| matches!(p, InferTy::ImplInto(_)))
                {
                    let _ = self.try_coerce_builtin_impl_into_fn(ap, ar, ep, er, span, true);
                    InferTy::FnPtr {
                        params: ep.to_vec(),
                        ret: Box::new(er.clone()),
                    }
                } else {
                    self.unify_callable_sig(ap, ar, ep, er, span);
                    self.tcx.resolve_deep(&concrete)
                };
                InferredExpr {
                    kind: InferredExprKind::Unsize {
                        expr: Box::new(expr),
                        kind: InferredUnsize::BoxToDynFn {
                            kind: exp_kind,
                            params: ep.to_vec(),
                            ret: er.clone(),
                            concrete_ty: out_concrete,
                        },
                    },
                    ty: expected_box_ty,
                    span,
                }
            }
            other => {
                let exp_dyn = InferTy::DynFn {
                    kind: exp_kind,
                    params: ep.to_vec(),
                    ret: Box::new(er.clone()),
                };
                self.emit(
                    "T0105",
                    format!(
                        "type mismatch: expected `Box<{}>`, found `Box<{}>`",
                        format_infer_ty(&exp_dyn),
                        format_infer_ty(&other)
                    ),
                    span,
                );
                expr
            }
        }
    }

    fn check_block(&mut self, block: &Block, expected: Option<&InferTy>) -> InferredBlock {
        self.push_scope();
        let has_label = block.label.is_some();
        let block_result_ty = expected
            .cloned()
            .unwrap_or_else(|| self.tcx.fresh_var());
        if has_label {
            self.break_stack.push(BreakTarget {
                label: block.label.clone(),
                kind: BreakKind::Block,
                result_ty: block_result_ty.clone(),
            });
        }

        let mut stmts_out = Vec::new();
        let mut diverged = false;
        for stmt in &block.stmts {
            match stmt {
                Stmt::Let(ls) => {
                    let ann_ty = ls.ty.as_ref().map(|t| self.resolve_ty_infer(t));
                    if let Some(ref at) = ann_ty {
                        let ty_span = ls.ty.as_ref().map_or(ls.span, |t| t.span());
                        if self.check_map_set_ty_refs(at, ty_span) {
                            self.reported_ref_map_spans.push(ls.span);
                        }
                    }
                    let var_ty = ann_ty.clone().unwrap_or_else(|| self.tcx.fresh_var());
                    let init_out = ls.init.as_ref().map(|init_expr| {
                        let e = self.check_expr_expect(init_expr, ann_ty.as_ref());
                        self.coerce_expr(e, &var_ty)
                    });
                    let else_out = ls.else_branch.as_ref().map(|eb| {
                        let b = self.check_block(eb, Some(&InferTy::Never));
                        let b_ty = self.tcx.resolve_shallow(&b.ty);
                        if !matches!(b_ty, InferTy::Never | InferTy::Error) {
                            self.emit(
                                "T0106",
                                format!(
                                    "`else` branch of `let ... else` must diverge, found `{}`",
                                    format_infer_ty(&b_ty)
                                ),
                                eb.span,
                            );
                        }
                        b
                    });
                    let pat_out = self.bind_pat(&ls.pat, &var_ty, false, None, else_out.is_none());
                    stmts_out.push(InferredStmt::Let {
                        pat: pat_out,
                        ty: var_ty,
                        init: init_out,
                        else_branch: else_out,
                        span: ls.span,
                    });
                }
                Stmt::Expr(e, has_semi) => {
                    let expr_out = self.check_expr_expect(e, None);
                    if matches!(self.tcx.resolve_shallow(&expr_out.ty), InferTy::Never) {
                        diverged = true;
                    }
                    stmts_out.push(InferredStmt::Expr {
                        expr: expr_out,
                        has_semi: *has_semi,
                    });
                }
                Stmt::Item(_) | Stmt::Empty => {}
            }
        }

        let (tail_out, raw_ty) = if let Some(tail) = &block.tail_expr {
            let t = self.check_expr_expect(tail, expected);
            let ty = t.ty.clone();
            (Some(Box::new(t)), ty)
        } else if diverged {
            (None, InferTy::Never)
        } else {
            (None, InferTy::Unit)
        };

        let ty = if has_label {
            self.break_stack.pop();
            self.coerce_or_unify(&raw_ty, &block_result_ty, block.span);
            block_result_ty
        } else {
            raw_ty
        };

        self.pop_scope();
        InferredBlock {
            label: block.label.clone(),
            stmts: stmts_out,
            tail_expr: tail_out,
            ty,
            span: block.span,
        }
    }

    fn bind_pat(
        &mut self,
        pat: &Pat,
        expected_ty: &InferTy,
        default_mut: bool,
        ergo_ref: Option<bool>, // Some(false) = &, Some(true) = &mut from match ergonomics
        _irrefutable_ctx: bool,
    ) -> InferredPat {
        let span = pat.span();
        let exp = self.tcx.resolve_shallow(expected_ty);
        match pat {
            Pat::Wildcard(_) => InferredPat {
                kind: InferredPatKind::Wildcard,
                ty: exp,
                span,
            },
            Pat::Rest(_) => InferredPat {
                kind: InferredPatKind::Rest,
                ty: exp,
                span,
            },
            Pat::Paren { pat: inner, .. } => {
                self.bind_pat(inner, &exp, default_mut, ergo_ref, _irrefutable_ctx)
            }
            Pat::Ident {
                is_mut,
                is_ref,
                name,
                subpat,
                ..
            } => {
                // Check if this identifier actually names a unit enum variant or unit struct or const!
                if subpat.is_none()
                    && !*is_mut
                    && !*is_ref
                    && let Some(val_target) = self.resolve_single_ident_pattern_value(name)
                {
                    return self.bind_value_pat(val_target, &exp, ergo_ref, span);
                }

                let eff_mut = *is_mut || default_mut;
                let (bind_ty, by_ref) = if *is_ref {
                    (
                        InferTy::Ref {
                            is_mut: *is_mut,
                            inner: Box::new(exp.clone()),
                        },
                        Some(*is_mut),
                    )
                } else if let Some(emut) = ergo_ref {
                    (
                        InferTy::Ref {
                            is_mut: emut,
                            inner: Box::new(exp.clone()),
                        },
                        Some(emut),
                    )
                } else {
                    (exp.clone(), None)
                };

                let var_id = self.insert_local(name.clone(), bind_ty.clone(), eff_mut, span);
                let sub_out = subpat.as_ref().map(|sp| {
                    Box::new(self.bind_pat(sp, &exp, default_mut, ergo_ref, _irrefutable_ctx))
                });
                InferredPat {
                    kind: InferredPatKind::Binding {
                        var_id,
                        name: name.clone(),
                        is_mut: eff_mut,
                        by_ref,
                        subpat: sub_out,
                    },
                    ty: bind_ty,
                    span,
                }
            }
            Pat::Ref { is_mut, pat: inner, .. } => {
                let inner_ty = self.tcx.fresh_var();
                let ref_ty = InferTy::Ref {
                    is_mut: *is_mut,
                    inner: Box::new(inner_ty.clone()),
                };
                self.unify(&exp, &ref_ty, span);
                let inner_pat = self.bind_pat(inner, &inner_ty, default_mut, None, _irrefutable_ctx);
                InferredPat {
                    kind: InferredPatKind::Ref {
                        is_mut: *is_mut,
                        pat: Box::new(inner_pat),
                    },
                    ty: ref_ty,
                    span,
                }
            }
            Pat::Lit { neg, lit, .. } => {
                let lit_out = self.check_lit(lit, *neg, Some(&exp));
                self.unify(&exp, &lit_out.ty, span);
                let InferredExprKind::Lit(clit) = lit_out.kind else {
                    unreachable!()
                };
                InferredPat {
                    kind: InferredPatKind::Lit { lit: clit },
                    ty: lit_out.ty,
                    span,
                }
            }
            Pat::Tuple { elems, .. } => {
                let (peeled, next_ergo) = self.peel_match_ergonomics(&exp, ergo_ref);
                let rest_positions: Vec<usize> = elems
                    .iter()
                    .enumerate()
                    .filter_map(|(i, p)| matches!(p, Pat::Rest(_)).then_some(i))
                    .collect();
                if rest_positions.is_empty() {
                    let elem_tys: Vec<InferTy> =
                        (0..elems.len()).map(|_| self.tcx.fresh_var()).collect();
                    let tup_ty = if elem_tys.is_empty() {
                        InferTy::Unit
                    } else {
                        InferTy::Tuple(elem_tys.clone())
                    };
                    self.unify(&peeled, &tup_ty, span);
                    let pats_out: Vec<InferredPat> = elems
                        .iter()
                        .zip(elem_tys.iter())
                        .map(|(p, t)| self.bind_pat(p, t, default_mut, next_ergo, _irrefutable_ctx))
                        .collect();
                    InferredPat {
                        kind: InferredPatKind::Tuple(pats_out),
                        ty: exp,
                        span,
                    }
                } else {
                    if rest_positions.len() > 1 {
                        self.emit(
                            "T0105",
                            "`..` can only be used once per tuple pattern",
                            span,
                        );
                    }
                    let rest_idx = rest_positions[0];
                    let peeled_s = self.tcx.resolve_shallow(&peeled);
                    let non_rest_len = elems.len().saturating_sub(rest_positions.len());
                    let actual_elems: Option<Vec<InferTy>> = match &peeled_s {
                        InferTy::Tuple(es) => Some(es.clone()),
                        InferTy::Unit => Some(Vec::new()),
                        InferTy::Error | InferTy::Never => None,
                        other => {
                            self.emit(
                                "T0105",
                                format!(
                                    "cannot use tuple `..` pattern on `{}`",
                                    format_infer_ty(other)
                                ),
                                span,
                            );
                            None
                        }
                    };
                    let mut pats_out = Vec::with_capacity(elems.len());
                    if let Some(actual) = actual_elems {
                        if non_rest_len > actual.len() {
                            self.emit(
                                "T0105",
                                format!(
                                    "tuple pattern expects at least {} element(s), found tuple with {}",
                                    non_rest_len,
                                    actual.len()
                                ),
                                span,
                            );
                            for p in elems {
                                let t = if matches!(p, Pat::Rest(_)) {
                                    InferTy::Unit
                                } else {
                                    self.tcx.fresh_var()
                                };
                                pats_out.push(self.bind_pat(
                                    p,
                                    &t,
                                    default_mut,
                                    next_ergo,
                                    _irrefutable_ctx,
                                ));
                            }
                        } else {
                            let prefix_len = rest_idx;
                            let suffix_len = elems.len() - rest_idx - 1;
                            for (i, p) in elems.iter().enumerate() {
                                if i < prefix_len {
                                    pats_out.push(self.bind_pat(
                                        p,
                                        &actual[i],
                                        default_mut,
                                        next_ergo,
                                        _irrefutable_ctx,
                                    ));
                                } else if matches!(p, Pat::Rest(_)) {
                                    pats_out.push(self.bind_pat(
                                        p,
                                        &InferTy::Unit,
                                        default_mut,
                                        next_ergo,
                                        _irrefutable_ctx,
                                    ));
                                } else {
                                    let tail_offset = i - (elems.len() - suffix_len);
                                    let idx = actual.len() - suffix_len + tail_offset;
                                    let t = actual.get(idx).cloned().unwrap_or(InferTy::Error);
                                    pats_out.push(self.bind_pat(
                                        p,
                                        &t,
                                        default_mut,
                                        next_ergo,
                                        _irrefutable_ctx,
                                    ));
                                }
                            }
                        }
                    } else {
                        for p in elems {
                            let t = if matches!(p, Pat::Rest(_)) {
                                InferTy::Unit
                            } else {
                                self.tcx.fresh_var()
                            };
                            pats_out.push(self.bind_pat(
                                p,
                                &t,
                                default_mut,
                                next_ergo,
                                _irrefutable_ctx,
                            ));
                        }
                    }
                    InferredPat {
                        kind: InferredPatKind::Tuple(pats_out),
                        ty: exp,
                        span,
                    }
                }
            }
            Pat::Slice { elems, .. } => {
                let (peeled, next_ergo) = self.peel_match_ergonomics(&exp, ergo_ref);
                let rest_count = elems.iter().filter(|p| matches!(p, Pat::Rest(_))).count();
                if rest_count > 1 {
                    self.emit("T0105", "`..` can only be used once per slice pattern", span);
                }
                let elem_ty = match self.tcx.resolve_shallow(&peeled) {
                    InferTy::Slice(t) | InferTy::Vec(t) => *t,
                    InferTy::Array { elem, len } => {
                        if rest_count == 0 && elems.len() != len {
                            self.emit(
                                "T0105",
                                format!(
                                    "pattern requires an array with {} element(s), but pattern has {}",
                                    len,
                                    elems.len()
                                ),
                                span,
                            );
                        } else if rest_count > 0 && elems.len().saturating_sub(rest_count) > len {
                            self.emit(
                                "T0105",
                                format!(
                                    "pattern requires at least {} element(s), but array has {}",
                                    elems.len().saturating_sub(rest_count),
                                    len
                                ),
                                span,
                            );
                        }
                        *elem
                    }
                    InferTy::TyVar(_) | InferTy::Error | InferTy::Never => self.tcx.fresh_var(),
                    other => {
                        self.emit(
                            "T0105",
                            format!(
                                "expected slice or array for slice pattern, found `{}`",
                                format_infer_ty(&other)
                            ),
                            span,
                        );
                        InferTy::Error
                    }
                };
                let pats_out: Vec<InferredPat> = elems
                    .iter()
                    .map(|p| {
                        let pat_ty = if matches!(p, Pat::Rest(_)) {
                            &InferTy::Unit
                        } else {
                            &elem_ty
                        };
                        self.bind_pat(p, pat_ty, default_mut, next_ergo, _irrefutable_ctx)
                    })
                    .collect();
                InferredPat {
                    kind: InferredPatKind::Slice(pats_out),
                    ty: exp,
                    span,
                }
            }
            Pat::Path { path, .. } => {
                let (peeled, next_ergo) = self.peel_match_ergonomics(&exp, ergo_ref);
                if let Some(target) = self.resolve_value_path(path, false) {
                    self.bind_value_pat(target, &peeled, next_ergo, span)
                } else {
                    self.emit(
                        "T0101",
                        format!("unresolved pattern path `{}`", path.joined_names()),
                        span,
                    );
                    InferredPat {
                        kind: InferredPatKind::Wildcard,
                        ty: exp,
                        span,
                    }
                }
            }
            Pat::TupleStruct { path, elems, .. } => {
                let (peeled, next_ergo) = self.peel_match_ergonomics(&exp, ergo_ref);
                let Some(target) = self.resolve_value_path(path, false) else {
                    self.emit(
                        "T0101",
                        format!("unresolved pattern `{}`", path.joined_names()),
                        span,
                    );
                    return InferredPat {
                        kind: InferredPatKind::Wildcard,
                        ty: exp,
                        span,
                    };
                };
                match target {
                    ResolvedValueTarget::EnumVariant {
                        enum_id,
                        variant_idx,
                    } => {
                        let edef = self.raw.enums[enum_id.0].clone();
                        let type_args: Vec<InferTy> =
                            edef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
                        let enum_ty = InferTy::Enum {
                            id: enum_id,
                            args: type_args.clone(),
                        };
                        self.unify(&peeled, &enum_ty, span);
                        let variant = &edef.variants[variant_idx];
                        let mut field_pats = Vec::new();
                        if let RawStructKind::Tuple(ftys) = &variant.kind {
                            if elems.len() != ftys.len() {
                                self.emit(
                                    "T0105",
                                    format!(
                                        "variant `{}` has {} field(s), pattern supplied {}",
                                        variant.name,
                                        ftys.len(),
                                        elems.len()
                                    ),
                                    span,
                                );
                            }
                            for (idx, (p, ft)) in elems.iter().zip(ftys.iter()).enumerate() {
                                let sub_ft = substitute_infer_ty(ft, &type_args, Some(&enum_ty));
                                let bound = self.bind_pat(p, &sub_ft, default_mut, next_ergo, _irrefutable_ctx);
                                field_pats.push((idx, bound));
                            }
                        }
                        InferredPat {
                            kind: InferredPatKind::EnumVariant {
                                enum_id,
                                variant_idx,
                                fields: field_pats,
                                has_rest: false,
                            },
                            ty: exp,
                            span,
                        }
                    }
                    ResolvedValueTarget::StructCtor(sid) => {
                        let sdef = self.raw.structs[sid.0].clone();
                        let type_args: Vec<InferTy> =
                            sdef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
                        let sty = InferTy::Struct {
                            id: sid,
                            args: type_args.clone(),
                        };
                        self.unify(&peeled, &sty, span);
                        let mut field_pats = Vec::new();
                        if let RawStructKind::Tuple(ftys) = &sdef.kind {
                            for (idx, (p, ft)) in elems.iter().zip(ftys.iter()).enumerate() {
                                let sub_ft = substitute_infer_ty(ft, &type_args, Some(&sty));
                                field_pats.push((
                                    idx,
                                    self.bind_pat(p, &sub_ft, default_mut, next_ergo, _irrefutable_ctx),
                                ));
                            }
                        }
                        InferredPat {
                            kind: InferredPatKind::Struct {
                                struct_id: sid,
                                fields: field_pats,
                                has_rest: false,
                            },
                            ty: exp,
                            span,
                        }
                    }
                    ResolvedValueTarget::BuiltinVariant { kind } => {
                        self.bind_builtin_tuple_variant(kind, elems, &peeled, next_ergo, default_mut, _irrefutable_ctx, span)
                    }
                    _ => {
                        self.emit("T0105", "expected tuple struct or enum variant in pattern", span);
                        InferredPat {
                            kind: InferredPatKind::Wildcard,
                            ty: exp,
                            span,
                        }
                    }
                }
            }
            Pat::Struct {
                path,
                fields,
                has_rest,
                ..
            } => {
                let (peeled, next_ergo) = self.peel_match_ergonomics(&exp, ergo_ref);
                if let Some(target) = self.resolve_type_path_for_pat(path) {
                    match target {
                        ResolvedTypeTarget::Struct(sid) => {
                            let sdef = self.raw.structs[sid.0].clone();
                            let type_args: Vec<InferTy> =
                                sdef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
                            let sty = InferTy::Struct {
                                id: sid,
                                args: type_args.clone(),
                            };
                            self.unify(&peeled, &sty, span);
                            let mut field_pats = Vec::new();
                            if let RawStructKind::Named(sfields) = &sdef.kind {
                                for fp in fields {
                                    if let Some((idx, sf)) = sfields.iter().enumerate().find(|(_, f)| f.name == fp.name) {
                                        let sub_ft = substitute_infer_ty(&sf.ty, &type_args, Some(&sty));
                                        field_pats.push((
                                            idx,
                                            self.bind_pat(&fp.pat, &sub_ft, default_mut, next_ergo, _irrefutable_ctx),
                                        ));
                                    } else {
                                        self.emit(
                                            "T0101",
                                            format!("struct `{}` has no field `{}`", sdef.name, fp.name),
                                            fp.name_span,
                                        );
                                    }
                                }
                            }
                            return InferredPat {
                                kind: InferredPatKind::Struct {
                                    struct_id: sid,
                                    fields: field_pats,
                                    has_rest: *has_rest,
                                },
                                ty: exp,
                                span,
                            };
                        }
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cap(cap)) => {
                            let cap_ty = InferTy::Cap(cap);
                            self.unify(&peeled, &cap_ty, span);
                            let mut field_pats = Vec::new();
                            if let Some(info) = builtins().cap_types.get(cap.as_str()) {
                                for fp in fields {
                                    let fty = info.fields.get(&fp.name).cloned().unwrap_or(InferTy::Error);
                                    field_pats.push((
                                        fp.name.clone(),
                                        self.bind_pat(&fp.pat, &fty, default_mut, next_ergo, _irrefutable_ctx),
                                    ));
                                }
                            }
                            return InferredPat {
                                kind: InferredPatKind::CapStruct {
                                    cap_type: cap,
                                    fields: field_pats,
                                    has_rest: *has_rest,
                                },
                                ty: exp,
                                span,
                            };
                        }
                        _ => {}
                    }
                }
                if let Some(ResolvedValueTarget::EnumVariant { enum_id, variant_idx }) =
                    self.resolve_value_path(path, false)
                {
                    let edef = self.raw.enums[enum_id.0].clone();
                    let type_args: Vec<InferTy> =
                        edef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
                    let ety = InferTy::Enum {
                        id: enum_id,
                        args: type_args.clone(),
                    };
                    self.unify(&peeled, &ety, span);
                    let mut field_pats = Vec::new();
                    if let RawStructKind::Named(vfields) = &edef.variants[variant_idx].kind {
                        for fp in fields {
                            if let Some((idx, vf)) = vfields.iter().enumerate().find(|(_, f)| f.name == fp.name) {
                                let sub_ft = substitute_infer_ty(&vf.ty, &type_args, Some(&ety));
                                field_pats.push((
                                    idx,
                                    self.bind_pat(&fp.pat, &sub_ft, default_mut, next_ergo, _irrefutable_ctx),
                                ));
                            }
                        }
                    }
                    return InferredPat {
                        kind: InferredPatKind::EnumVariant {
                            enum_id,
                            variant_idx,
                            fields: field_pats,
                            has_rest: *has_rest,
                        },
                        ty: exp,
                        span,
                    };
                }
                if let Some(ResolvedValueTarget::BuiltinVariant { kind }) =
                    self.resolve_value_path(path, false)
                    && matches!(
                        kind,
                        BuiltinVariantRef::GrantDir
                            | BuiltinVariantRef::GrantFile
                            | BuiltinVariantRef::GrantVc
                    )
                {
                    self.unify(&peeled, &InferTy::Cap(CapTyKind::Grant), span);
                    let (bkind, vname) = match kind {
                        BuiltinVariantRef::GrantDir => (BuiltinVariantKind::GrantDir, "Dir"),
                        BuiltinVariantRef::GrantFile => (BuiltinVariantKind::GrantFile, "File"),
                        BuiltinVariantRef::GrantVc => (BuiltinVariantKind::GrantVc, "Vc"),
                        _ => unreachable!(),
                    };
                    let info = &builtins().cap_types["Grant"];
                    let vfields = &info.variants[vname];
                    let mut out_fields = Vec::new();
                    for fp in fields {
                        let fty = vfields.get(&fp.name).cloned().unwrap_or(InferTy::Error);
                        out_fields.push((
                            Some(fp.name.clone()),
                            self.bind_pat(&fp.pat, &fty, default_mut, next_ergo, _irrefutable_ctx),
                        ));
                    }
                    return InferredPat {
                        kind: InferredPatKind::BuiltinVariant {
                            kind: bkind,
                            fields: out_fields,
                            has_rest: *has_rest,
                        },
                        ty: exp,
                        span,
                    };
                }
                self.emit("T0101", format!("unresolved struct pattern `{}`", path.joined_names()), span);
                InferredPat {
                    kind: InferredPatKind::Wildcard,
                    ty: exp,
                    span,
                }
            }
            Pat::Or { pats, .. } => {
                // Save existing bindings in top scope and verify each branch binds same vars
                let mut alt_outs = Vec::new();
                let mut first_bindings: Option<BTreeMap<String, LocalBinding>> = None;
                let base_scope = self.scopes.last().cloned().unwrap_or_default();
                for alt in pats {
                    if let Some(top) = self.scopes.last_mut() {
                        *top = base_scope.clone();
                    }
                    let p_out = self.bind_pat(alt, &exp, default_mut, ergo_ref, _irrefutable_ctx);
                    let cur_scope = self.scopes.last().cloned().unwrap_or_default();
                    let new_bindings: BTreeMap<String, LocalBinding> = cur_scope
                        .into_iter()
                        .filter(|(k, v)| {
                            base_scope
                                .get(k)
                                .is_none_or(|old| old.var_id != v.var_id)
                        })
                        .collect();
                    if let Some(ref fb) = first_bindings {
                        let fb_keys: BTreeSet<&String> = fb.keys().collect();
                        let cur_keys: BTreeSet<&String> = new_bindings.keys().collect();
                        if fb_keys != cur_keys {
                            self.emit(
                                "T0105",
                                "or-pattern alternatives bind different variables",
                                alt.span(),
                            );
                        } else {
                            for (k, b) in &new_bindings {
                                if let Some(fb_b) = fb.get(k) {
                                    self.unify(&b.ty, &fb_b.ty, alt.span());
                                }
                            }
                        }
                    } else {
                        first_bindings = Some(new_bindings);
                    }
                    alt_outs.push(p_out);
                }
                if let Some(fb) = first_bindings
                    && let Some(top) = self.scopes.last_mut()
                {
                    *top = base_scope;
                    for (k, b) in fb {
                        top.insert(k, b);
                    }
                }
                InferredPat {
                    kind: InferredPatKind::Or(alt_outs),
                    ty: exp,
                    span,
                }
            }
            Pat::Range {
                start,
                end,
                inclusive,
                ..
            } => {
                let s = start
                    .as_ref()
                    .map(|p| Box::new(self.bind_pat(p, &exp, default_mut, ergo_ref, false)));
                let e = end
                    .as_ref()
                    .map(|p| Box::new(self.bind_pat(p, &exp, default_mut, ergo_ref, false)));
                InferredPat {
                    kind: InferredPatKind::Range {
                        start: s,
                        end: e,
                        inclusive: *inclusive,
                    },
                    ty: exp,
                    span,
                }
            }
            _ => InferredPat {
                kind: InferredPatKind::Wildcard,
                ty: exp,
                span,
            },
        }
    }

    fn peel_match_ergonomics(&mut self, ty: &InferTy, cur_ergo: Option<bool>) -> (InferTy, Option<bool>) {
        let mut t = self.tcx.resolve_shallow(ty);
        let mut mode = cur_ergo;
        while let InferTy::Ref { is_mut, inner } = t {
            mode = Some(match mode {
                None => is_mut,
                Some(prev) => prev && is_mut,
            });
            t = self.tcx.resolve_shallow(&inner);
        }
        (t, mode)
    }

    fn bind_value_pat(
        &mut self,
        target: ResolvedValueTarget,
        expected: &InferTy,
        _ergo_ref: Option<bool>,
        span: Span,
    ) -> InferredPat {
        match target {
            ResolvedValueTarget::EnumVariant {
                enum_id,
                variant_idx,
            } => {
                let edef = &self.raw.enums[enum_id.0];
                let type_args: Vec<InferTy> =
                    edef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
                let ety = InferTy::Enum {
                    id: enum_id,
                    args: type_args,
                };
                self.unify(expected, &ety, span);
                InferredPat {
                    kind: InferredPatKind::EnumVariant {
                        enum_id,
                        variant_idx,
                        fields: Vec::new(),
                        has_rest: false,
                    },
                    ty: ety,
                    span,
                }
            }
            ResolvedValueTarget::BuiltinVariant { kind } => {
                self.bind_builtin_tuple_variant(kind, &[], expected, None, false, false, span)
            }
            ResolvedValueTarget::StructCtor(sid) => {
                let sdef = &self.raw.structs[sid.0];
                let type_args: Vec<InferTy> =
                    sdef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
                let sty = InferTy::Struct {
                    id: sid,
                    args: type_args,
                };
                self.unify(expected, &sty, span);
                InferredPat {
                    kind: InferredPatKind::Struct {
                        struct_id: sid,
                        fields: Vec::new(),
                        has_rest: false,
                    },
                    ty: sty,
                    span,
                }
            }
            ResolvedValueTarget::Const(cid) => {
                let cty = self.raw.consts[cid.0].ty.clone();
                self.unify(expected, &cty, span);
                InferredPat {
                    kind: InferredPatKind::Wildcard,
                    ty: cty,
                    span,
                }
            }
            _ => {
                self.emit("T0105", "invalid item in pattern position", span);
                InferredPat {
                    kind: InferredPatKind::Wildcard,
                    ty: expected.clone(),
                    span,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_builtin_tuple_variant(
        &mut self,
        kind: BuiltinVariantRef,
        elems: &[Pat],
        expected: &InferTy,
        next_ergo: Option<bool>,
        default_mut: bool,
        irrefutable: bool,
        span: Span,
    ) -> InferredPat {
        let (bkind, ty, arg_tys) = match &kind {
            BuiltinVariantRef::Some => {
                let t = self.tcx.fresh_var();
                (BuiltinVariantKind::OptionSome, InferTy::Option(Box::new(t.clone())), vec![t])
            }
            BuiltinVariantRef::None => {
                let t = self.tcx.fresh_var();
                (BuiltinVariantKind::OptionNone, InferTy::Option(Box::new(t)), vec![])
            }
            BuiltinVariantRef::Ok => {
                let ok = self.tcx.fresh_var();
                let err = self.tcx.fresh_var();
                (
                    BuiltinVariantKind::ResultOk,
                    InferTy::Result {
                        ok: Box::new(ok.clone()),
                        err: Box::new(err),
                    },
                    vec![ok],
                )
            }
            BuiltinVariantRef::Err => {
                let ok = self.tcx.fresh_var();
                let err = self.tcx.fresh_var();
                (
                    BuiltinVariantKind::ResultErr,
                    InferTy::Result {
                        ok: Box::new(ok),
                        err: Box::new(err.clone()),
                    },
                    vec![err],
                )
            }
            BuiltinVariantRef::OrderingLess => (BuiltinVariantKind::OrderingLess, InferTy::Ordering, vec![]),
            BuiltinVariantRef::OrderingEqual => (BuiltinVariantKind::OrderingEqual, InferTy::Ordering, vec![]),
            BuiltinVariantRef::OrderingGreater => (BuiltinVariantKind::OrderingGreater, InferTy::Ordering, vec![]),
            BuiltinVariantRef::FmtAlignmentLeft => (BuiltinVariantKind::FmtAlignmentLeft, InferTy::FmtAlignment, vec![]),
            BuiltinVariantRef::FmtAlignmentRight => (BuiltinVariantKind::FmtAlignmentRight, InferTy::FmtAlignment, vec![]),
            BuiltinVariantRef::FmtAlignmentCenter => (BuiltinVariantKind::FmtAlignmentCenter, InferTy::FmtAlignment, vec![]),
            BuiltinVariantRef::FmtError => (BuiltinVariantKind::FmtError, InferTy::FmtError, vec![]),
            BuiltinVariantRef::DiffTagEqual => (BuiltinVariantKind::DiffTagEqual, InferTy::DiffTag, vec![]),
            BuiltinVariantRef::DiffTagDelete => (BuiltinVariantKind::DiffTagDelete, InferTy::DiffTag, vec![]),
            BuiltinVariantRef::DiffTagInsert => (BuiltinVariantKind::DiffTagInsert, InferTy::DiffTag, vec![]),
            BuiltinVariantRef::JsonNull => (BuiltinVariantKind::JsonNull, InferTy::JsonValue, vec![]),
            BuiltinVariantRef::JsonBool => (BuiltinVariantKind::JsonBool, InferTy::JsonValue, vec![InferTy::Bool]),
            BuiltinVariantRef::JsonInt => (BuiltinVariantKind::JsonInt, InferTy::JsonValue, vec![InferTy::I64]),
            BuiltinVariantRef::JsonFloat => (BuiltinVariantKind::JsonFloat, InferTy::JsonValue, vec![InferTy::F64]),
            BuiltinVariantRef::JsonString => (BuiltinVariantKind::JsonString, InferTy::JsonValue, vec![InferTy::String]),
            BuiltinVariantRef::JsonArray => (
                BuiltinVariantKind::JsonArray,
                InferTy::JsonValue,
                vec![InferTy::Vec(Box::new(InferTy::JsonValue))],
            ),
            BuiltinVariantRef::JsonObject => (
                BuiltinVariantKind::JsonObject,
                InferTy::JsonValue,
                vec![InferTy::BTreeMap {
                    key: Box::new(InferTy::String),
                    val: Box::new(InferTy::JsonValue),
                }],
            ),
            BuiltinVariantRef::TineError(name) => (
                BuiltinVariantKind::TineError(name.clone()),
                InferTy::TineError,
                vec![InferTy::String],
            ),
            BuiltinVariantRef::GrantDir
            | BuiltinVariantRef::GrantFile
            | BuiltinVariantRef::GrantVc => {
                self.emit("T0105", "Grant variants require struct pattern syntax `Grant::Dir { .. }`", span);
                return InferredPat {
                    kind: InferredPatKind::Wildcard,
                    ty: expected.clone(),
                    span,
                };
            }
        };

        self.unify(expected, &ty, span);
        if elems.len() != arg_tys.len() {
            self.emit(
                "T0105",
                format!(
                    "variant pattern expects {} field(s), found {}",
                    arg_tys.len(),
                    elems.len()
                ),
                span,
            );
        }
        let fields = elems
            .iter()
            .zip(arg_tys.iter())
            .map(|(p, t)| (None, self.bind_pat(p, t, default_mut, next_ergo, irrefutable)))
            .collect();
        InferredPat {
            kind: InferredPatKind::BuiltinVariant {
                kind: bkind,
                fields,
                has_rest: false,
            },
            ty,
            span,
        }
    }

    fn check_expr_expect(&mut self, expr: &Expr, expected: Option<&InferTy>) -> InferredExpr {
        let span = expr.span();
        match expr {
            Expr::Paren { expr: inner, .. } => self.check_expr_expect(inner, expected),
            Expr::Lit(lit) => self.check_lit(lit, false, expected),
            Expr::Path(p) => self.check_path_expr(p),
            Expr::Tuple { elems, .. } => {
                if elems.is_empty() {
                    return InferredExpr {
                        kind: InferredExprKind::Tuple(Vec::new()),
                        ty: InferTy::Unit,
                        span,
                    };
                }
                let exp_elems = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                    Some(InferTy::Tuple(es)) if es.len() == elems.len() => Some(es),
                    _ => None,
                };
                let mut out = Vec::with_capacity(elems.len());
                let mut tys = Vec::with_capacity(elems.len());
                for (i, e) in elems.iter().enumerate() {
                    let item_exp = exp_elems.as_ref().and_then(|v| v.get(i));
                    let c = self.check_expr_expect(e, item_exp);
                    let c = if let Some(exp_ty) = item_exp {
                        self.coerce_expr(c, exp_ty)
                    } else {
                        c
                    };
                    tys.push(c.ty.clone());
                    out.push(c);
                }
                InferredExpr {
                    kind: InferredExprKind::Tuple(out),
                    ty: InferTy::Tuple(tys),
                    span,
                }
            }
            Expr::Array { kind, .. } => match kind {
                ArrayKind::List(elems) => {
                    let elem_exp = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                        Some(InferTy::Array { elem, .. }) | Some(InferTy::Slice(elem)) => Some(*elem),
                        _ => None,
                    };
                    let elem_ty = elem_exp.clone().unwrap_or_else(|| self.tcx.fresh_var());
                    let mut out = Vec::with_capacity(elems.len());
                    for e in elems {
                        let ce = self.check_expr_expect(e, Some(&elem_ty));
                        let ce = self.coerce_expr(ce, &elem_ty);
                        out.push(ce);
                    }
                    InferredExpr {
                        kind: InferredExprKind::Array(out),
                        ty: InferTy::Array {
                            elem: Box::new(elem_ty),
                            len: elems.len(),
                        },
                        span,
                    }
                }
                ArrayKind::Repeat { value, count } => {
                    let elem_exp = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                        Some(InferTy::Array { elem, .. }) => Some(*elem),
                        _ => None,
                    };
                    let val_out = self.check_expr_expect(value, elem_exp.as_ref());
                    let cnt_out = self.check_expr_expect(count, Some(&InferTy::Usize));
                    self.unify(&cnt_out.ty, &InferTy::Usize, count.span());
                    let len = match &cnt_out.kind {
                        InferredExprKind::Lit(InferredLit::Int { val, .. }) if *val >= 0 => {
                            *val as usize
                        }
                        _ => {
                            self.emit("T0105", "array repeat length must be an integer literal", count.span());
                            0
                        }
                    };
                    let ty = InferTy::Array {
                        elem: Box::new(val_out.ty.clone()),
                        len,
                    };
                    InferredExpr {
                        kind: InferredExprKind::ArrayRepeat {
                            value: Box::new(val_out),
                            count: len,
                        },
                        ty,
                        span,
                    }
                }
            },
            Expr::StructLit {
                path, fields, rest, ..
            } => self.check_struct_lit(path, fields, rest.as_deref(), span),
            Expr::Field {
                base,
                field,
                field_span,
                ..
            } => self.check_field_access(base, field, *field_span, span),
            Expr::Index { base, index, .. } => self.check_index_mode(base, index, false, span),
            Expr::Unary { op, expr: inner, .. } => self.check_unary(*op, inner, expected, span),
            Expr::Reference {
                is_mut,
                expr: inner,
                ..
            } => {
                let inner_exp = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                    Some(InferTy::Ref { inner: ei, .. }) => Some(*ei),
                    _ => None,
                };
                let inner_out = if *is_mut
                    && let Expr::Index { base, index, .. } = inner.peel_parens()
                {
                    self.check_index_mode(base, index, true, inner.span())
                } else {
                    self.check_expr_expect(inner, inner_exp.as_ref())
                };
                if *is_mut {
                    self.mark_expr_mutated(&inner_out);
                }
                let ty = InferTy::Ref {
                    is_mut: *is_mut,
                    inner: Box::new(inner_out.ty.clone()),
                };
                InferredExpr {
                    kind: InferredExprKind::Ref {
                        is_mut: *is_mut,
                        expr: Box::new(inner_out),
                    },
                    ty,
                    span,
                }
            }
            Expr::Binary { op, lhs, rhs, .. } => self.check_binary(*op, lhs, rhs, span),
            Expr::Cast {
                expr: inner, ty, ..
            } => {
                let target_ty = self.resolve_ty_infer(ty);
                let is_box_dyn_target = matches!(
                    self.tcx.resolve_shallow(&target_ty),
                    InferTy::Box(ref ei)
                        if matches!(
                            self.tcx.resolve_shallow(ei),
                            InferTy::DynTrait { .. } | InferTy::DynFn { .. } | InferTy::DynError
                        )
                );
                if is_box_dyn_target {
                    let inner_out = self.check_expr_expect(inner, Some(&target_ty));
                    return self.coerce_expr(inner_out, &target_ty);
                }
                let inner_out = self.check_expr_expect(inner, None);
                self.obligations.push(Obligation::Cast {
                    from: inner_out.ty.clone(),
                    to: target_ty.clone(),
                    span,
                });
                InferredExpr {
                    kind: InferredExprKind::Cast {
                        expr: Box::new(inner_out),
                        target_ty: target_ty.clone(),
                    },
                    ty: target_ty,
                    span,
                }
            }
            Expr::Try { expr: inner, .. } => self.check_try(inner, span),
            Expr::Await { expr: inner, .. } => {
                let inner_out = self.check_expr_expect(inner, None);
                let resolved_inner = self.tcx.resolve_shallow(&inner_out.ty);
                let out_ty = match resolved_inner {
                    InferTy::Future(inner_t) => *inner_t,
                    InferTy::Cap(CapTyKind::AgentHandle) => InferTy::Result {
                        ok: Box::new(InferTy::Cap(CapTyKind::Report)),
                        err: Box::new(InferTy::TineError),
                    },
                    InferTy::Error => InferTy::Error,
                    other => {
                        self.emit(
                            "T0105",
                            format!("`{}` is not a future and cannot be `.await`ed", format_infer_ty(&other)),
                            span,
                        );
                        InferTy::Error
                    }
                };
                InferredExpr {
                    kind: InferredExprKind::Await(Box::new(inner_out)),
                    ty: out_ty,
                    span,
                }
            }
            Expr::Call { callee, args, .. } => self.check_call(callee, args, expected, span),
            Expr::MethodCall {
                receiver,
                method,
                turbofish,
                args,
                ..
            } => self.check_method_call(receiver, method, turbofish, args, expected, span),
            Expr::Closure {
                is_move,
                is_async,
                params,
                ret_ty,
                body,
                ..
            } => self.check_closure(*is_move, *is_async, params, ret_ty.as_ref(), body, expected, span),
            Expr::Range {
                start,
                end,
                inclusive,
                ..
            } => {
                let elem_exp = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                    Some(InferTy::Range(t)) | Some(InferTy::RangeInclusive(t)) => Some(*t),
                    _ => None,
                };
                let elem_ty = elem_exp.unwrap_or_else(|| self.tcx.fresh_var());
                let s_out = start.as_ref().map(|s| {
                    let c = self.check_expr_expect(s, Some(&elem_ty));
                    self.unify(&c.ty, &elem_ty, s.span());
                    Box::new(c)
                });
                let e_out = end.as_ref().map(|e| {
                    let c = self.check_expr_expect(e, Some(&elem_ty));
                    self.unify(&c.ty, &elem_ty, e.span());
                    Box::new(c)
                });
                let ty = if *inclusive {
                    InferTy::RangeInclusive(Box::new(elem_ty))
                } else {
                    InferTy::Range(Box::new(elem_ty))
                };
                InferredExpr {
                    kind: InferredExprKind::Range {
                        start: s_out,
                        end: e_out,
                        inclusive: *inclusive,
                    },
                    ty,
                    span,
                }
            }
            Expr::Block(b) if b.is_async => self.check_async_block(b, expected),
            Expr::Block(b) => {
                let mut cb = self.check_block(b, expected);
                if let Some(exp) = expected {
                    let exp_s = self.tcx.resolve_shallow(exp);
                    if !matches!(exp_s, InferTy::ImplInto(_)) {
                        self.coerce_block_tail(&mut cb, &exp_s);
                    }
                }
                let ty = cb.ty.clone();
                InferredExpr {
                    kind: InferredExprKind::Block(cb),
                    ty,
                    span,
                }
            }
            Expr::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => self.check_if(cond, then_branch, else_branch.as_deref(), expected, span),
            Expr::Match { expr: scrut, arms, .. } => {
                self.check_match(scrut, arms, expected, span)
            }
            Expr::Loop { label, body, .. } => {
                let res_ty = expected.cloned().unwrap_or_else(|| self.tcx.fresh_var());
                self.break_stack.push(BreakTarget {
                    label: label.clone(),
                    kind: BreakKind::Loop,
                    result_ty: res_ty.clone(),
                });
                let b_out = self.check_block(body, Some(&InferTy::Unit));
                self.coerce_or_unify(&b_out.ty, &InferTy::Unit, body.span);
                self.break_stack.pop();
                // If no `break value` occurred and `res_ty` is still unbound, loop diverges (`Never`)?
                // Actually if no `break`, `loop {}` has type `!`. If `break` with no value, `()`.
                let final_ty = match self.tcx.resolve_shallow(&res_ty) {
                    InferTy::TyVar(_) => InferTy::Never,
                    other => other,
                };
                InferredExpr {
                    kind: InferredExprKind::Loop {
                        label: label.clone(),
                        body: b_out,
                    },
                    ty: final_ty,
                    span,
                }
            }
            Expr::While {
                label, cond, body, ..
            } => {
                if let Expr::Let { pat, expr: scrut, .. } = cond.peel_parens() {
                    let scrut_out = self.check_expr_expect(scrut, None);
                    self.push_scope();
                    let pat_out = self.bind_pat(pat, &scrut_out.ty, false, None, false);
                    self.break_stack.push(BreakTarget {
                        label: label.clone(),
                        kind: BreakKind::WhileOrFor,
                        result_ty: InferTy::Unit,
                    });
                    let b_out = self.check_block(body, Some(&InferTy::Unit));
                    self.coerce_or_unify(&b_out.ty, &InferTy::Unit, body.span);
                    self.break_stack.pop();
                    self.pop_scope();
                    return InferredExpr {
                        kind: InferredExprKind::WhileLet {
                            label: label.clone(),
                            pat: pat_out,
                            scrutinee: Box::new(scrut_out),
                            body: b_out,
                        },
                        ty: InferTy::Unit,
                        span,
                    };
                }
                self.push_scope();
                let c_out = self.check_cond_expr(cond);
                self.break_stack.push(BreakTarget {
                    label: label.clone(),
                    kind: BreakKind::WhileOrFor,
                    result_ty: InferTy::Unit,
                });
                let b_out = self.check_block(body, Some(&InferTy::Unit));
                self.coerce_or_unify(&b_out.ty, &InferTy::Unit, body.span);
                self.break_stack.pop();
                self.pop_scope();
                InferredExpr {
                    kind: InferredExprKind::While {
                        label: label.clone(),
                        cond: Box::new(c_out),
                        body: b_out,
                    },
                    ty: InferTy::Unit,
                    span,
                }
            }
            Expr::For {
                label,
                pat,
                iter,
                body,
                ..
            } => {
                let raw_iter_out = self.check_expr_expect(iter, None);
                let (iter_out, elem_ty) = self.coerce_into_iter(raw_iter_out, iter.span());
                self.push_scope();
                let pat_out = self.bind_pat(pat, &elem_ty, false, None, true);
                self.break_stack.push(BreakTarget {
                    label: label.clone(),
                    kind: BreakKind::WhileOrFor,
                    result_ty: InferTy::Unit,
                });
                let b_out = self.check_block(body, Some(&InferTy::Unit));
                self.coerce_or_unify(&b_out.ty, &InferTy::Unit, body.span);
                self.break_stack.pop();
                self.pop_scope();
                InferredExpr {
                    kind: InferredExprKind::For {
                        label: label.clone(),
                        pat: pat_out,
                        iter: Box::new(iter_out),
                        body: b_out,
                    },
                    ty: InferTy::Unit,
                    span,
                }
            }
            Expr::Break { label, value, .. } => {
                let val_out = value.as_ref().map(|v| Box::new(self.check_expr_expect(v, None)));
                let target_idx = if let Some(lbl) = label {
                    self.break_stack.iter().rposition(|b| b.label.as_ref() == Some(lbl))
                } else {
                    self.break_stack
                        .iter()
                        .rposition(|b| matches!(b.kind, BreakKind::Loop | BreakKind::WhileOrFor))
                };
                match target_idx {
                    Some(idx) => {
                        let kind = self.break_stack[idx].kind;
                        let target_ty = self.break_stack[idx].result_ty.clone();
                        match (kind, &val_out) {
                            (BreakKind::WhileOrFor, Some(_)) => {
                                self.emit("T0105", "`break` with a value is not allowed in `while` or `for` loops", span);
                            }
                            (BreakKind::Loop | BreakKind::Block, Some(v)) => {
                                self.coerce_or_unify(&v.ty, &target_ty, span);
                            }
                            (BreakKind::Loop | BreakKind::Block, None) => {
                                self.unify(&InferTy::Unit, &target_ty, span);
                            }
                            (BreakKind::WhileOrFor, None) => {}
                        }
                    }
                    None => {
                        self.emit(
                            "T0105",
                            if let Some(l) = label {
                                format!("use of undeclared label `{l}`")
                            } else {
                                "`break` outside of a loop".to_string()
                            },
                            span,
                        );
                    }
                }
                InferredExpr {
                    kind: InferredExprKind::Break {
                        label: label.clone(),
                        value: val_out,
                    },
                    ty: InferTy::Never,
                    span,
                }
            }
            Expr::Continue { label, .. } => {
                let ok = if let Some(lbl) = label {
                    self.break_stack
                        .iter()
                        .any(|b| b.label.as_ref() == Some(lbl) && b.kind != BreakKind::Block)
                } else {
                    self.break_stack.iter().any(|b| b.kind != BreakKind::Block)
                };
                if !ok {
                    self.emit("T0105", "`continue` outside of a loop", span);
                }
                InferredExpr {
                    kind: InferredExprKind::Continue {
                        label: label.clone(),
                    },
                    ty: InferTy::Never,
                    span,
                }
            }
            Expr::Return { value, .. } => {
                let expected_ret = self.ret_ty.clone();
                let val_out = if let Some(v) = value {
                    let e = self.check_expr_expect(v, Some(&expected_ret));
                    if let Some((_, item_ty)) = self.impl_iter_ret.clone() {
                        let resolved = self.tcx.resolve_deep(&e.ty);
                        if let InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } = &resolved {
                            self.unify(item, &item_ty, v.span());
                        }
                        if let Some(prev) = self.impl_iter_concrete.clone() {
                            self.unify(&resolved, &prev, v.span());
                        } else {
                            self.impl_iter_concrete = Some(resolved);
                        }
                        Box::new(e)
                    } else {
                        Box::new(self.coerce_expr(e, &expected_ret))
                    }
                } else {
                    self.unify(&InferTy::Unit, &expected_ret, span);
                    return InferredExpr {
                        kind: InferredExprKind::Return { value: None },
                        ty: InferTy::Never,
                        span,
                    };
                };
                InferredExpr {
                    kind: InferredExprKind::Return {
                        value: Some(val_out),
                    },
                    ty: InferTy::Never,
                    span,
                }
            }
            Expr::MacroCall(mc) => self.check_macro(mc, expected),
            Expr::Let { pat, expr: scrut, .. } => {
                self.emit(
                    "T0105",
                    "`let` expressions are only permitted directly in `if`, `while`, and `match` guard conditions (including `&&` chains)",
                    span,
                );
                let s_out = self.check_expr_expect(scrut, None);
                let _p_out = self.bind_pat(pat, &s_out.ty, false, None, false);
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                }
            }
            Expr::Underscore(_) => {
                self.emit("T0105", "`_` is not valid in expression position", span);
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                }
            }
            _ => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                ty: InferTy::Error,
                span,
            },
        }
    }

    fn check_lit(&mut self, lit: &Lit, is_neg: bool, expected: Option<&InferTy>) -> InferredExpr {
        let span = lit.span();
        match lit {
            Lit::Bool { value, .. } => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(*value)),
                ty: InferTy::Bool,
                span,
            },
            Lit::Char { value, .. } => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Char(*value)),
                ty: InferTy::Char,
                span,
            },
            Lit::Str { value, .. } => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Str(value.clone())),
                ty: InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::Str),
                },
                span,
            },
            Lit::Byte { value, .. } => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Byte(*value)),
                ty: InferTy::U8,
                span,
            },
            Lit::ByteStr { value, .. } => {
                let len = value.len();
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::ByteStr(value.clone())),
                    ty: InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Array {
                            elem: Box::new(InferTy::U8),
                            len,
                        }),
                    },
                    span,
                }
            }
            Lit::Int(il) => {
                let ty = match il.suffix.as_deref() {
                    Some("i8") => InferTy::I8,
                    Some("i16") => InferTy::I16,
                    Some("i32") => InferTy::I32,
                    Some("i64") => InferTy::I64,
                    Some("i128") => InferTy::I128,
                    Some("isize") => InferTy::Isize,
                    Some("u8") => InferTy::U8,
                    Some("u16") => InferTy::U16,
                    Some("u32") => InferTy::U32,
                    Some("u64") => InferTy::U64,
                    Some("u128") => InferTy::U128,
                    Some("usize") => InferTy::Usize,
                    Some(other) => {
                        self.emit(
                            "T0101",
                            format!("unsupported integer literal suffix `{other}` in Tine"),
                            span,
                        );
                        InferTy::Error
                    }
                    None => {
                        if let Some(exp) = expected.map(|e| self.tcx.resolve_shallow(e))
                            && exp.is_integer()
                        {
                            exp
                        } else {
                            self.tcx.fresh_int_var()
                        }
                    }
                };
                if il.value.is_none() {
                    self.emit(
                        "T0105",
                        format!("integer literal `{}` out of range for `u128`", il.raw),
                        span,
                    );
                }
                let raw_u = il.value.unwrap_or(0);
                let val = if is_neg {
                    0i128.wrapping_sub(raw_u as i128)
                } else {
                    raw_u as i128
                };
                self.obligations.push(Obligation::IntRange {
                    val: raw_u,
                    is_neg,
                    ty: ty.clone(),
                    span,
                });
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Int {
                        val,
                        raw_u128: raw_u,
                        is_neg,
                    }),
                    ty,
                    span,
                }
            }
            Lit::Float(fl) => {
                let ty = match fl.suffix.as_deref() {
                    Some("f32") => InferTy::F32,
                    Some("f64") => InferTy::F64,
                    None => match expected.map(|e| self.tcx.resolve_shallow(e)) {
                        Some(InferTy::F32) => InferTy::F32,
                        Some(InferTy::F64) => InferTy::F64,
                        _ => self.tcx.fresh_float_var(),
                    },
                    Some(other) => {
                        self.emit(
                            "T0101",
                            format!("unsupported float literal suffix `{other}` in Tine (use `f32` or `f64`)"),
                            span,
                        );
                        InferTy::Error
                    }
                };
                let f64_ok = fl.value.is_some();
                if ty != InferTy::Error {
                    self.obligations.push(Obligation::FloatRange {
                        value_str: fl.value_str.clone(),
                        f64_ok,
                        ty: ty.clone(),
                        span,
                    });
                }
                let val = fl.value.unwrap_or(0.0);
                let val32 = fl.value_str.parse::<f32>().unwrap_or(val as f32);
                let final_val = if is_neg { -val } else { val };
                let final_val32 = if is_neg { -val32 } else { val32 };
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Float {
                        val: final_val,
                        val32: final_val32,
                    }),
                    ty,
                    span,
                }
            }
            Lit::CStr { .. } => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Str(String::new())),
                ty: InferTy::Error,
                span,
            },
        }
    }

    fn resolve_single_ident_pattern_value(&self, name: &str) -> Option<ResolvedValueTarget> {
        let m = &self.raw.modules[self.mod_id.0];
        if let Some((imp, _)) = m.imported_values.get(name) {
            return Some(imp.clone());
        }
        if let Some(&(cid, _)) = m.consts.get(name) {
            return Some(ResolvedValueTarget::Const(cid));
        }
        if let Some(&(sid, _)) = m.structs.get(name)
            && matches!(self.raw.structs[sid.0].kind, RawStructKind::Unit)
        {
            return Some(ResolvedValueTarget::StructCtor(sid));
        }
        match name {
            "None" => Some(ResolvedValueTarget::BuiltinVariant {
                kind: BuiltinVariantRef::None,
            }),
            _ => None,
        }
    }

    fn resolve_value_path(&mut self, path: &Path, emit_err: bool) -> Option<ResolvedValueTarget> {
        let segs: Vec<&str> = path.segments.iter().map(|s| s.ident.as_str()).collect();
        if segs.is_empty() {
            return None;
        }
        if segs.len() == 1 && !path.leading_colon && path.qualified_self.is_none() {
            let name = segs[0];
            let m = &self.raw.modules[self.mod_id.0];
            if let Some(&(fid, _)) = m.fns.get(name) {
                return Some(ResolvedValueTarget::Fn(fid));
            }
            if let Some(&(cid, _)) = m.consts.get(name) {
                return Some(ResolvedValueTarget::Const(cid));
            }
            if let Some(&(sid, _)) = m.structs.get(name)
                && !matches!(self.raw.structs[sid.0].kind, RawStructKind::Named(_))
            {
                return Some(ResolvedValueTarget::StructCtor(sid));
            }
            if let Some((imp, _)) = m.imported_values.get(name) {
                return Some(imp.clone());
            }
            // Rust standard prelude constructors/fns
            match name {
                "Some" => return Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::Some }),
                "None" => return Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::None }),
                "Ok" => return Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::Ok }),
                "Err" => return Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::Err }),
                "drop" => return Some(ResolvedValueTarget::BuiltinFn("std::mem::drop".to_string())),
                _ => {}
            }
            if m.has_prelude && builtins().free_fns.contains_key(name) {
                return Some(ResolvedValueTarget::BuiltinFn(format!("tine_std::cx::{name}")));
            }
            if m.has_prelude {
                match name {
                    "from_json" | "from_json_str" | "to_json" | "to_json_string" => {
                        return Some(ResolvedValueTarget::BuiltinFn(format!("tine_std::json::{name}")));
                    }
                    "parent_dir" => {
                        return Some(ResolvedValueTarget::BuiltinFn(
                            "tine_std::path::parent_dir".to_string(),
                        ));
                    }
                    _ => {}
                }
            }
            if emit_err {
                self.emit("T0101", format!("cannot find value `{name}` in this scope"), path.span);
            }
            return None;
        }

        if path.qualified_self.is_some() {
            if emit_err {
                self.emit(
                    "T0014",
                    format!(
                        "qualified associated path `{}` is not supported in Tine",
                        path.joined_names()
                    ),
                    path.span,
                );
            }
            return None;
        }

        let (parent_segs, leaf) = (&segs[..segs.len() - 1], segs[segs.len() - 1]);
        // Check `Self::foo`
        if parent_segs == ["Self"]
            && let Some(sty) = self.self_ty.clone()
        {
            return self.resolve_type_assoc_value(&sty, leaf, path.span);
        }
        // Check `T::foo` where T is generic param
        if parent_segs.len() == 1
            && let Some(gp) = self.generic_params.iter().find(|g| g.name == parent_segs[0])
            && leaf == "default"
        {
            return Some(ResolvedValueTarget::BuiltinFn(format!("__generic_{}::default", gp.index)));
        }

        match self
            .raw
            .resolve_module_path(self.mod_id, parent_segs, path.span, false, self.diags)
        {
            Some(ResolvedModTarget::UserMod(m_id)) => {
                let can_see_priv = self.raw.is_visible(self.mod_id, m_id, false);
                let m = &self.raw.modules[m_id.0];
                if let Some(&(fid, is_pub)) = m.fns.get(leaf) {
                    if !is_pub && !can_see_priv {
                        self.emit("T0104", format!("function `{leaf}` is private"), path.span);
                    }
                    return Some(ResolvedValueTarget::Fn(fid));
                }
                if let Some(&(cid, is_pub)) = m.consts.get(leaf) {
                    if !is_pub && !can_see_priv {
                        self.emit("T0104", format!("constant `{leaf}` is private"), path.span);
                    }
                    return Some(ResolvedValueTarget::Const(cid));
                }
                if let Some(&(sid, is_pub)) = m.structs.get(leaf)
                    && !matches!(self.raw.structs[sid.0].kind, RawStructKind::Named(_))
                {
                    if !is_pub && !can_see_priv {
                        self.emit("T0104", format!("struct `{leaf}` is private"), path.span);
                    }
                    return Some(ResolvedValueTarget::StructCtor(sid));
                }
                if let Some((imp, is_pub)) = m.imported_values.get(leaf) {
                    if !*is_pub && !can_see_priv {
                        self.emit("T0104", format!("item `{leaf}` is private"), path.span);
                    }
                    return Some(imp.clone());
                }
                // Check inherent assoc fns on struct in `m_id`?
                if emit_err {
                    self.emit("T0101", format!("cannot find `{leaf}` in module `{}`", m.name), path.span);
                }
                None
            }
            Some(ResolvedModTarget::EnumType(eid)) => {
                if let Some((vidx, _)) = self.raw.enums[eid.0]
                    .variants
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v.name == leaf)
                {
                    return Some(ResolvedValueTarget::EnumVariant {
                        enum_id: eid,
                        variant_idx: vidx,
                    });
                }
                if let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Enum(eid))
                    && let Some(cands) = methods.get(leaf)
                    && let Some(&fid) = cands.first()
                {
                    let fdef = &self.raw.fns[fid.0];
                    if !self.raw.is_visible(self.mod_id, fdef.module_id, fdef.is_pub) {
                        self.emit(
                            "T0104",
                            format!("associated function `{leaf}` is private"),
                            path.span,
                        );
                    }
                    return Some(ResolvedValueTarget::Fn(fid));
                }
                if emit_err {
                    self.emit("T0101", format!("enum `{}` has no variant or method `{leaf}`", self.raw.enums[eid.0].name), path.span);
                }
                None
            }
            Some(ResolvedModTarget::BuiltinEnum(bt)) => {
                if let Some(v) = lookup_builtin_enum_variant(bt, leaf) {
                    return Some(v);
                }
                let full = match bt {
                    BuiltinTypeTarget::String => format!("String::{leaf}"),
                    BuiltinTypeTarget::Vec => format!("Vec::{leaf}"),
                    BuiltinTypeTarget::BTreeMap => format!("BTreeMap::{leaf}"),
                    BuiltinTypeTarget::BTreeSet => format!("BTreeSet::{leaf}"),
                    BuiltinTypeTarget::HashMap => format!("HashMap::{leaf}"),
                    BuiltinTypeTarget::HashSet => format!("HashSet::{leaf}"),
                    BuiltinTypeTarget::Box => format!("Box::{leaf}"),
                    BuiltinTypeTarget::Regex => format!("Regex::{leaf}"),
                    BuiltinTypeTarget::I8 => format!("i8::{leaf}"),
                    BuiltinTypeTarget::I16 => format!("i16::{leaf}"),
                    BuiltinTypeTarget::I32 => format!("i32::{leaf}"),
                    BuiltinTypeTarget::I64 => format!("i64::{leaf}"),
                    BuiltinTypeTarget::I128 => format!("i128::{leaf}"),
                    BuiltinTypeTarget::Isize => format!("isize::{leaf}"),
                    BuiltinTypeTarget::U8 => format!("u8::{leaf}"),
                    BuiltinTypeTarget::U16 => format!("u16::{leaf}"),
                    BuiltinTypeTarget::U32 => format!("u32::{leaf}"),
                    BuiltinTypeTarget::U64 => format!("u64::{leaf}"),
                    BuiltinTypeTarget::U128 => format!("u128::{leaf}"),
                    BuiltinTypeTarget::Usize => format!("usize::{leaf}"),
                    BuiltinTypeTarget::F32 => format!("f32::{leaf}"),
                    BuiltinTypeTarget::F64 => format!("f64::{leaf}"),
                    BuiltinTypeTarget::Char => format!("char::{leaf}"),
                    BuiltinTypeTarget::Cap(c) => format!("{}::{leaf}", c.as_str()),
                    _ => format!("{bt:?}::{leaf}"),
                };
                Some(ResolvedValueTarget::BuiltinFn(full))
            }
            Some(ResolvedModTarget::StdMod(prefix)) => {
                let full = format!("{prefix}::{leaf}");
                if builtins().std_module_fns.contains_key(&full) {
                    return Some(ResolvedValueTarget::BuiltinFn(full));
                }
                match full.as_str() {
                    "std::fmt::Error" => {
                        return Some(ResolvedValueTarget::BuiltinVariant {
                            kind: BuiltinVariantRef::FmtError,
                        });
                    }
                    "std::fmt::Alignment::Left" => {
                        return Some(ResolvedValueTarget::BuiltinVariant {
                            kind: BuiltinVariantRef::FmtAlignmentLeft,
                        });
                    }
                    "std::fmt::Alignment::Right" => {
                        return Some(ResolvedValueTarget::BuiltinVariant {
                            kind: BuiltinVariantRef::FmtAlignmentRight,
                        });
                    }
                    "std::fmt::Alignment::Center" => {
                        return Some(ResolvedValueTarget::BuiltinVariant {
                            kind: BuiltinVariantRef::FmtAlignmentCenter,
                        });
                    }
                    "std::iter::once"
                    | "std::iter::repeat"
                    | "std::iter::empty"
                    | "std::iter::from_fn"
                    | "std::iter::successors" => {
                        return Some(ResolvedValueTarget::BuiltinFn(full));
                    }
                    _ => {}
                }
                if emit_err {
                    self.emit("T0101", format!("cannot find value `{leaf}` in module `{prefix}`"), path.span);
                }
                None
            }
            None => {
                // Check if `parent_segs` is a struct name (e.g. `Point::new` or `mod::Point::new`)
                let parent_path = Path {
                    leading_colon: path.leading_colon,
                    qualified_self: None,
                    segments: path.segments[..path.segments.len() - 1].to_vec(),
                    span: path.span,
                };
                if let Some(tt) = self.resolve_type_path_for_pat(&parent_path) {
                    let parent_targs = self.resolve_path_turbofish(&parent_path);
                    let padded_targs = if !parent_targs.is_empty() {
                        parent_targs
                    } else if let ResolvedTypeTarget::TypeAlias(tid) = tt {
                        self.raw.type_aliases[tid.0]
                            .generic_params
                            .iter()
                            .map(|_| self.tcx.fresh_var())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let ty = self.raw.instantiate_type_target(tt, padded_targs, path.span, self.diags);
                    return self.resolve_type_assoc_value(&ty, leaf, path.span);
                }
                if parent_segs == ["ToString"] && leaf == "to_string" {
                    return Some(ResolvedValueTarget::BuiltinFn("ToString::to_string".to_string()));
                }
                if parent_segs == ["Default"] && leaf == "default" {
                    return Some(ResolvedValueTarget::BuiltinFn("Default::default".to_string()));
                }
                if parent_segs == ["Clone"] && leaf == "clone" {
                    return Some(ResolvedValueTarget::BuiltinFn("Clone::clone".to_string()));
                }
                if emit_err {
                    self.emit("T0101", format!("cannot resolve path `{}`", path.joined_names()), path.span);
                }
                None
            }
        }
    }

    fn resolve_type_assoc_value(
        &mut self,
        ty: &InferTy,
        leaf: &str,
        span: Span,
    ) -> Option<ResolvedValueTarget> {
        match ty {
            InferTy::Struct { id, .. } => {
                if let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Struct(*id))
                    && let Some(cands) = methods.get(leaf)
                    && let Some((fid, _)) = self.select_inherent_method(cands, ty)
                {
                    let fdef = &self.raw.fns[fid.0];
                    if !self.raw.is_visible(self.mod_id, fdef.module_id, fdef.is_pub) {
                        self.emit("T0104", format!("associated function `{leaf}` is private"), span);
                    }
                    return Some(ResolvedValueTarget::Fn(fid));
                }
                if leaf == "default" {
                    return Some(ResolvedValueTarget::BuiltinFn(format!("__struct_{}::default", id.0)));
                }
            }
            InferTy::Enum { id, .. } => {
                if let Some((vidx, _)) = self.raw.enums[id.0]
                    .variants
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v.name == leaf)
                {
                    return Some(ResolvedValueTarget::EnumVariant {
                        enum_id: *id,
                        variant_idx: vidx,
                    });
                }
                if let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Enum(*id))
                    && let Some(cands) = methods.get(leaf)
                    && let Some((fid, _)) = self.select_inherent_method(cands, ty)
                {
                    let fdef = &self.raw.fns[fid.0];
                    if !self.raw.is_visible(self.mod_id, fdef.module_id, fdef.is_pub) {
                        self.emit("T0104", format!("associated function `{leaf}` is private"), span);
                    }
                    return Some(ResolvedValueTarget::Fn(fid));
                }
            }
            InferTy::Rc(_) => return Some(ResolvedValueTarget::BuiltinFn(format!("Rc::{leaf}"))),
            InferTy::Weak(_) => return Some(ResolvedValueTarget::BuiltinFn(format!("Weak::{leaf}"))),
            InferTy::RefCell(_) => return Some(ResolvedValueTarget::BuiltinFn(format!("RefCell::{leaf}"))),
            InferTy::Cell(_) => return Some(ResolvedValueTarget::BuiltinFn(format!("Cell::{leaf}"))),
            _ => {}
        }
        let _ = span;
        None
    }

    fn resolve_type_path_for_pat(&mut self, path: &Path) -> Option<ResolvedTypeTarget> {
        if path.qualified_self.is_some() {
            return None;
        }
        let segs: Vec<&str> = path.segments.iter().map(|s| s.ident.as_str()).collect();
        if segs.is_empty() {
            return None;
        }
        if segs.len() == 1 && !path.leading_colon {
            let name = segs[0];
            if name == "Self"
                && let Some(InferTy::Struct { id, .. }) = &self.self_ty
            {
                return Some(ResolvedTypeTarget::Struct(*id));
            }
            if let Some(&(sid, _)) = self.raw.modules[self.mod_id.0].structs.get(name) {
                return Some(ResolvedTypeTarget::Struct(sid));
            }
            if let Some(&(eid, _)) = self.raw.modules[self.mod_id.0].enums.get(name) {
                return Some(ResolvedTypeTarget::Enum(eid));
            }
            if let Some(&(tid, _)) = self.raw.modules[self.mod_id.0].type_aliases.get(name) {
                return Some(ResolvedTypeTarget::TypeAlias(tid));
            }
            if let Some((imp, _)) = self.raw.modules[self.mod_id.0].imported_types.get(name) {
                return Some(imp.clone());
            }
            return lookup_builtin_type_name(name, self.raw.modules[self.mod_id.0].has_prelude)
                .map(ResolvedTypeTarget::Builtin);
        }
        let (parent_segs, leaf) = (&segs[..segs.len() - 1], segs[segs.len() - 1]);
        let mut dummy_diags = Vec::new();
        match self.raw.resolve_module_path(self.mod_id, parent_segs, path.span, false, &mut dummy_diags) {
            Some(ResolvedModTarget::UserMod(m_id)) => {
                let can_see_priv = self.raw.is_visible(self.mod_id, m_id, false);
                let m = &self.raw.modules[m_id.0];
                if let Some(&(sid, is_pub)) = m.structs.get(leaf) {
                    if !is_pub && !can_see_priv {
                        self.emit("T0104", format!("struct `{leaf}` is private"), path.span);
                    }
                    return Some(ResolvedTypeTarget::Struct(sid));
                }
                if let Some(&(eid, is_pub)) = m.enums.get(leaf) {
                    if !is_pub && !can_see_priv {
                        self.emit("T0104", format!("enum `{leaf}` is private"), path.span);
                    }
                    return Some(ResolvedTypeTarget::Enum(eid));
                }
                if let Some(&(tid, is_pub)) = m.type_aliases.get(leaf) {
                    if !is_pub && !can_see_priv {
                        self.emit("T0104", format!("type alias `{leaf}` is private"), path.span);
                    }
                    return Some(ResolvedTypeTarget::TypeAlias(tid));
                }
                if let Some((imp, is_pub)) = m.imported_types.get(leaf) {
                    if !*is_pub && !can_see_priv {
                        self.emit("T0104", format!("type `{leaf}` is private"), path.span);
                    }
                    return Some(imp.clone());
                }
                None
            }
            Some(ResolvedModTarget::StdMod(prefix)) => {
                let full = format!("{prefix}::{leaf}");
                match full.as_str() {
                    "std::rc::Rc" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Rc)),
                    "std::rc::Weak" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Weak)),
                    "std::cell::RefCell" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RefCell)),
                    "std::cell::Cell" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cell)),
                    "std::cell::Ref" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Ref)),
                    "std::cell::RefMut" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RefMut)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn check_path_expr(&mut self, path: &Path) -> InferredExpr {
        let span = path.span;
        if let Some(name) = path.as_ident()
            && let Some((vid, ty, _)) = self.lookup_local(name, span)
        {
            return InferredExpr {
                kind: InferredExprKind::Var(vid),
                ty,
                span,
            };
        }

        let Some(target) = self.resolve_value_path(path, true) else {
            return InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                ty: InferTy::Error,
                span,
            };
        };

        let explicit_targs = self.resolve_path_turbofish(path);

        match target {
            ResolvedValueTarget::Const(cid) => {
                let cty = self.raw.consts[cid.0].ty.clone();
                InferredExpr {
                    kind: InferredExprKind::Const(cid),
                    ty: cty,
                    span,
                }
            }
            ResolvedValueTarget::Fn(fid) => {
                let fdef = &self.raw.fns[fid.0];
                let targs: Vec<InferTy> = if !explicit_targs.is_empty() {
                    explicit_targs
                } else {
                    fdef.generic_params
                        .iter()
                        .map(|_| self.tcx.fresh_var())
                        .collect()
                };
                let params: Vec<InferTy> = fdef
                    .params
                    .iter()
                    .map(|p| substitute_infer_ty(&p.ty, &targs, fdef.owner_self_ty.as_ref()))
                    .collect();
                let mut ret = substitute_infer_ty(&fdef.ret_ty, &targs, fdef.owner_self_ty.as_ref());
                if fdef.is_async {
                    ret = InferTy::Future(Box::new(ret));
                }
                let owner_self = fdef.owner_self_ty.clone();
                self.push_fn_bound_obligations(fid, &targs, owner_self.as_ref(), span);
                InferredExpr {
                    kind: InferredExprKind::FnRef {
                        fn_id: fid,
                        type_args: targs.clone(),
                    },
                    ty: InferTy::FnDef {
                        fn_id: fid,
                        type_args: targs,
                        params,
                        ret: Box::new(ret),
                    },
                    span,
                }
            }
            ResolvedValueTarget::StructCtor(sid) => {
                let sdef = &self.raw.structs[sid.0];
                let targs: Vec<InferTy> = if !explicit_targs.is_empty() {
                    explicit_targs
                } else {
                    sdef.generic_params
                        .iter()
                        .map(|_| self.tcx.fresh_var())
                        .collect()
                };
                let sty = InferTy::Struct {
                    id: sid,
                    args: targs,
                };
                match &sdef.kind {
                    RawStructKind::Unit => InferredExpr {
                        kind: InferredExprKind::StructLit {
                            struct_id: sid,
                            type_args: Vec::new(),
                            fields: Vec::new(),
                            rest: None,
                        },
                        ty: sty,
                        span,
                    },
                    RawStructKind::Tuple(ftys) => {
                        let params: Vec<InferTy> = ftys
                            .iter()
                            .map(|t| substitute_infer_ty(t, &[], Some(&sty)))
                            .collect();
                        InferredExpr {
                            kind: InferredExprKind::BuiltinFnRef {
                                path: format!("__struct_ctor_{}", sid.0),
                                type_args: Vec::new(),
                            },
                            ty: InferTy::FnPtr {
                                params,
                                ret: Box::new(sty),
                            },
                            span,
                        }
                    }
                    RawStructKind::Named(_) => {
                        self.emit("T0105", format!("struct `{}` requires `{{ .. }}` syntax", sdef.name), span);
                        InferredExpr {
                            kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                            ty: InferTy::Error,
                            span,
                        }
                    }
                }
            }
            ResolvedValueTarget::EnumVariant {
                enum_id,
                variant_idx,
            } => {
                let edef = &self.raw.enums[enum_id.0];
                let targs: Vec<InferTy> = edef
                    .generic_params
                    .iter()
                    .map(|_| self.tcx.fresh_var())
                    .collect();
                let ety = InferTy::Enum {
                    id: enum_id,
                    args: targs.clone(),
                };
                match &edef.variants[variant_idx].kind {
                    RawStructKind::Unit => InferredExpr {
                        kind: InferredExprKind::EnumVariantLit {
                            enum_id,
                            type_args: targs,
                            variant_idx,
                            fields: Vec::new(),
                        },
                        ty: ety,
                        span,
                    },
                    RawStructKind::Tuple(ftys) => {
                        let params: Vec<InferTy> = ftys
                            .iter()
                            .map(|t| substitute_infer_ty(t, &targs, Some(&ety)))
                            .collect();
                        InferredExpr {
                            kind: InferredExprKind::BuiltinFnRef {
                                path: format!("__enum_ctor_{}_{}", enum_id.0, variant_idx),
                                type_args: targs,
                            },
                            ty: InferTy::FnPtr {
                                params,
                                ret: Box::new(ety),
                            },
                            span,
                        }
                    }
                    RawStructKind::Named(_) => {
                        self.emit("T0105", "struct variant requires `{ .. }` syntax", span);
                        InferredExpr {
                            kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                            ty: InferTy::Error,
                            span,
                        }
                    }
                }
            }
            ResolvedValueTarget::BuiltinVariant { kind } => {
                self.builtin_variant_expr(kind, &explicit_targs, span)
            }
            ResolvedValueTarget::BuiltinFn(bpath) => self.builtin_fn_expr(&bpath, explicit_targs, span),
        }
    }

    fn resolve_path_turbofish(&mut self, path: &Path) -> Vec<InferTy> {
        let mut out = Vec::new();
        for seg in &path.segments {
            if let Some(PathArgs::AngleBracketed { args, .. }) = &seg.args {
                for a in args {
                    if let GenericArg::Type(t) = a {
                        out.push(self.resolve_ty_infer(t));
                    }
                }
            }
        }
        out
    }

    fn resolve_ty_infer(&mut self, ty: &ast::Ty) -> InferTy {
        match ty {
            ast::Ty::Infer(_) => self.tcx.fresh_var(),
            ast::Ty::Paren { inner, .. } => self.resolve_ty_infer(inner),
            ast::Ty::Ref { is_mut, inner, .. } => InferTy::Ref {
                is_mut: *is_mut,
                inner: Box::new(self.resolve_ty_infer(inner)),
            },
            ast::Ty::Tuple { elems, .. } => {
                if elems.is_empty() {
                    InferTy::Unit
                } else {
                    InferTy::Tuple(elems.iter().map(|e| self.resolve_ty_infer(e)).collect())
                }
            }
            ast::Ty::Slice { inner, .. } => InferTy::Slice(Box::new(self.resolve_ty_infer(inner))),
            ast::Ty::Array { inner, len, .. } => {
                let elem = self.resolve_ty_infer(inner);
                let count = len
                    .as_ref()
                    .and_then(|e| crate::resolve::eval_const_usize(e))
                    .unwrap_or(0);
                InferTy::Array {
                    elem: Box::new(elem),
                    len: count,
                }
            }
            ast::Ty::FnPtr { params, ret, .. } => InferTy::FnPtr {
                params: params.iter().map(|p| self.resolve_ty_infer(p)).collect(),
                ret: Box::new(
                    ret.as_ref()
                        .map(|r| self.resolve_ty_infer(r))
                        .unwrap_or(InferTy::Unit),
                ),
            },
            ast::Ty::DynTrait { bounds, span } => {
                let trait_paths: Vec<&Path> = bounds
                    .iter()
                    .filter_map(|b| match b {
                        ast::TypeBound::Trait { path, .. } => Some(path),
                        _ => None,
                    })
                    .collect();
                if trait_paths.len() == 1
                    && let Some(ResolvedTraitTarget::FnTrait(kind)) =
                        self.raw.resolve_trait_path(self.mod_id, trait_paths[0], &mut Vec::new())
                    && let Some(PathArgs::Parenthesized { inputs, output, .. }) =
                        trait_paths[0].segments.last().and_then(|s| s.args.as_ref())
                {
                    let params = inputs.iter().map(|inp| self.resolve_ty_infer(inp)).collect();
                    let ret = output
                        .as_ref()
                        .map(|r| self.resolve_ty_infer(r))
                        .unwrap_or(InferTy::Unit);
                    return InferTy::DynFn {
                        kind,
                        params,
                        ret: Box::new(ret),
                    };
                }
                let _ = span;
                self.raw.resolve_ty_with_assoc(
                    self.mod_id,
                    ty,
                    &self.generic_params,
                    self.self_ty.as_ref(),
                    Some(&self.assoc_types),
                    self.diags,
                )
            }
            ast::Ty::Path(p) => {
                let segs: Vec<&str> = p.segments.iter().map(|s| s.ident.as_str()).collect();
                if segs.len() == 1 && !p.leading_colon {
                    let name = segs[0];
                    if name == "Self"
                        && let Some(st) = &self.self_ty
                    {
                        return st.clone();
                    }
                    if let Some(gp) = self.generic_params.iter().find(|g| g.name == name) {
                        return InferTy::GenericParam {
                            index: gp.index,
                            name: gp.name.clone(),
                        };
                    }
                }
                if segs.len() == 2
                    && !p.leading_colon
                    && segs[0] == "Self"
                    && let Some(aty) = self.assoc_types.get(segs[1])
                {
                    return aty.clone();
                }
                let mut targs = Vec::new();
                if let Some(last) = p.segments.last()
                    && let Some(PathArgs::AngleBracketed { args, .. }) = &last.args
                {
                    for a in args {
                        if let GenericArg::Type(t) = a {
                            targs.push(self.resolve_ty_infer(t));
                        }
                    }
                }
                if let Some(tt) = self.resolve_type_path_for_pat(p) {
                    return self.raw.instantiate_type_target(tt, targs, p.span, self.diags);
                }
                self.raw.resolve_ty_with_assoc(
                    self.mod_id,
                    ty,
                    &self.generic_params,
                    self.self_ty.as_ref(),
                    Some(&self.assoc_types),
                    self.diags,
                )
            }
            _ => self.raw.resolve_ty_with_assoc(
                self.mod_id,
                ty,
                &self.generic_params,
                self.self_ty.as_ref(),
                Some(&self.assoc_types),
                self.diags,
            ),
        }
    }

    fn builtin_variant_expr(
        &mut self,
        kind: BuiltinVariantRef,
        explicit_targs: &[InferTy],
        span: Span,
    ) -> InferredExpr {
        match kind {
            BuiltinVariantRef::None => {
                if explicit_targs.len() > 1 {
                    self.emit(
                        "T0105",
                        format!(
                            "variant expects at most 1 type argument, found {}",
                            explicit_targs.len()
                        ),
                        span,
                    );
                }
                let t = explicit_targs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                InferredExpr {
                    kind: InferredExprKind::BuiltinVariantLit {
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    ty: InferTy::Option(Box::new(t)),
                    span,
                }
            }
            BuiltinVariantRef::Some => {
                if explicit_targs.len() > 1 {
                    self.emit(
                        "T0105",
                        format!(
                            "variant expects at most 1 type argument, found {}",
                            explicit_targs.len()
                        ),
                        span,
                    );
                }
                let t = explicit_targs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                InferredExpr {
                    kind: InferredExprKind::BuiltinFnRef {
                        path: "Option::Some".to_string(),
                        type_args: vec![t.clone()],
                    },
                    ty: InferTy::BuiltinFnDef {
                        path: "Option::Some".to_string(),
                        type_args: vec![t.clone()],
                        params: vec![t.clone()],
                        ret: Box::new(InferTy::Option(Box::new(t))),
                    },
                    span,
                }
            }
            BuiltinVariantRef::Ok => {
                if explicit_targs.len() > 2 {
                    self.emit(
                        "T0105",
                        format!(
                            "variant expects at most 2 type arguments, found {}",
                            explicit_targs.len()
                        ),
                        span,
                    );
                }
                let ok = explicit_targs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                let err = explicit_targs
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                InferredExpr {
                    kind: InferredExprKind::BuiltinFnRef {
                        path: "Result::Ok".to_string(),
                        type_args: vec![ok.clone(), err.clone()],
                    },
                    ty: InferTy::BuiltinFnDef {
                        path: "Result::Ok".to_string(),
                        type_args: vec![ok.clone(), err.clone()],
                        params: vec![ok.clone()],
                        ret: Box::new(InferTy::Result {
                            ok: Box::new(ok),
                            err: Box::new(err),
                        }),
                    },
                    span,
                }
            }
            BuiltinVariantRef::Err => {
                if explicit_targs.len() > 2 {
                    self.emit(
                        "T0105",
                        format!(
                            "variant expects at most 2 type arguments, found {}",
                            explicit_targs.len()
                        ),
                        span,
                    );
                }
                let ok = explicit_targs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                let err = explicit_targs
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                InferredExpr {
                    kind: InferredExprKind::BuiltinFnRef {
                        path: "Result::Err".to_string(),
                        type_args: vec![ok.clone(), err.clone()],
                    },
                    ty: InferTy::BuiltinFnDef {
                        path: "Result::Err".to_string(),
                        type_args: vec![ok.clone(), err.clone()],
                        params: vec![err.clone()],
                        ret: Box::new(InferTy::Result {
                            ok: Box::new(ok),
                            err: Box::new(err),
                        }),
                    },
                    span,
                }
            }
            BuiltinVariantRef::OrderingLess => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::OrderingLess,
                    fields: Vec::new(),
                },
                ty: InferTy::Ordering,
                span,
            },
            BuiltinVariantRef::OrderingEqual => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::OrderingEqual,
                    fields: Vec::new(),
                },
                ty: InferTy::Ordering,
                span,
            },
            BuiltinVariantRef::OrderingGreater => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::OrderingGreater,
                    fields: Vec::new(),
                },
                ty: InferTy::Ordering,
                span,
            },
            BuiltinVariantRef::FmtAlignmentLeft => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::FmtAlignmentLeft,
                    fields: Vec::new(),
                },
                ty: InferTy::FmtAlignment,
                span,
            },
            BuiltinVariantRef::FmtAlignmentRight => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::FmtAlignmentRight,
                    fields: Vec::new(),
                },
                ty: InferTy::FmtAlignment,
                span,
            },
            BuiltinVariantRef::FmtAlignmentCenter => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::FmtAlignmentCenter,
                    fields: Vec::new(),
                },
                ty: InferTy::FmtAlignment,
                span,
            },
            BuiltinVariantRef::FmtError => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::FmtError,
                    fields: Vec::new(),
                },
                ty: InferTy::FmtError,
                span,
            },
            BuiltinVariantRef::DiffTagEqual => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::DiffTagEqual,
                    fields: Vec::new(),
                },
                ty: InferTy::DiffTag,
                span,
            },
            BuiltinVariantRef::DiffTagDelete => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::DiffTagDelete,
                    fields: Vec::new(),
                },
                ty: InferTy::DiffTag,
                span,
            },
            BuiltinVariantRef::DiffTagInsert => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::DiffTagInsert,
                    fields: Vec::new(),
                },
                ty: InferTy::DiffTag,
                span,
            },
            BuiltinVariantRef::JsonNull => InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::JsonNull,
                    fields: Vec::new(),
                },
                ty: InferTy::JsonValue,
                span,
            },
            BuiltinVariantRef::JsonBool => InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: "JsonValue::Bool".to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: "JsonValue::Bool".to_string(),
                    type_args: vec![],
                    params: vec![InferTy::Bool],
                    ret: Box::new(InferTy::JsonValue),
                },
                span,
            },
            BuiltinVariantRef::JsonInt => InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: "JsonValue::Int".to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: "JsonValue::Int".to_string(),
                    type_args: vec![],
                    params: vec![InferTy::I64],
                    ret: Box::new(InferTy::JsonValue),
                },
                span,
            },
            BuiltinVariantRef::JsonFloat => InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: "JsonValue::Float".to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: "JsonValue::Float".to_string(),
                    type_args: vec![],
                    params: vec![InferTy::F64],
                    ret: Box::new(InferTy::JsonValue),
                },
                span,
            },
            BuiltinVariantRef::JsonString => InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: "JsonValue::String".to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: "JsonValue::String".to_string(),
                    type_args: vec![],
                    params: vec![InferTy::String],
                    ret: Box::new(InferTy::JsonValue),
                },
                span,
            },
            BuiltinVariantRef::JsonArray => InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: "JsonValue::Array".to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: "JsonValue::Array".to_string(),
                    type_args: vec![],
                    params: vec![InferTy::Vec(Box::new(InferTy::JsonValue))],
                    ret: Box::new(InferTy::JsonValue),
                },
                span,
            },
            BuiltinVariantRef::JsonObject => InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: "JsonValue::Object".to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: "JsonValue::Object".to_string(),
                    type_args: vec![],
                    params: vec![InferTy::BTreeMap {
                        key: Box::new(InferTy::String),
                        val: Box::new(InferTy::JsonValue),
                    }],
                    ret: Box::new(InferTy::JsonValue),
                },
                span,
            },
            BuiltinVariantRef::TineError(vname) => {
                let p = format!("TineError::{vname}");
                InferredExpr {
                    kind: InferredExprKind::BuiltinFnRef {
                        path: p.clone(),
                        type_args: vec![],
                    },
                    ty: InferTy::BuiltinFnDef {
                        path: p,
                        type_args: vec![],
                        params: vec![InferTy::String],
                        ret: Box::new(InferTy::TineError),
                    },
                    span,
                }
            }
            BuiltinVariantRef::GrantDir
            | BuiltinVariantRef::GrantFile
            | BuiltinVariantRef::GrantVc => {
                self.emit("T0105", "Grant variants require `{ ... }` struct literal syntax", span);
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                }
            }
        }
    }

    fn builtin_fn_expr(
        &mut self,
        bpath: &str,
        explicit_targs: Vec<InferTy>,
        span: Span,
    ) -> InferredExpr {
        if let Some(sig) = builtins().std_module_fns.get(bpath) {
            let targs: Vec<InferTy> = if !explicit_targs.is_empty() {
                let skip_arity = matches!(bpath, "tine_std::cx::join_all" | "tine_std::cx::join_any");
                if !skip_arity && explicit_targs.len() != sig.generics.len() {
                    self.emit(
                        "T0105",
                        format!(
                            "function `{}` expects {} generic argument(s), found {}",
                            bpath.rsplit("::").next().unwrap_or(bpath),
                            sig.generics.len(),
                            explicit_targs.len()
                        ),
                        span,
                    );
                }
                let mut padded = explicit_targs;
                while padded.len() < sig.generics.len() {
                    padded.push(self.tcx.fresh_var());
                }
                padded.truncate(sig.generics.len());
                padded
            } else {
                sig.generics.iter().map(|_| self.tcx.fresh_var()).collect()
            };
            let params: Vec<InferTy> = sig
                .params
                .iter()
                .map(|p| substitute_infer_ty(p, &targs, None))
                .collect();
            let ret = substitute_infer_ty(&sig.ret_ty, &targs, None);
            if (bpath == "tine_std::json::to_json"
                || bpath == "tine_std::json::from_json"
                || bpath == "tine_std::json::to_json_string"
                || bpath == "tine_std::json::from_json_str")
                && let Some(t) = targs.first()
            {
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: t.clone(),
                    tr: BuiltinTrait::TineJson,
                    span,
                });
            }
            return InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: bpath.to_string(),
                    type_args: targs.clone(),
                },
                ty: InferTy::BuiltinFnDef {
                    path: bpath.to_string(),
                    type_args: targs,
                    params,
                    ret: Box::new(ret),
                },
                span,
            };
        }

        // Builtin associated constants (i8::MIN..u128::MAX, BITS, f32/f64 MIN/MAX/NAN/...)
        if let Some((lit, ty)) = lookup_numeric_assoc_const(bpath) {
            return InferredExpr {
                kind: InferredExprKind::Lit(lit),
                ty,
                span,
            };
        }

        // Numeric associated functions (`from_le_bytes`, `from_be_bytes`, `from_ne_bytes`,
        // `from_str_radix`, `from_bits`, `from`)
        if let Some((params, ret)) = lookup_numeric_assoc_fn(bpath) {
            return InferredExpr {
                kind: InferredExprKind::BuiltinFnRef {
                    path: bpath.to_string(),
                    type_args: vec![],
                },
                ty: InferTy::BuiltinFnDef {
                    path: bpath.to_string(),
                    type_args: vec![],
                    params,
                    ret: Box::new(ret),
                },
                span,
            };
        }

        // Builtin associated constructors/functions
        let (params, ret, targs) = match bpath {
            "String::new" => (vec![], InferTy::String, vec![]),
            "String::with_capacity" => (vec![InferTy::Usize], InferTy::String, vec![]),
            "String::from" => (
                vec![InferTy::ImplInto(Box::new(InferTy::String))],
                InferTy::String,
                vec![],
            ),
            "Vec::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![], InferTy::Vec(Box::new(t.clone())), vec![t])
            }
            "Vec::with_capacity" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![InferTy::Usize], InferTy::Vec(Box::new(t.clone())), vec![t])
            }
            "BTreeMap::new" => {
                let k = explicit_targs.first().cloned().unwrap_or_else(|| self.tcx.fresh_var());
                let v = explicit_targs.get(1).cloned().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::MapSetKey { ty: k.clone(), is_btree: true, span });
                (vec![], InferTy::BTreeMap { key: Box::new(k.clone()), val: Box::new(v.clone()) }, vec![k, v])
            }
            "BTreeSet::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::MapSetKey { ty: t.clone(), is_btree: true, span });
                (vec![], InferTy::BTreeSet(Box::new(t.clone())), vec![t])
            }
            "HashMap::new" => {
                let k = explicit_targs.first().cloned().unwrap_or_else(|| self.tcx.fresh_var());
                let v = explicit_targs.get(1).cloned().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::MapSetKey { ty: k.clone(), is_btree: false, span });
                (vec![], InferTy::HashMap { key: Box::new(k.clone()), val: Box::new(v.clone()) }, vec![k, v])
            }
            "HashMap::with_capacity" => {
                let k = explicit_targs.first().cloned().unwrap_or_else(|| self.tcx.fresh_var());
                let v = explicit_targs.get(1).cloned().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::MapSetKey { ty: k.clone(), is_btree: false, span });
                (vec![InferTy::Usize], InferTy::HashMap { key: Box::new(k.clone()), val: Box::new(v.clone()) }, vec![k, v])
            }
            "HashSet::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::MapSetKey { ty: t.clone(), is_btree: false, span });
                (vec![], InferTy::HashSet(Box::new(t.clone())), vec![t])
            }
            "HashSet::with_capacity" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::MapSetKey { ty: t.clone(), is_btree: false, span });
                (vec![InferTy::Usize], InferTy::HashSet(Box::new(t.clone())), vec![t])
            }
            "Box::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![t.clone()], InferTy::Box(Box::new(t.clone())), vec![t])
            }
            "Rc::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![t.clone()], InferTy::Rc(Box::new(t.clone())), vec![t])
            }
            "Rc::clone" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                let rc_t = InferTy::Rc(Box::new(t.clone()));
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(rc_t.clone()),
                    }],
                    rc_t,
                    vec![t],
                )
            }
            "Rc::strong_count" | "Rc::weak_count" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                let rc_t = InferTy::Rc(Box::new(t.clone()));
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(rc_t),
                    }],
                    InferTy::Usize,
                    vec![t],
                )
            }
            "Rc::ptr_eq" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                let rc_ref = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::Rc(Box::new(t.clone()))),
                };
                (vec![rc_ref.clone(), rc_ref], InferTy::Bool, vec![t])
            }
            "Rc::downgrade" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Rc(Box::new(t.clone()))),
                    }],
                    InferTy::Weak(Box::new(t.clone())),
                    vec![t],
                )
            }
            "Rc::try_unwrap" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                let rc_t = InferTy::Rc(Box::new(t.clone()));
                (
                    vec![rc_t.clone()],
                    InferTy::Result {
                        ok: Box::new(t.clone()),
                        err: Box::new(rc_t),
                    },
                    vec![t],
                )
            }
            "Rc::get_mut" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![InferTy::Ref {
                        is_mut: true,
                        inner: Box::new(InferTy::Rc(Box::new(t.clone()))),
                    }],
                    InferTy::Option(Box::new(InferTy::Ref {
                        is_mut: true,
                        inner: Box::new(t.clone()),
                    })),
                    vec![t],
                )
            }
            "Rc::make_mut" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: t.clone(),
                    tr: BuiltinTrait::Clone,
                    span,
                });
                (
                    vec![InferTy::Ref {
                        is_mut: true,
                        inner: Box::new(InferTy::Rc(Box::new(t.clone()))),
                    }],
                    InferTy::Ref {
                        is_mut: true,
                        inner: Box::new(t.clone()),
                    },
                    vec![t],
                )
            }
            "Weak::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![], InferTy::Weak(Box::new(t.clone())), vec![t])
            }
            "Weak::clone" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                let wk_t = InferTy::Weak(Box::new(t.clone()));
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(wk_t.clone()),
                    }],
                    wk_t,
                    vec![t],
                )
            }
            "Weak::upgrade" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Weak(Box::new(t.clone()))),
                    }],
                    InferTy::Option(Box::new(InferTy::Rc(Box::new(t.clone())))),
                    vec![t],
                )
            }
            "Weak::strong_count" | "Weak::weak_count" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Weak(Box::new(t.clone()))),
                    }],
                    InferTy::Usize,
                    vec![t],
                )
            }
            "RefCell::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![t.clone()], InferTy::RefCell(Box::new(t.clone())), vec![t])
            }
            "Cell::new" => {
                let t = explicit_targs.into_iter().next().unwrap_or_else(|| self.tcx.fresh_var());
                (vec![t.clone()], InferTy::Cell(Box::new(t.clone())), vec![t])
            }
            "Rc::as_ptr"
            | "Rc::into_raw"
            | "Rc::from_raw"
            | "Rc::increment_strong_count"
            | "Rc::decrement_strong_count"
            | "Weak::as_ptr"
            | "Weak::into_raw"
            | "Weak::from_raw"
            | "RefCell::as_ptr"
            | "Cell::as_ptr" => {
                self.emit(
                    "T0004",
                    format!(
                        "`{bpath}` is forbidden in Tine because raw pointer addresses are non-deterministic"
                    ),
                    span,
                );
                return InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                };
            }
            "Regex::new" => (
                vec![InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::Str),
                }],
                InferTy::Result {
                    ok: Box::new(InferTy::Regex),
                    err: Box::new(InferTy::TineError),
                },
                vec![],
            ),
            "Task::new" => (
                vec![InferTy::ImplInto(Box::new(InferTy::String))],
                InferTy::Cap(CapTyKind::Task),
                vec![],
            ),
            "Report::from_json_value" => (
                vec![InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::JsonValue),
                }],
                InferTy::Result {
                    ok: Box::new(InferTy::Cap(CapTyKind::Report)),
                    err: Box::new(InferTy::TineError),
                },
                vec![],
            ),
            "JudgeQuestion::noul" | "JudgeQuestion::score" => (
                vec![
                    InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    },
                    InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    },
                ],
                InferTy::Cap(CapTyKind::JudgeQuestion),
                vec![],
            ),
            "JudgeQuestion::choice" => (
                vec![
                    InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    },
                    InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    },
                    InferTy::Vec(Box::new(InferTy::String)),
                ],
                InferTy::Cap(CapTyKind::JudgeQuestion),
                vec![],
            ),
            "ExecOpts::new" | "ExecOpts::default" => (
                vec![],
                InferTy::Cap(CapTyKind::ExecOpts),
                vec![],
            ),
            "TranscriptTurn::new" => (
                vec![
                    InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    },
                    InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    },
                    InferTy::Vec(Box::new(InferTy::JsonValue)),
                ],
                InferTy::Cap(CapTyKind::TranscriptTurn),
                vec![],
            ),
            "ToString::to_string" => {
                let t = self.tcx.fresh_var();
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: t.clone(),
                    tr: BuiltinTrait::ToString,
                    span,
                });
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(t.clone()),
                    }],
                    InferTy::String,
                    vec![t],
                )
            }
            "Default::default" => {
                let t = self.tcx.fresh_var();
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: t.clone(),
                    tr: BuiltinTrait::Default,
                    span,
                });
                (vec![], t.clone(), vec![t])
            }
            "Clone::clone" => {
                let t = self.tcx.fresh_var();
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: t.clone(),
                    tr: BuiltinTrait::Clone,
                    span,
                });
                (
                    vec![InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(t.clone()),
                    }],
                    t.clone(),
                    vec![t],
                )
            }
            "std::mem::drop" => {
                let t = self.tcx.fresh_var();
                (vec![t.clone()], InferTy::Unit, vec![t])
            }
            "std::iter::once" => {
                let t = explicit_targs
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![t.clone()],
                    InferTy::Iterator {
                        item: Box::new(t.clone()),
                        kind: IterKind::Once,
                        double_ended: true,
                    },
                    vec![t],
                )
            }
            "std::iter::repeat" => {
                let t = explicit_targs
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![t.clone()],
                    InferTy::Iterator {
                        item: Box::new(t.clone()),
                        kind: IterKind::Repeat,
                        double_ended: false,
                    },
                    vec![t],
                )
            }
            "std::iter::empty" => {
                let t = explicit_targs
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![],
                    InferTy::Iterator {
                        item: Box::new(t.clone()),
                        kind: IterKind::Empty,
                        double_ended: true,
                    },
                    vec![t],
                )
            }
            "std::iter::from_fn" => {
                let t = explicit_targs
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                (
                    vec![InferTy::ImplFn {
                        kind: ClosureKind::FnMut,
                        params: vec![],
                        ret: Box::new(InferTy::Option(Box::new(t.clone()))),
                    }],
                    InferTy::Iterator {
                        item: Box::new(t.clone()),
                        kind: IterKind::FromFn,
                        double_ended: false,
                    },
                    vec![t],
                )
            }
            "std::iter::successors" => {
                let t = explicit_targs
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| self.tcx.fresh_var());
                let ref_t = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(t.clone()),
                };
                (
                    vec![
                        InferTy::Option(Box::new(t.clone())),
                        InferTy::ImplFn {
                            kind: ClosureKind::FnMut,
                            params: vec![ref_t],
                            ret: Box::new(InferTy::Option(Box::new(t.clone()))),
                        },
                    ],
                    InferTy::Iterator {
                        item: Box::new(t.clone()),
                        kind: IterKind::Successors,
                        double_ended: false,
                    },
                    vec![t],
                )
            }
            other if other.starts_with("__generic_") && other.ends_with("::default") => {
                let idx_str = other
                    .trim_start_matches("__generic_")
                    .trim_end_matches("::default");
                let idx: usize = idx_str.parse().unwrap_or(0);
                let gp = &self.generic_params[idx];
                let t = InferTy::GenericParam {
                    index: gp.index,
                    name: gp.name.clone(),
                };
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: t.clone(),
                    tr: BuiltinTrait::Default,
                    span,
                });
                (vec![], t.clone(), vec![t])
            }
            other if other.starts_with("__struct_") && other.ends_with("::default") => {
                let idx_str = other
                    .trim_start_matches("__struct_")
                    .trim_end_matches("::default");
                let sid = RawStructId(idx_str.parse().unwrap_or(0));
                let sdef = &self.raw.structs[sid.0];
                let targs: Vec<InferTy> = sdef
                    .generic_params
                    .iter()
                    .map(|_| self.tcx.fresh_var())
                    .collect();
                let sty = InferTy::Struct {
                    id: sid,
                    args: targs.clone(),
                };
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: sty.clone(),
                    tr: BuiltinTrait::Default,
                    span,
                });
                (vec![], sty, targs)
            }
            _ => {
                self.emit("T0101", format!("unresolved associated function `{bpath}`"), span);
                return InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                };
            }
        };

        InferredExpr {
            kind: InferredExprKind::BuiltinFnRef {
                path: bpath.to_string(),
                type_args: targs.clone(),
            },
            ty: InferTy::BuiltinFnDef {
                path: bpath.to_string(),
                type_args: targs,
                params,
                ret: Box::new(ret),
            },
            span,
        }
    }

    fn check_struct_lit(
        &mut self,
        path: &Path,
        fields: &[ast::StructLitField],
        rest: Option<&Expr>,
        span: Span,
    ) -> InferredExpr {
        if let Some(ResolvedValueTarget::EnumVariant { enum_id, variant_idx }) =
            self.resolve_value_path(path, false)
        {
            let edef = self.raw.enums[enum_id.0].clone();
            let type_args: Vec<InferTy> =
                edef.generic_params.iter().map(|_| self.tcx.fresh_var()).collect();
            let ety = InferTy::Enum {
                id: enum_id,
                args: type_args.clone(),
            };
            let var = &edef.variants[variant_idx];
            let RawStructKind::Named(vfields) = &var.kind else {
                self.emit("T0105", format!("variant `{}::{}` is not a struct variant", edef.name, var.name), span);
                return InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                };
            };
            let mut out_fields = Vec::new();
            let mut seen = BTreeSet::new();
            for f in fields {
                if !seen.insert(f.name.clone()) {
                    self.emit("T0100", format!("duplicate field `{}`", f.name), f.name_span);
                }
                if let Some((idx, vf)) = vfields.iter().enumerate().find(|(_, vf)| vf.name == f.name) {
                    let sub_ty = substitute_infer_ty(&vf.ty, &type_args, Some(&ety));
                    let val = self.check_expr_expect(&f.value, Some(&sub_ty));
                    let val = self.coerce_expr(val, &sub_ty);
                    out_fields.push((idx, val));
                } else {
                    self.emit("T0101", format!("variant `{}` has no field `{}`", var.name, f.name), f.name_span);
                }
            }
            for vf in vfields {
                if !seen.contains(&vf.name) {
                    self.emit("T0105", format!("missing field `{}` in variant `{}`", vf.name, var.name), span);
                }
            }
            return InferredExpr {
                kind: InferredExprKind::EnumVariantLit {
                    enum_id,
                    type_args,
                    variant_idx,
                    fields: out_fields,
                },
                ty: ety,
                span,
            };
        }

        if let Some(ResolvedValueTarget::BuiltinVariant {
            kind:
                kind @ (BuiltinVariantRef::GrantDir
                | BuiltinVariantRef::GrantFile
                | BuiltinVariantRef::GrantVc),
        }) = self.resolve_value_path(path, false)
        {
            let (bkind, vname) = match kind {
                BuiltinVariantRef::GrantDir => (BuiltinVariantKind::GrantDir, "Dir"),
                BuiltinVariantRef::GrantFile => (BuiltinVariantKind::GrantFile, "File"),
                BuiltinVariantRef::GrantVc => (BuiltinVariantKind::GrantVc, "Vc"),
                _ => unreachable!(),
            };
            let info = &builtins().cap_types["Grant"];
            let vfields = &info.variants[vname];
            let mut out_fields = Vec::new();
            let mut seen = BTreeSet::new();
            for f in fields {
                seen.insert(f.name.clone());
                if let Some(fty) = vfields.get(&f.name) {
                    let val = self.check_expr_expect(&f.value, Some(fty));
                    let val = self.coerce_expr(val, fty);
                    out_fields.push((Some(f.name.clone()), val));
                } else {
                    self.emit("T0101", format!("`Grant::{vname}` has no field `{}`", f.name), f.name_span);
                }
            }
            for req in vfields.keys() {
                if !seen.contains(req) {
                    self.emit("T0105", format!("missing field `{req}` in `Grant::{vname}`"), span);
                }
            }
            return InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: bkind,
                    fields: out_fields,
                },
                ty: InferTy::Cap(CapTyKind::Grant),
                span,
            };
        }

        let Some(tt) = self.resolve_type_path_for_pat(path) else {
            self.emit(
                "T0101",
                format!("cannot find struct `{}` in this scope", path.joined_names()),
                span,
            );
            return InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                ty: InferTy::Error,
                span,
            };
        };

        match tt {
            ResolvedTypeTarget::Struct(sid) => {
                let sdef = self.raw.structs[sid.0].clone();
                let explicit_targs = self.resolve_path_turbofish(path);
                let type_args: Vec<InferTy> = if !explicit_targs.is_empty() {
                    explicit_targs
                } else {
                    sdef.generic_params
                        .iter()
                        .map(|_| self.tcx.fresh_var())
                        .collect()
                };
                let sty = InferTy::Struct {
                    id: sid,
                    args: type_args.clone(),
                };
                let RawStructKind::Named(sfields) = &sdef.kind else {
                    self.emit("T0105", format!("`{}` is not a named-field struct", sdef.name), span);
                    return InferredExpr {
                        kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                        ty: InferTy::Error,
                        span,
                    };
                };
                let mut out_fields = Vec::new();
                let mut seen = BTreeSet::new();
                for f in fields {
                    if !seen.insert(f.name.clone()) {
                        self.emit("T0100", format!("duplicate field `{}`", f.name), f.name_span);
                    }
                    if let Some((idx, sf)) = sfields.iter().enumerate().find(|(_, sf)| sf.name == f.name) {
                        if !sf.is_pub && !self.raw.is_visible(self.mod_id, sdef.module_id, false) {
                            self.emit("T0104", format!("field `{}` of struct `{}` is private", f.name, sdef.name), f.name_span);
                        }
                        let sub_ty = substitute_infer_ty(&sf.ty, &type_args, Some(&sty));
                        let val = self.check_expr_expect(&f.value, Some(&sub_ty));
                        let val = self.coerce_expr(val, &sub_ty);
                        out_fields.push((idx, val));
                    } else {
                        self.emit("T0101", format!("struct `{}` has no field `{}`", sdef.name, f.name), f.name_span);
                    }
                }
                let rest_out = rest.map(|r| {
                    let cr = self.check_expr_expect(r, Some(&sty));
                    Box::new(self.coerce_expr(cr, &sty))
                });
                if rest_out.is_none() {
                    for sf in sfields {
                        if !seen.contains(&sf.name) {
                            self.emit("T0105", format!("missing field `{}` in initializer of `{}`", sf.name, sdef.name), span);
                        }
                    }
                }
                InferredExpr {
                    kind: InferredExprKind::StructLit {
                        struct_id: sid,
                        type_args,
                        fields: out_fields,
                        rest: rest_out,
                    },
                    ty: sty,
                    span,
                }
            }
            ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cap(cap))
                if !builtins()
                    .cap_types
                    .get(cap.as_str())
                    .is_some_and(|i| i.is_capability) =>
            {
                let info = &builtins().cap_types[cap.as_str()];
                let mut out_fields = Vec::new();
                let mut seen = BTreeSet::new();
                for f in fields {
                    seen.insert(f.name.clone());
                    if let Some(fty) = info.fields.get(&f.name) {
                        let val = self.check_expr_expect(&f.value, Some(fty));
                        let val = self.coerce_expr(val, fty);
                        out_fields.push((f.name.clone(), val));
                    } else {
                        self.emit("T0101", format!("`{}` has no field `{}`", cap.as_str(), f.name), f.name_span);
                    }
                }
                for req in info.fields.keys() {
                    if !seen.contains(req) {
                        self.emit("T0105", format!("missing field `{req}` in `{}`", cap.as_str()), span);
                    }
                }
                InferredExpr {
                    kind: InferredExprKind::CapStructLit {
                        cap_type: cap,
                        fields: out_fields,
                    },
                    ty: InferTy::Cap(cap),
                    span,
                }
            }
            ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RegexMatch) => {
                let mut out_fields = Vec::new();
                for f in fields {
                    let expected_ty = match f.name.as_str() {
                        "start" | "end" => InferTy::Usize,
                        "text" => InferTy::String,
                        _ => InferTy::Error,
                    };
                    let val = self.check_expr_expect(&f.value, Some(&expected_ty));
                    let val = self.coerce_expr(val, &expected_ty);
                    out_fields.push((f.name.clone(), val));
                }
                InferredExpr {
                    kind: InferredExprKind::CapStructLit {
                        cap_type: CapTyKind::Metadata,
                        fields: out_fields,
                    },
                    ty: InferTy::RegexMatch,
                    span,
                }
            }
            _ => {
                self.emit("T0105", "cannot construct this type with struct literal syntax", span);
                InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                }
            }
        }
    }

    fn check_field_access(
        &mut self,
        base: &Expr,
        field: &str,
        field_span: Span,
        span: Span,
    ) -> InferredExpr {
        let mut cur = self.check_expr_expect(base, None);
        // Auto-deref through `&T`, `&mut T`, `Box<T>`
        for _ in 0..4 {
            let ty_s = self.tcx.resolve_shallow(&cur.ty);
            match ty_s {
                InferTy::Ref { inner, .. }
                | InferTy::Box(inner)
                | InferTy::Rc(inner)
                | InferTy::RefGuard { inner, .. } => {
                    cur = InferredExpr {
                        kind: InferredExprKind::AutoDeref(Box::new(cur)),
                        ty: *inner,
                        span,
                    };
                }
                _ => break,
            }
        }

        let base_ty = self.tcx.resolve_shallow(&cur.ty);
        match base_ty {
            InferTy::Error => InferredExpr {
                kind: InferredExprKind::Field {
                    base: Box::new(cur),
                    field_name: field.to_string(),
                    field_idx: None,
                },
                ty: InferTy::Error,
                span,
            },
            InferTy::Tuple(elems) => {
                if let Ok(idx) = field.parse::<usize>()
                    && let Some(fty) = elems.get(idx)
                {
                    return InferredExpr {
                        kind: InferredExprKind::Field {
                            base: Box::new(cur),
                            field_name: field.to_string(),
                            field_idx: Some(idx),
                        },
                        ty: fty.clone(),
                        span,
                    };
                }
                self.emit("T0101", format!("no tuple field `{field}`"), field_span);
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
            InferTy::Struct { id, args } => {
                let sdef = &self.raw.structs[id.0];
                let sty = InferTy::Struct {
                    id,
                    args: args.clone(),
                };
                match &sdef.kind {
                    RawStructKind::Named(fields) => {
                        if let Some((idx, sf)) = fields.iter().enumerate().find(|(_, f)| f.name == field) {
                            if !sf.is_pub && !self.raw.is_visible(self.mod_id, sdef.module_id, false) {
                                self.emit("T0104", format!("field `{field}` of struct `{}` is private", sdef.name), field_span);
                            }
                            let fty = substitute_infer_ty(&sf.ty, &args, Some(&sty));
                            return InferredExpr {
                                kind: InferredExprKind::Field {
                                    base: Box::new(cur),
                                    field_name: field.to_string(),
                                    field_idx: Some(idx),
                                },
                                ty: fty,
                                span,
                            };
                        }
                    }
                    RawStructKind::Tuple(elems) => {
                        if let Ok(idx) = field.parse::<usize>()
                            && let Some(t) = elems.get(idx)
                        {
                            let fty = substitute_infer_ty(t, &args, Some(&sty));
                            return InferredExpr {
                                kind: InferredExprKind::Field {
                                    base: Box::new(cur),
                                    field_name: field.to_string(),
                                    field_idx: Some(idx),
                                },
                                ty: fty,
                                span,
                            };
                        }
                    }
                    RawStructKind::Unit => {}
                }
                self.emit("T0101", format!("no field `{field}` on type `{}`", sdef.name), field_span);
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
            InferTy::Cap(CapTyKind::Cx) => {
                if let Some(fty) = builtins().cx_fields.get(field) {
                    if !self.profile.allows_cx_field(field) {
                        if self.reported_disabled_caps.insert(format!("cx.{field}")) {
                            self.diags.push(
                                Diagnostic::new(
                                    "T0110",
                                    format!(
                                        "capability `cx.{field}` is disabled in the active profile (`{}`)",
                                        self.profile
                                    ),
                                    field_span,
                                )
                                .with_help(cx_field_disabled_help(field)),
                            );
                        }
                        return InferredExpr {
                            kind: InferredExprKind::Field {
                                base: Box::new(cur),
                                field_name: field.to_string(),
                                field_idx: None,
                            },
                            ty: InferTy::Error,
                            span,
                        };
                    }
                    return InferredExpr {
                        kind: InferredExprKind::Field {
                            base: Box::new(cur),
                            field_name: field.to_string(),
                            field_idx: None,
                        },
                        ty: fty.clone(),
                        span,
                    };
                }
                self.emit("T0101", format!("no field `{field}` on `Cx`"), field_span);
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
            InferTy::Cap(cap) => {
                if let Some(info) = builtins().cap_types.get(cap.as_str())
                    && let Some(fty) = info.fields.get(field)
                {
                    return InferredExpr {
                        kind: InferredExprKind::Field {
                            base: Box::new(cur),
                            field_name: field.to_string(),
                            field_idx: None,
                        },
                        ty: fty.clone(),
                        span,
                    };
                }
                self.emit("T0101", format!("no field `{field}` on `{}`", cap.as_str()), field_span);
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
            InferTy::RegexMatch => {
                let fty = match field {
                    "start" | "end" => Some(InferTy::Usize),
                    "text" => Some(InferTy::String),
                    _ => None,
                };
                if let Some(t) = fty {
                    return InferredExpr {
                        kind: InferredExprKind::Field {
                            base: Box::new(cur),
                            field_name: field.to_string(),
                            field_idx: None,
                        },
                        ty: t,
                        span,
                    };
                }
                self.emit("T0101", format!("no field `{field}` on `Match`"), field_span);
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
            InferTy::DiffLine => {
                let fty = match field {
                    "tag" => Some(InferTy::DiffTag),
                    "value" => Some(InferTy::String),
                    _ => None,
                };
                if let Some(t) = fty {
                    return InferredExpr {
                        kind: InferredExprKind::Field {
                            base: Box::new(cur),
                            field_name: field.to_string(),
                            field_idx: None,
                        },
                        ty: t,
                        span,
                    };
                }
                self.emit("T0101", format!("no field `{field}` on `DiffLine`"), field_span);
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
            other => {
                self.emit(
                    "T0101",
                    format!("no field `{field}` on type `{}`", format_infer_ty(&other)),
                    field_span,
                );
                InferredExpr {
                    kind: InferredExprKind::Field {
                        base: Box::new(cur),
                        field_name: field.to_string(),
                        field_idx: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
        }
    }

    fn check_index_mode(
        &mut self,
        base: &Expr,
        index: &Expr,
        require_mut: bool,
        span: Span,
    ) -> InferredExpr {
        let mut cur = self.check_expr_expect(base, None);
        if require_mut {
            self.mark_expr_mutated(&cur);
        }
        for _ in 0..4 {
            let ty_s = self.tcx.resolve_shallow(&cur.ty);
            match ty_s {
                InferTy::Ref { inner, .. }
                | InferTy::Box(inner)
                | InferTy::Rc(inner)
                | InferTy::RefGuard { inner, .. } => {
                    cur = InferredExpr {
                        kind: InferredExprKind::AutoDeref(Box::new(cur)),
                        ty: *inner,
                        span,
                    };
                }
                _ => break,
            }
        }
        let idx_out = self.check_expr_expect(index, None);
        let base_ty = self.tcx.resolve_shallow(&cur.ty);
        let idx_ty = self.tcx.resolve_shallow(&idx_out.ty);

        if matches!(base_ty, InferTy::Struct { .. } | InferTy::Enum { .. }) {
            let owner_args = match &base_ty {
                InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
                _ => Vec::new(),
            };
            let trait_k = if require_mut {
                BuiltinTrait::IndexMut
            } else {
                BuiltinTrait::Index
            };
            let method_name = if require_mut { "index_mut" } else { "index" };
            let recv_k = if require_mut {
                ReceiverKind::RefMut
            } else {
                ReceiverKind::Ref
            };
            let index_impl = self.raw.trait_impls.iter().find(|imp| {
                imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::Index)
                    && self.impl_matches_ty(&imp.self_ty, &base_ty)
            });
            let op_impl = self.raw.trait_impls.iter().find(|imp| {
                imp.trait_target == ResolvedTraitTarget::Builtin(trait_k)
                    && self.impl_matches_ty(&imp.self_ty, &base_ty)
                    && imp.methods.contains_key(method_name)
            });
            if let Some(imp) = op_impl {
                let fid = imp.methods[method_name];
                let expected_idx = imp
                    .trait_args
                    .first()
                    .or_else(|| index_impl.and_then(|ii| ii.trait_args.first()))
                    .map(|t| substitute_infer_ty(t, &owner_args, Some(&base_ty)))
                    .unwrap_or_else(|| idx_ty.clone());
                let idx_coerced = self.coerce_expr(idx_out, &expected_idx);
                let out_ty = imp
                    .assoc_types
                    .get("Output")
                    .or_else(|| index_impl.and_then(|ii| ii.assoc_types.get("Output")))
                    .map(|t| substitute_infer_ty(t, &owner_args, Some(&base_ty)))
                    .unwrap_or_else(|| self.tcx.fresh_var());
                let recv_wrapped = self.adapt_receiver(cur, recv_k);
                let call_expr = InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(recv_wrapped),
                        receiver_kind: to_method_recv_kind(recv_k),
                        target: InferredMethodTarget::Fn {
                            fn_id: fid,
                            type_args: owner_args,
                        },
                        args: vec![idx_coerced],
                    },
                    ty: InferTy::Ref {
                        is_mut: require_mut,
                        inner: Box::new(out_ty.clone()),
                    },
                    span,
                };
                return InferredExpr {
                    kind: InferredExprKind::AutoDeref(Box::new(call_expr)),
                    ty: out_ty,
                    span,
                };
            }
            if require_mut {
                self.emit(
                    "T0105",
                    format!("cannot mutably index into type `{}` (missing `impl IndexMut`)", format_infer_ty(&base_ty)),
                    span,
                );
                return InferredExpr {
                    kind: InferredExprKind::Index {
                        base: Box::new(cur),
                        index: Box::new(idx_out),
                        kind: IndexKind::Vec,
                    },
                    ty: InferTy::Error,
                    span,
                };
            }
        }

        match base_ty {
            InferTy::Vec(elem) => {
                if matches!(idx_ty, InferTy::Range(_) | InferTy::RangeInclusive(_)) {
                    let r_inner = match idx_ty {
                        InferTy::Range(t) | InferTy::RangeInclusive(t) => t,
                        _ => unreachable!(),
                    };
                    self.unify(&r_inner, &InferTy::Usize, index.span());
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::SliceRange,
                        },
                        ty: InferTy::Slice(elem),
                        span,
                    }
                } else {
                    self.unify(&idx_ty, &InferTy::Usize, index.span());
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::Vec,
                        },
                        ty: *elem,
                        span,
                    }
                }
            }
            InferTy::Slice(elem) => {
                if matches!(idx_ty, InferTy::Range(_) | InferTy::RangeInclusive(_)) {
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::SliceRange,
                        },
                        ty: InferTy::Slice(elem),
                        span,
                    }
                } else {
                    self.unify(&idx_ty, &InferTy::Usize, index.span());
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::Slice,
                        },
                        ty: *elem,
                        span,
                    }
                }
            }
            InferTy::Array { elem, .. } => {
                if matches!(idx_ty, InferTy::Range(_) | InferTy::RangeInclusive(_)) {
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::SliceRange,
                        },
                        ty: InferTy::Slice(elem),
                        span,
                    }
                } else {
                    self.unify(&idx_ty, &InferTy::Usize, index.span());
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::Array,
                        },
                        ty: *elem,
                        span,
                    }
                }
            }
            InferTy::String | InferTy::Str => {
                if matches!(idx_ty, InferTy::Range(_) | InferTy::RangeInclusive(_)) {
                    let r_inner = match idx_ty {
                        InferTy::Range(t) | InferTy::RangeInclusive(t) => t,
                        _ => unreachable!(),
                    };
                    self.unify(&r_inner, &InferTy::Usize, index.span());
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::StrRange,
                        },
                        ty: InferTy::Str,
                        span,
                    }
                } else {
                    self.emit(
                        "T0105",
                        "`str`/`String` cannot be indexed by an integer; use `.chars().nth(...)` or a byte range `&s[a..b]`",
                        span,
                    );
                    InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(idx_out),
                            kind: IndexKind::StrRange,
                        },
                        ty: InferTy::Error,
                        span,
                    }
                }
            }
            InferTy::JsonValue => {
                let kind = if idx_ty.is_integer() {
                    self.unify(&idx_ty, &InferTy::Usize, index.span());
                    IndexKind::JsonIndex
                } else {
                    let str_ref = InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    };
                    let coerced = self.coerce_expr(idx_out, &str_ref);
                    return InferredExpr {
                        kind: InferredExprKind::Index {
                            base: Box::new(cur),
                            index: Box::new(coerced),
                            kind: IndexKind::JsonKey,
                        },
                        ty: InferTy::JsonValue,
                        span,
                    };
                };
                InferredExpr {
                    kind: InferredExprKind::Index {
                        base: Box::new(cur),
                        index: Box::new(idx_out),
                        kind,
                    },
                    ty: InferTy::JsonValue,
                    span,
                }
            }
            InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => {
                if !self.infer_ty_contains_ref(&key) {
                    self.obligations.push(Obligation::MapKeyLookup {
                        map_key: *key,
                        lookup_ty: idx_ty,
                        span: index.span(),
                    });
                }
                InferredExpr {
                    kind: InferredExprKind::Index {
                        base: Box::new(cur),
                        index: Box::new(idx_out),
                        kind: IndexKind::MapKey,
                    },
                    ty: *val,
                    span,
                }
            }
            other => {
                if other != InferTy::Error {
                    self.emit(
                        "T0105",
                        format!("cannot index into type `{}`", format_infer_ty(&other)),
                        span,
                    );
                }
                InferredExpr {
                    kind: InferredExprKind::Index {
                        base: Box::new(cur),
                        index: Box::new(idx_out),
                        kind: IndexKind::Vec,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
        }
    }

    fn check_unary(
        &mut self,
        op: UnaryOp,
        inner: &Expr,
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        if op == UnaryOp::Neg
            && let Expr::Lit(lit @ (Lit::Int(_) | Lit::Float(_))) = inner.peel_parens()
        {
            return self.check_lit(lit, true, expected);
        }
        let mut inner_out = self.check_expr_expect(inner, None);
        let mut ty = self.tcx.resolve_shallow(&inner_out.ty);
        match op {
            UnaryOp::Neg => {
                if matches!(ty, InferTy::Ref { .. }) {
                    let (_, peeled) = self.peel_ref_layers(&ty);
                    if peeled.is_numeric() || matches!(peeled, InferTy::IntVar(_) | InferTy::FloatVar(_)) {
                        inner_out = self.peel_expr_refs(inner_out);
                        ty = self.tcx.resolve_shallow(&inner_out.ty);
                    }
                }
                if matches!(ty, InferTy::Struct { .. } | InferTy::Enum { .. })
                    && let Some(call) =
                        self.try_user_unary_op(&inner_out, &ty, BuiltinTrait::Neg, "neg", span)
                {
                    return call;
                }
                if !ty.is_signed_integer() && !ty.is_float() && ty != InferTy::Error {
                    self.emit(
                        "T0105",
                        format!("cannot apply unary operator `-` to type `{}`", format_infer_ty(&ty)),
                        span,
                    );
                }
                InferredExpr {
                    kind: InferredExprKind::Unary {
                        op,
                        expr: Box::new(inner_out),
                    },
                    ty: ty.clone(),
                    span,
                }
            }
            UnaryOp::Not => {
                if matches!(ty, InferTy::Ref { .. }) {
                    let (_, peeled) = self.peel_ref_layers(&ty);
                    if peeled == InferTy::Bool || peeled.is_integer() || matches!(peeled, InferTy::IntVar(_)) {
                        inner_out = self.peel_expr_refs(inner_out);
                        ty = self.tcx.resolve_shallow(&inner_out.ty);
                    }
                }
                if matches!(ty, InferTy::Struct { .. } | InferTy::Enum { .. })
                    && let Some(call) =
                        self.try_user_unary_op(&inner_out, &ty, BuiltinTrait::Not, "not", span)
                {
                    return call;
                }
                if ty != InferTy::Bool && !ty.is_integer() && ty != InferTy::Error {
                    self.emit(
                        "T0105",
                        format!("cannot apply unary operator `!` to type `{}`", format_infer_ty(&ty)),
                        span,
                    );
                }
                InferredExpr {
                    kind: InferredExprKind::Unary {
                        op,
                        expr: Box::new(inner_out),
                    },
                    ty,
                    span,
                }
            }
            UnaryOp::Deref => {
                if matches!(ty, InferTy::Struct { .. } | InferTy::Enum { .. }) {
                    let owner_args = match &ty {
                        InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
                        _ => Vec::new(),
                    };
                    if let Some(imp) = self.raw.trait_impls.iter().find(|imp| {
                        imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::Deref)
                            && self.impl_matches_ty(&imp.self_ty, &ty)
                            && imp.methods.contains_key("deref")
                    }) {
                        let fid = imp.methods["deref"];
                        let target_ty = imp
                            .assoc_types
                            .get("Target")
                            .map(|t| substitute_infer_ty(t, &owner_args, Some(&ty)))
                            .unwrap_or_else(|| self.tcx.fresh_var());
                        let recv = self.adapt_receiver(inner_out, ReceiverKind::Ref);
                        let deref_call = InferredExpr {
                            kind: InferredExprKind::CallMethod {
                                receiver: Box::new(recv),
                                receiver_kind: MethodReceiverKind::Ref,
                                target: InferredMethodTarget::Fn {
                                    fn_id: fid,
                                    type_args: owner_args,
                                },
                                args: Vec::new(),
                            },
                            ty: InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(target_ty.clone()),
                            },
                            span,
                        };
                        return InferredExpr {
                            kind: InferredExprKind::AutoDeref(Box::new(deref_call)),
                            ty: target_ty,
                            span,
                        };
                    }
                }
                let res_ty = match ty {
                    InferTy::Ref { inner: i, .. }
                    | InferTy::Box(i)
                    | InferTy::Rc(i)
                    | InferTy::RefGuard { inner: i, .. } => *i,
                    InferTy::Error => InferTy::Error,
                    other => {
                        self.emit(
                            "T0105",
                            format!("type `{}` cannot be dereferenced", format_infer_ty(&other)),
                            span,
                        );
                        InferTy::Error
                    }
                };
                InferredExpr {
                    kind: InferredExprKind::Unary {
                        op,
                        expr: Box::new(inner_out),
                    },
                    ty: res_ty,
                    span,
                }
            }
        }
    }

    fn check_binary(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr, span: Span) -> InferredExpr {
        if op.is_assignment() {
            let lhs_out = if let Expr::Index { base, index, .. } = lhs.peel_parens() {
                self.check_index_mode(base, index, true, lhs.span())
            } else {
                self.check_expr_expect(lhs, None)
            };
            self.mark_expr_mutated(&lhs_out);
            let lhs_ty = self.tcx.resolve_shallow(&lhs_out.ty);
            if let Some(cop) = op.compound_op() {
                if matches!(lhs_ty, InferTy::Struct { .. } | InferTy::Enum { .. })
                    && let Some((tr, mname)) = compound_assign_trait(cop)
                {
                    let unique_rhs = self.unique_ops_rhs(&lhs_ty, tr);
                    let r_out = self.check_expr_expect(rhs, unique_rhs.as_ref());
                    if let Some(call) = self.try_user_compound_assign(&lhs_out, &lhs_ty, tr, mname, r_out, span) {
                        return call;
                    }
                }
                let (_, peeled_lhs) = self.peel_ref_layers(&lhs_out.ty);
                let mut rhs_out = self.check_expr_expect(rhs, Some(&peeled_lhs));
                if cop == BinOp::Add
                    && self.tcx.resolve_shallow(&lhs_out.ty) == InferTy::String
                {
                    let str_ref = InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::Str),
                    };
                    let coerced = self.coerce_expr(rhs_out, &str_ref);
                    return InferredExpr {
                        kind: InferredExprKind::Assign {
                            target: Box::new(lhs_out),
                            op: Some(cop),
                            value: Box::new(coerced),
                        },
                        ty: InferTy::Unit,
                        span,
                    };
                }
                rhs_out = self.peel_expr_refs(rhs_out);
                self.check_binop_types(cop, &lhs_out.ty, &rhs_out.ty, span);
                return InferredExpr {
                    kind: InferredExprKind::Assign {
                        target: Box::new(lhs_out),
                        op: Some(cop),
                        value: Box::new(rhs_out),
                    },
                    ty: InferTy::Unit,
                    span,
                };
            }
            let rhs_out = self.check_expr_expect(rhs, Some(&lhs_out.ty));
            let rhs_coerced = self.coerce_expr(rhs_out, &lhs_out.ty);
            return InferredExpr {
                kind: InferredExprKind::Assign {
                    target: Box::new(lhs_out),
                    op: None,
                    value: Box::new(rhs_coerced),
                },
                ty: InferTy::Unit,
                span,
            };
        }

        if op.is_logical() {
            let l_out = self.check_expr_expect(lhs, Some(&InferTy::Bool));
            self.unify(&l_out.ty, &InferTy::Bool, lhs.span());
            let r_out = self.check_expr_expect(rhs, Some(&InferTy::Bool));
            self.unify(&r_out.ty, &InferTy::Bool, rhs.span());
            return InferredExpr {
                kind: InferredExprKind::Binary {
                    op,
                    lhs: Box::new(l_out),
                    rhs: Box::new(r_out),
                },
                ty: InferTy::Bool,
                span,
            };
        }

        let l_out = self.check_expr_expect(lhs, None);
        let l_ty = self.tcx.resolve_shallow(&l_out.ty);
        if matches!(l_ty, InferTy::Struct { .. } | InferTy::Enum { .. })
            && let Some((tr, mname)) = binop_trait(op)
        {
            let unique_rhs = self.unique_ops_rhs(&l_ty, tr);
            let r_out = self.check_expr_expect(rhs, unique_rhs.as_ref());
            if let Some(call) = self.try_user_binary_op(&l_out, &l_ty, tr, mname, r_out, span) {
                return call;
            }
            self.emit(
                "T0105",
                format!("cannot apply binary operator `{}` to `{}`", mname, format_infer_ty(&l_ty)),
                span,
            );
            return InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                ty: InferTy::Error,
                span,
            };
        }
        let (_, peeled_l) = self.peel_ref_layers(&l_out.ty);
        let mut r_out = self.check_expr_expect(rhs, Some(&peeled_l));

        // String + &str -> String
        if op == BinOp::Add && self.tcx.resolve_shallow(&l_out.ty) == InferTy::String {
            let str_ref = InferTy::Ref {
                is_mut: false,
                inner: Box::new(InferTy::Str),
            };
            let coerced_r = self.coerce_expr(r_out, &str_ref);
            return InferredExpr {
                kind: InferredExprKind::Binary {
                    op,
                    lhs: Box::new(l_out),
                    rhs: Box::new(coerced_r),
                },
                ty: InferTy::String,
                span,
            };
        }

        // String == &str, &str == String, &String == &str, etc.
        if matches!(op, BinOp::Eq | BinOp::Ne) && self.is_string_str_eq_pair(&l_out.ty, &r_out.ty) {
            return InferredExpr {
                kind: InferredExprKind::Binary {
                    op,
                    lhs: Box::new(l_out),
                    rhs: Box::new(r_out),
                },
                ty: InferTy::Bool,
                span,
            };
        }

        let mut l_final = l_out;
        if !op.is_comparison() {
            l_final = self.peel_expr_refs(l_final);
            r_out = self.peel_expr_refs(r_out);
        }

        let res_ty = self.check_binop_types(op, &l_final.ty, &r_out.ty, span);
        InferredExpr {
            kind: InferredExprKind::Binary {
                op,
                lhs: Box::new(l_final),
                rhs: Box::new(r_out),
            },
            ty: res_ty,
            span,
        }
    }

    fn check_binop_types(&mut self, op: BinOp, lhs: &InferTy, rhs: &InferTy, span: Span) -> InferTy {
        let lt = self.tcx.resolve_shallow(lhs);
        let rt = self.tcx.resolve_shallow(rhs);
        match op {
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                self.unify(&lt, &rt, span);
                let unified = self.tcx.resolve_shallow(&lt);
                if !unified.is_numeric() && unified != InferTy::Error && !matches!(unified, InferTy::TyVar(_)) {
                    self.emit(
                        "T0105",
                        format!("binary arithmetic operator requires numeric operands, found `{}`", format_infer_ty(&unified)),
                        span,
                    );
                }
                unified
            }
            BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                self.unify(&lt, &rt, span);
                let unified = self.tcx.resolve_shallow(&lt);
                if !unified.is_integer() && unified != InferTy::Bool && unified != InferTy::Error && !matches!(unified, InferTy::TyVar(_)) {
                    self.emit(
                        "T0105",
                        format!("bitwise operator requires integer or `bool` operands, found `{}`", format_infer_ty(&unified)),
                        span,
                    );
                }
                unified
            }
            BinOp::Shl | BinOp::Shr => {
                if !lt.is_integer() && lt != InferTy::Error {
                    self.emit("T0105", "shift lhs must be an integer", span);
                }
                if !rt.is_integer() && rt != InferTy::Error {
                    self.emit("T0105", "shift rhs must be an integer", span);
                }
                lt
            }
            BinOp::Eq | BinOp::Ne => {
                let (_, lp) = self.peel_ref_layers(&lt);
                let (_, rp) = self.peel_ref_layers(&rt);
                self.unify(&lp, &rp, span);
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: lp,
                    tr: BuiltinTrait::PartialEq,
                    span,
                });
                InferTy::Bool
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let (_, lp) = self.peel_ref_layers(&lt);
                let (_, rp) = self.peel_ref_layers(&rt);
                self.unify(&lp, &rp, span);
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: lp,
                    tr: BuiltinTrait::PartialOrd,
                    span,
                });
                InferTy::Bool
            }
            _ => InferTy::Unit,
        }
    }

    fn mark_expr_mutated(&mut self, expr: &InferredExpr) {
        match &expr.kind {
            InferredExprKind::Var(vid) => self.mark_var_mutated(*vid),
            InferredExprKind::Field { base, .. }
            | InferredExprKind::Index { base, .. }
            | InferredExprKind::AutoDeref(base)
            | InferredExprKind::Unary {
                op: UnaryOp::Deref,
                expr: base,
            } => self.mark_expr_mutated(base),
            _ => {}
        }
    }

    fn check_try(&mut self, inner: &Expr, span: Span) -> InferredExpr {
        let inner_out = self.check_expr_expect(inner, None);
        let inner_ty = self.tcx.resolve_shallow(&inner_out.ty);
        let ret_ty = self.tcx.resolve_shallow(&self.ret_ty);

        match inner_ty {
            InferTy::Result { ok, err } => {
                let mut convert_err_from = false;
                match ret_ty {
                    InferTy::Result { err: ret_err, .. } => {
                        let err_s = self.tcx.resolve_shallow(&err);
                        let ret_err_s = self.tcx.resolve_shallow(&ret_err);
                        let never_to_concrete = matches!(err_s, InferTy::Never)
                            && !matches!(ret_err_s, InferTy::Never | InferTy::TyVar(_) | InferTy::Error);
                        if never_to_concrete || self.tcx.unify(&err, &ret_err).is_err() {
                            convert_err_from = true;
                            self.obligations.push(Obligation::FromConversion {
                                from: *err,
                                into: *ret_err,
                                span,
                            });
                        }
                    }
                    InferTy::TyVar(_) => {
                        let ok_var = self.tcx.fresh_var();
                        let inferred_ret = InferTy::Result {
                            ok: Box::new(ok_var),
                            err: err.clone(),
                        };
                        let _ = self.tcx.unify(&self.ret_ty, &inferred_ret);
                    }
                    InferTy::Error => {}
                    other => {
                        self.emit(
                            "T0105",
                            format!("`?` on `Result` cannot be used in a function returning `{}`", format_infer_ty(&other)),
                            span,
                        );
                    }
                }
                InferredExpr {
                    kind: InferredExprKind::Try {
                        expr: Box::new(inner_out),
                        kind: TryKind::Result {
                            convert_err_from,
                            from_fn: None,
                        },
                    },
                    ty: *ok,
                    span,
                }
            }
            InferTy::Option(inner_t) => {
                match ret_ty {
                    InferTy::Option(_) => {}
                    InferTy::TyVar(_) => {
                        let some_var = self.tcx.fresh_var();
                        let _ = self.tcx.unify(&self.ret_ty, &InferTy::Option(Box::new(some_var)));
                    }
                    InferTy::Error => {}
                    other => {
                        self.emit(
                            "T0105",
                            format!("`?` on `Option` cannot be used in a function returning `{}`", format_infer_ty(&other)),
                            span,
                        );
                    }
                }
                InferredExpr {
                    kind: InferredExprKind::Try {
                        expr: Box::new(inner_out),
                        kind: TryKind::Option,
                    },
                    ty: *inner_t,
                    span,
                }
            }
            InferTy::Error => InferredExpr {
                kind: InferredExprKind::Try {
                    expr: Box::new(inner_out),
                    kind: TryKind::Option,
                },
                ty: InferTy::Error,
                span,
            },
            other => {
                self.emit(
                    "T0105",
                    format!("`?` operator can only be applied to `Result` or `Option`, found `{}`", format_infer_ty(&other)),
                    span,
                );
                InferredExpr {
                    kind: InferredExprKind::Try {
                        expr: Box::new(inner_out),
                        kind: TryKind::Option,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
        }
    }

    fn check_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        let mut callee_out = self.check_expr_expect(callee, None);
        let mut deref_steps = 0usize;
        let mut probe_ty = self.tcx.resolve_shallow(&callee_out.ty);
        let mut outer_layers_to_unwrap = 0usize;
        let mut found_box_for_fn_once = false;
        let mut found_dyn_fn: Option<(ClosureKind, Vec<InferTy>, InferTy)> = None;
        let mut found_plain_callable = false;

        loop {
            match &probe_ty {
                InferTy::DynFn { kind, params, ret } => {
                    found_dyn_fn = Some((*kind, params.clone(), (**ret).clone()));
                    break;
                }
                InferTy::Closure { .. }
                | InferTy::FnPtr { .. }
                | InferTy::FnDef { .. }
                | InferTy::BuiltinFnDef { .. }
                | InferTy::GenericParam { .. } => {
                    found_plain_callable = deref_steps > 0;
                    break;
                }
                InferTy::Box(inner) => {
                    deref_steps += 1;
                    let inner_s = self.tcx.peek_shallow(inner);
                    if let InferTy::DynFn {
                        kind: ClosureKind::FnOnce,
                        params,
                        ret,
                    } = inner_s
                    {
                        found_box_for_fn_once = true;
                        found_dyn_fn = Some((ClosureKind::FnOnce, params, *ret));
                        break;
                    }
                    outer_layers_to_unwrap = deref_steps;
                    probe_ty = inner_s;
                }
                InferTy::Ref { inner, .. }
                | InferTy::Rc(inner)
                | InferTy::RefGuard { inner, .. } => {
                    if deref_steps >= 8 {
                        break;
                    }
                    deref_steps += 1;
                    outer_layers_to_unwrap = deref_steps;
                    probe_ty = self.tcx.resolve_shallow(inner);
                }
                _ => break,
            }
        }

        if let Some((kind, params, ret)) = found_dyn_fn {
            if kind == ClosureKind::FnOnce {
                if !found_box_for_fn_once {
                    self.emit(
                        "T0105",
                        "cannot move a value of type `dyn FnOnce`; call an owned `Box<dyn FnOnce>` directly",
                        callee.span(),
                    );
                    return InferredExpr {
                        kind: InferredExprKind::CallClosure {
                            callee: Box::new(callee_out),
                            args: Vec::new(),
                            kind: None,
                        },
                        ty: InferTy::Error,
                        span,
                    };
                }
                for _ in 0..outer_layers_to_unwrap {
                    let inner_ty = match self.tcx.resolve_shallow(&callee_out.ty) {
                        InferTy::Ref { inner, .. }
                        | InferTy::Rc(inner)
                        | InferTy::RefGuard { inner, .. } => *inner,
                        _ => break,
                    };
                    callee_out = InferredExpr {
                        kind: InferredExprKind::AutoDeref(Box::new(callee_out)),
                        ty: inner_ty,
                        span: callee.span(),
                    };
                }
                self.unify_call_ret_with_expected(&ret, expected);
                let callee_label = match callee.peel_parens() {
                    Expr::Path(p) => p.joined_names(),
                    _ => "dyn FnOnce".to_string(),
                };
                let sig = self.format_call_signature(&callee_label, None, &params, &ret, false);
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                return InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(callee_out),
                        receiver_kind: MethodReceiverKind::Value,
                        target: InferredMethodTarget::DynFnCall {
                            kind,
                            params,
                            ret: ret.clone(),
                        },
                        args: args_out,
                    },
                    ty: ret,
                    span,
                };
            }

            if kind == ClosureKind::FnMut
                && let Expr::Index { base, index, .. } = callee.peel_parens()
            {
                callee_out = self.check_index_mode(base, index, true, callee.span());
            }
            for _ in 0..outer_layers_to_unwrap {
                let inner_ty = match self.tcx.resolve_shallow(&callee_out.ty) {
                    InferTy::Ref { inner, .. }
                    | InferTy::Box(inner)
                    | InferTy::Rc(inner)
                    | InferTy::RefGuard { inner, .. } => *inner,
                    _ => break,
                };
                callee_out = InferredExpr {
                    kind: InferredExprKind::AutoDeref(Box::new(callee_out)),
                    ty: inner_ty,
                    span: callee.span(),
                };
            }
            let recv_k = if kind == ClosureKind::Fn {
                ReceiverKind::Ref
            } else {
                ReceiverKind::RefMut
            };
            let recv_wrapped = self.adapt_receiver(callee_out, recv_k);
            self.unify_call_ret_with_expected(&ret, expected);
            let callee_label = match callee.peel_parens() {
                Expr::Path(p) => p.joined_names(),
                _ => format!("dyn {}", kind.trait_name()),
            };
            let sig = self.format_call_signature(&callee_label, None, &params, &ret, false);
            let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
            return InferredExpr {
                kind: InferredExprKind::CallMethod {
                    receiver: Box::new(recv_wrapped),
                    receiver_kind: to_method_recv_kind(recv_k),
                    target: InferredMethodTarget::DynFnCall {
                        kind,
                        params,
                        ret: ret.clone(),
                    },
                    args: args_out,
                },
                ty: ret,
                span,
            };
        }

        if found_plain_callable {
            for _ in 0..outer_layers_to_unwrap {
                let inner_ty = match self.tcx.resolve_shallow(&callee_out.ty) {
                    InferTy::Ref { inner, .. }
                    | InferTy::Box(inner)
                    | InferTy::Rc(inner)
                    | InferTy::RefGuard { inner, .. } => *inner,
                    _ => break,
                };
                callee_out = InferredExpr {
                    kind: InferredExprKind::AutoDeref(Box::new(callee_out)),
                    ty: inner_ty,
                    span: callee.span(),
                };
            }
        }

        let callee_ty = self.tcx.resolve_shallow(&callee_out.ty);

        match callee_ty {
            InferTy::FnDef {
                fn_id,
                type_args,
                params,
                ret,
            } => {
                self.unify_call_ret_with_expected(&ret, expected);
                let sig = {
                    let fdef = &self.raw.fns[fn_id.0];
                    let fn_name = fdef.name.clone();
                    let is_async = fdef.is_async;
                    let pnames: Vec<String> = fdef.params.iter().map(|p| p.name.clone()).collect();
                    self.format_call_signature(&fn_name, Some(&pnames), &params, &ret, is_async)
                };
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                InferredExpr {
                    kind: InferredExprKind::CallFn {
                        fn_id,
                        type_args,
                        args: args_out,
                    },
                    ty: *ret,
                    span,
                }
            }
            InferTy::BuiltinFnDef {
                path,
                type_args,
                params,
                ret,
            } => {
                if path == "tine_std::cx::join_all" || path == "tine_std::cx::join_any" {
                    return self.check_call_join(path, args, expected, span);
                }
                if path == "Box::new" && args.len() == 1 {
                    let param_s = self.tcx.resolve_shallow(&params[0]);
                    let exp_inner = expected.and_then(|exp| {
                        if let InferTy::Box(ei) = self.tcx.resolve_shallow(exp) {
                            Some(self.tcx.resolve_shallow(&ei))
                        } else {
                            None
                        }
                    });
                    let dyn_fn_info = match (&param_s, &exp_inner) {
                        (
                            InferTy::DynFn {
                                kind,
                                params: fn_params,
                                ret: fn_ret,
                            },
                            _,
                        ) => Some((*kind, fn_params.clone(), (**fn_ret).clone(), true)),
                        (
                            _,
                            Some(InferTy::DynFn {
                                kind,
                                params: fn_params,
                                ret: fn_ret,
                            }),
                        ) => Some((*kind, fn_params.clone(), (**fn_ret).clone(), false)),
                        _ => None,
                    };
                    if let Some((kind, fn_params, fn_ret, from_turbofish)) = dyn_fn_info {
                        let arg_hint = InferTy::ImplFn {
                            kind,
                            params: fn_params.clone(),
                            ret: Box::new(fn_ret.clone()),
                        };
                        let raw_arg = self.check_expr_expect(&args[0], Some(&arg_hint));
                        let arg_out = self.coerce_to_impl_fn(
                            raw_arg,
                            kind,
                            &fn_params,
                            &fn_ret,
                            args[0].span(),
                            false,
                        );
                        let inner_arg_ty = arg_out.ty.clone();
                        let box_expr = InferredExpr {
                            kind: InferredExprKind::CallBuiltin {
                                path,
                                args: vec![arg_out],
                                type_args: vec![inner_arg_ty.clone()],
                            },
                            ty: InferTy::Box(Box::new(inner_arg_ty.clone())),
                            span,
                        };
                        if from_turbofish {
                            let expected_box = InferTy::Box(Box::new(InferTy::DynFn {
                                kind,
                                params: fn_params.clone(),
                                ret: Box::new(fn_ret.clone()),
                            }));
                            return self.coerce_box_to_dyn_fn(
                                box_expr,
                                &inner_arg_ty,
                                kind,
                                &fn_params,
                                &fn_ret,
                                expected_box,
                                span,
                            );
                        }
                        self.unify(&params[0], &inner_arg_ty, span);
                        return box_expr;
                    }
                    if let InferTy::DynTrait { id: tid, .. } = &param_s {
                        let raw_arg = self.check_expr_expect(&args[0], None);
                        let concrete = self.tcx.resolve_shallow(&raw_arg.ty);
                        let box_expr = InferredExpr {
                            kind: InferredExprKind::CallBuiltin {
                                path,
                                args: vec![raw_arg],
                                type_args: vec![concrete.clone()],
                            },
                            ty: InferTy::Box(Box::new(concrete.clone())),
                            span,
                        };
                        if !matches!(concrete, InferTy::DynTrait { .. }) {
                            self.obligations.push(Obligation::UserTrait {
                                ty: concrete.clone(),
                                trait_id: *tid,
                                span,
                            });
                            return InferredExpr {
                                kind: InferredExprKind::Unsize {
                                    expr: Box::new(box_expr),
                                    kind: InferredUnsize::BoxToDyn {
                                        trait_id: *tid,
                                        concrete_ty: concrete,
                                    },
                                },
                                ty: InferTy::Box(Box::new(param_s)),
                                span,
                            };
                        }
                        return box_expr;
                    }
                    if param_s == InferTy::DynError {
                        let raw_arg = self.check_expr_expect(&args[0], None);
                        let concrete = self.tcx.resolve_shallow(&raw_arg.ty);
                        let box_expr = InferredExpr {
                            kind: InferredExprKind::CallBuiltin {
                                path,
                                args: vec![raw_arg],
                                type_args: vec![concrete.clone()],
                            },
                            ty: InferTy::Box(Box::new(concrete.clone())),
                            span,
                        };
                        if concrete != InferTy::DynError {
                            self.obligations.push(Obligation::BuiltinTrait {
                                ty: concrete,
                                tr: BuiltinTrait::Error,
                                span,
                            });
                            return InferredExpr {
                                kind: InferredExprKind::Unsize {
                                    expr: Box::new(box_expr),
                                    kind: InferredUnsize::ToDynError,
                                },
                                ty: InferTy::Box(Box::new(param_s)),
                                span,
                            };
                        }
                        return box_expr;
                    }
                }
                self.unify_call_ret_with_expected(&ret, expected);
                let (pnames, is_async) = {
                    let short = path.strip_prefix("tine_std::cx::").unwrap_or(&path);
                    if let Some(fsig) = builtins().free_fns.get(short) {
                        (Some(fsig.param_names.clone()), fsig.is_async)
                    } else if let Some(ssig) = builtins().std_module_fns.get(&path) {
                        let pn = if ssig.param_names.is_empty() {
                            None
                        } else {
                            Some(ssig.param_names.clone())
                        };
                        (pn, ssig.is_async)
                    } else {
                        (None, false)
                    }
                };
                let display_path = path
                    .strip_prefix("tine_std::prelude::")
                    .or_else(|| path.strip_prefix("tine_std::cx::"))
                    .unwrap_or(&path);
                let sig = self.format_call_signature(
                    display_path,
                    pnames.as_deref(),
                    &params,
                    &ret,
                    is_async,
                );
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                InferredExpr {
                    kind: InferredExprKind::CallBuiltin {
                        path,
                        args: args_out,
                        type_args,
                    },
                    ty: *ret,
                    span,
                }
            }
            InferTy::FnPtr { params, ret } => {
                self.unify_call_ret_with_expected(&ret, expected);
                let callee_label = match callee.peel_parens() {
                    Expr::Path(p) => p.joined_names(),
                    _ => "fn".to_string(),
                };
                let sig = self.format_call_signature(&callee_label, None, &params, &ret, false);
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                InferredExpr {
                    kind: InferredExprKind::CallClosure {
                        callee: Box::new(callee_out),
                        args: args_out,
                        kind: Some(ClosureKind::Fn),
                    },
                    ty: *ret,
                    span,
                }
            }
            InferTy::Closure {
                params,
                ret,
                kind: cl_kind,
                ..
            } => {
                if cl_kind == ClosureKind::FnMut {
                    self.mark_expr_mutated(&callee_out);
                }
                self.unify_call_ret_with_expected(&ret, expected);
                let callee_label = match callee.peel_parens() {
                    Expr::Path(p) => p.joined_names(),
                    _ => "fn".to_string(),
                };
                let sig = self.format_call_signature(&callee_label, None, &params, &ret, false);
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                InferredExpr {
                    kind: InferredExprKind::CallClosure {
                        callee: Box::new(callee_out),
                        args: args_out,
                        kind: Some(cl_kind),
                    },
                    ty: *ret,
                    span,
                }
            }
            InferTy::GenericParam { index, .. } => {
                let mut fn_sig: Option<(ClosureKind, Vec<InferTy>, InferTy)> = None;
                for b in &self.generic_params[index].bounds {
                    if let ResolvedTraitTarget::FnTrait(k) = b.trait_target
                        && b.type_args.len() == 2
                        && let InferTy::Tuple(ins) = &b.type_args[0]
                    {
                        fn_sig = Some((k, ins.clone(), b.type_args[1].clone()));
                        break;
                    }
                }
                if let Some((cl_kind, params, ret)) = fn_sig {
                    if cl_kind == ClosureKind::FnMut {
                        self.mark_expr_mutated(&callee_out);
                    }
                    let callee_label = match callee.peel_parens() {
                        Expr::Path(p) => p.joined_names(),
                        _ => self.generic_params[index].name.clone(),
                    };
                    let sig = self.format_call_signature(&callee_label, None, &params, &ret, false);
                    let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                    InferredExpr {
                        kind: InferredExprKind::CallClosure {
                            callee: Box::new(callee_out),
                            args: args_out,
                            kind: Some(cl_kind),
                        },
                        ty: ret,
                        span,
                    }
                } else {
                    self.emit("T0105", "generic parameter does not have a `Fn`/`FnMut`/`FnOnce` bound", span);
                    InferredExpr {
                        kind: InferredExprKind::CallClosure {
                            callee: Box::new(callee_out),
                            args: Vec::new(),
                            kind: None,
                        },
                        ty: InferTy::Error,
                        span,
                    }
                }
            }
            InferTy::TyVar(_) => {
                let mut arg_outs = Vec::new();
                let mut arg_tys = Vec::new();
                for a in args {
                    let ca = self.check_expr_expect(a, None);
                    arg_tys.push(ca.ty.clone());
                    arg_outs.push(ca);
                }
                let ret = expected.cloned().unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::FnTraitCall {
                    callee_ty: callee_out.ty.clone(),
                    arg_tys,
                    ret_ty: ret.clone(),
                    span,
                });
                InferredExpr {
                    kind: InferredExprKind::CallClosure {
                        callee: Box::new(callee_out),
                        args: arg_outs,
                        kind: None,
                    },
                    ty: ret,
                    span,
                }
            }
            InferTy::Error => InferredExpr {
                kind: InferredExprKind::CallClosure {
                    callee: Box::new(callee_out),
                    args: Vec::new(),
                    kind: None,
                },
                ty: InferTy::Error,
                span,
            },
            other => {
                self.emit(
                    "T0105",
                    format!("expected function or closure, found `{}`", format_infer_ty(&other)),
                    callee.span(),
                );
                InferredExpr {
                    kind: InferredExprKind::CallClosure {
                        callee: Box::new(callee_out),
                        args: Vec::new(),
                        kind: None,
                    },
                    ty: InferTy::Error,
                    span,
                }
            }
        }
    }

    fn check_call_args_with_sig(
        &mut self,
        params: &[InferTy],
        args: &[Expr],
        sig: Option<&str>,
        span: Span,
    ) -> Vec<InferredExpr> {
        if params.len() != args.len() {
            let noun = if params.len() == 1 {
                "argument"
            } else {
                "arguments"
            };
            let msg = match sig {
                Some(s) => format!("expected {} {noun}, found {}: {s}", params.len(), args.len()),
                None => format!("expected {} {noun}, found {}", params.len(), args.len()),
            };
            self.emit("T0105", msg, span);
        }
        let mut out = Vec::with_capacity(args.len());
        for (i, arg) in args.iter().enumerate() {
            if let Some(pty) = params.get(i) {
                let p_res = self.tcx.resolve_deep(pty);
                let c = self.check_expr_expect(arg, Some(&p_res));
                let coerced = self.coerce_expr(c, &p_res);
                out.push(coerced);
            } else {
                out.push(self.check_expr_expect(arg, None));
            }
        }
        out
    }

    fn check_method_call(
        &mut self,
        receiver: &Expr,
        method: &str,
        turbofish: &[GenericArg],
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        let mut recv_out = self.check_expr_expect(receiver, None);
        if matches!(self.tcx.resolve_shallow(&recv_out.ty), InferTy::IntVar(_)) {
            self.unify(&recv_out.ty, &InferTy::I32, receiver.span());
        } else if matches!(self.tcx.resolve_shallow(&recv_out.ty), InferTy::FloatVar(_)) {
            self.unify(&recv_out.ty, &InferTy::F64, receiver.span());
        }

        let targs: Vec<InferTy> = turbofish
            .iter()
            .filter_map(|ga| match ga {
                GenericArg::Type(t) => Some(self.resolve_ty_infer(t)),
                _ => None,
            })
            .collect();

        // Walk auto-deref chain from `recv_out`
        let mut cur_recv = recv_out.clone();
        for _step in 0..=4 {
            let cur_ty = self.tcx.resolve_shallow(&cur_recv.ty);
            if cur_ty == InferTy::Error {
                return InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                };
            }
            if let Some(res) = self.try_method_on_ty(
                &cur_recv,
                &cur_ty,
                method,
                &targs,
                args,
                expected,
                span,
            ) {
                if let InferredExprKind::CallMethod {
                    receiver_kind: MethodReceiverKind::RefMut,
                    ..
                } = &res.kind
                    && let Expr::Index { base, index, .. } = receiver.peel_parens()
                    && let InferredExprKind::AutoDeref(inner_call) = &recv_out.kind
                    && let InferredExprKind::CallMethod {
                        receiver_kind: MethodReceiverKind::Ref,
                        ..
                    } = &inner_call.kind
                {
                    let mut mut_recv = self.check_index_mode(base, index, true, receiver.span());
                    for _ in 0..=4 {
                        let mty = self.tcx.resolve_shallow(&mut_recv.ty);
                        if mty == InferTy::Error {
                            break;
                        }
                        if let Some(mres) = self.try_method_on_ty(
                            &mut_recv,
                            &mty,
                            method,
                            &targs,
                            args,
                            expected,
                            span,
                        ) {
                            return mres;
                        }
                        mut_recv = match mty {
                            InferTy::Ref { inner, .. }
                            | InferTy::Box(inner)
                            | InferTy::Rc(inner)
                            | InferTy::RefGuard { inner, .. } => InferredExpr {
                                kind: InferredExprKind::AutoDeref(Box::new(mut_recv)),
                                ty: *inner,
                                span: receiver.span(),
                            },
                            _ => break,
                        };
                    }
                }
                return res;
            }

            // Advance one deref step
            cur_recv = match cur_ty {
                InferTy::Ref { inner, .. }
                | InferTy::Box(inner)
                | InferTy::Rc(inner)
                | InferTy::RefGuard { inner, .. } => InferredExpr {
                    kind: InferredExprKind::AutoDeref(Box::new(cur_recv)),
                    ty: *inner,
                    span: receiver.span(),
                },
                InferTy::String => InferredExpr {
                    kind: InferredExprKind::Unsize {
                        expr: Box::new(cur_recv),
                        kind: InferredUnsize::DerefStr,
                    },
                    ty: InferTy::Str,
                    span: receiver.span(),
                },
                InferTy::Vec(elem) => InferredExpr {
                    kind: InferredExprKind::Unsize {
                        expr: Box::new(cur_recv),
                        kind: InferredUnsize::DerefSlice,
                    },
                    ty: InferTy::Slice(elem),
                    span: receiver.span(),
                },
                InferTy::Array { elem, .. } => InferredExpr {
                    kind: InferredExprKind::Unsize {
                        expr: Box::new(cur_recv),
                        kind: InferredUnsize::ArrayToSlice,
                    },
                    ty: InferTy::Slice(elem),
                    span: receiver.span(),
                },
                _ => break,
            };
        }

        recv_out.ty = self.tcx.resolve_deep(&recv_out.ty);
        let ty_name = self.format_sig_ty(&recv_out.ty);
        let available = self.collect_available_methods(&recv_out.ty, method);
        let mut diag = Diagnostic::new(
            "T0101",
            format!("no method named `{method}` found for type `{ty_name}`"),
            span,
        );
        if !available.is_empty() {
            diag = diag.with_help(format!("available methods: {}", available.join(", ")));
        }
        self.diags.push(diag);
        InferredExpr {
            kind: InferredExprKind::Lit(InferredLit::Bool(false)),
            ty: InferTy::Error,
            span,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_method_on_ty(
        &mut self,
        cur_recv: &InferredExpr,
        cur_ty: &InferTy,
        method: &str,
        targs: &[InferTy],
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> Option<InferredExpr> {
        // 1. Inherent methods on user struct/enum
        if let InferTy::Struct { id, .. } = cur_ty
            && let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Struct(*id))
            && let Some(cands) = methods.get(method)
            && let Some((fid, owner_args)) = self.select_inherent_method(cands, cur_ty)
        {
            let fdef = &self.raw.fns[fid.0];
            if !self.raw.is_visible(self.mod_id, fdef.module_id, fdef.is_pub) {
                self.emit("T0104", format!("method `{method}` is private"), span);
            }
            return Some(self.finish_user_method_call(
                cur_recv,
                cur_ty,
                fid,
                &owner_args,
                targs,
                args,
                expected,
                span,
            ));
        }
        if let InferTy::Enum { id, .. } = cur_ty
            && let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Enum(*id))
            && let Some(cands) = methods.get(method)
            && let Some((fid, owner_args)) = self.select_inherent_method(cands, cur_ty)
        {
            let fdef = &self.raw.fns[fid.0];
            if !self.raw.is_visible(self.mod_id, fdef.module_id, fdef.is_pub) {
                self.emit("T0104", format!("method `{method}` is private"), span);
            }
            return Some(self.finish_user_method_call(
                cur_recv,
                cur_ty,
                fid,
                &owner_args,
                targs,
                args,
                expected,
                span,
            ));
        }

        // 2. Cap types from `generated_caps.rs`
        if let InferTy::Cap(cap) = cur_ty
            && let Some(info) = builtins().cap_types.get(cap.as_str())
            && let Some(msig) = info.methods.get(method)
            && msig.receiver != ReceiverKind::None
        {
            if matches!(cap, CapTyKind::VcTree)
                && matches!(method, "commit" | "submit")
                && !self.profile.allows_vc_write()
            {
                if self.reported_disabled_caps.insert("vc_write".to_string()) {
                    self.diags.push(
                        Diagnostic::new(
                            "T0110",
                            format!(
                                "VC write method `VcTree::{method}` is disabled in the active profile (`{}`)",
                                self.profile
                            ),
                            span,
                        )
                        .with_help(format!(
                            "this program uses VcTree::{method}; run with `--profile wot` instead of read-only (`wot-ro`)"
                        )),
                    );
                }
                return Some(InferredExpr {
                    kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                    ty: InferTy::Error,
                    span,
                });
            }
            let m_targs: Vec<InferTy> = if !targs.is_empty() {
                if targs.len() != msig.generics.len() {
                    self.emit(
                        "T0105",
                        format!(
                            "method `{}` expects {} generic argument(s), found {}",
                            method,
                            msig.generics.len(),
                            targs.len()
                        ),
                        span,
                    );
                }
                let mut padded = targs.to_vec();
                while padded.len() < msig.generics.len() {
                    padded.push(self.tcx.fresh_var());
                }
                padded.truncate(msig.generics.len());
                padded
            } else {
                msig.generics.iter().map(|_| self.tcx.fresh_var()).collect()
            };
            let params: Vec<InferTy> = msig
                .params
                .iter()
                .map(|p| substitute_infer_ty(p, &m_targs, Some(cur_ty)))
                .collect();
            let ret = substitute_infer_ty(&msig.ret_ty, &m_targs, Some(cur_ty));
            let pnames = msig.param_names.clone();
            let is_async = msig.is_async;
            let host_method = msig.host_method.clone();
            let recv_kind = msig.receiver;
            let callee_label = match &cur_recv.kind {
                InferredExprKind::Field { base, field_name, .. }
                    if matches!(base.ty, InferTy::Cap(CapTyKind::Cx)) =>
                {
                    format!("cx.{field_name}.{method}")
                }
                _ => format!("{}::{method}", cap.as_str()),
            };
            let sig = self.format_call_signature(&callee_label, Some(&pnames), &params, &ret, is_async);
            let recv_wrapped = self.adapt_receiver(cur_recv.clone(), recv_kind);
            let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
            return Some(InferredExpr {
                kind: InferredExprKind::CallMethod {
                    receiver: Box::new(recv_wrapped),
                    receiver_kind: to_method_recv_kind(recv_kind),
                    target: InferredMethodTarget::CapMethod {
                        cap_type: cap.as_str().to_string(),
                        method: method.to_string(),
                        is_async,
                        host_method,
                    },
                    args: args_out,
                },
                ty: ret,
                span,
            });
        }

        // 3. `dyn Trait` dispatch
        if let InferTy::DynTrait { id: tid, .. } = cur_ty
            && let Some((midx, params, pnames, ret_ty, receiver, trait_name)) = {
                let tdef = &self.raw.traits[tid.0];
                tdef.methods.iter().enumerate().find(|(_, m)| m.name == method).map(|(i, m)| {
                    (
                        i,
                        m.params.iter().map(|(_, t)| t.clone()).collect::<Vec<_>>(),
                        m.params.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                        m.ret_ty.clone(),
                        m.receiver,
                        tdef.name.clone(),
                    )
                })
            }
        {
            let sig = self.format_call_signature(
                &format!("{trait_name}::{method}"),
                Some(&pnames),
                &params,
                &ret_ty,
                false,
            );
            let recv_wrapped = self.adapt_receiver(cur_recv.clone(), receiver);
            let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
            return Some(InferredExpr {
                kind: InferredExprKind::CallMethod {
                    receiver: Box::new(recv_wrapped),
                    receiver_kind: to_method_recv_kind(receiver),
                    target: InferredMethodTarget::TraitMethod {
                        trait_id: *tid,
                        method_idx: midx,
                        self_ty: cur_ty.clone(),
                        method_name: method.to_string(),
                    },
                    args: args_out,
                },
                ty: ret_ty,
                span,
            });
        }

        // 4. Built-in type methods (`String`, `str`, `Vec`, `[T]`, `Option`, `Result`, `Map`, `Set`, `MapEntry`, `Iterator`, `JsonValue`, `Regex`, `Captures`, primitives, `Ordering`)
        if let Some(expr) = self.try_builtin_method(cur_recv, cur_ty, method, targs, args, expected, span) {
            return Some(expr);
        }

        // 5. GenericParam bounds
        if let InferTy::GenericParam { index, .. } = cur_ty {
            let bounds = self.generic_params[*index].bounds.clone();
            for b in bounds {
                if let ResolvedTraitTarget::Builtin(bt) = b.trait_target {
                    if matches!(bt, BuiltinTrait::IntoIterator | BuiltinTrait::Iterator)
                        && let Some(item_ty) = b.assoc_item.clone()
                    {
                        let de = self.generic_params[*index].bounds.iter().any(|ob| {
                            ob.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::DoubleEndedIterator)
                        });
                        if method == "into_iter" && bt == BuiltinTrait::IntoIterator && args.is_empty() {
                            return Some(self.build_builtin_method(
                                cur_recv,
                                "IntoIterator",
                                "into_iter",
                                ReceiverKind::Value,
                                &[],
                                InferTy::Iterator {
                                    item: Box::new(item_ty),
                                    kind: IterKind::OpaqueFnIter,
                                    double_ended: de,
                                },
                                targs,
                                args,
                                span,
                            ));
                        }
                        if let Some(expr) = self.try_iterator_method(
                            cur_recv,
                            &item_ty,
                            de,
                            false,
                            method,
                            targs,
                            args,
                            expected,
                            span,
                        ) {
                            return Some(expr);
                        }
                    }
                    if bt == BuiltinTrait::Error && method == "source" && args.is_empty() {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "Error",
                            "source",
                            ReceiverKind::Ref,
                            &[],
                            InferTy::Option(Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(InferTy::DynError),
                            })),
                            targs,
                            args,
                            span,
                        ));
                    }
                }
                if let ResolvedTraitTarget::User(tid) = b.trait_target
                    && let Some((params, pnames, ret, receiver, trait_name)) = {
                        let tdef = &self.raw.traits[tid.0];
                        tdef.methods.iter().find(|m| m.name == method).map(|msig| {
                            (
                                msig.params
                                    .iter()
                                    .map(|(_, t)| substitute_infer_ty(t, &b.type_args, Some(cur_ty)))
                                    .collect::<Vec<_>>(),
                                msig.params.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                                substitute_infer_ty(&msig.ret_ty, &b.type_args, Some(cur_ty)),
                                msig.receiver,
                                tdef.name.clone(),
                            )
                        })
                    }
                {
                    let sig = self.format_call_signature(
                        &format!("{trait_name}::{method}"),
                        Some(&pnames),
                        &params,
                        &ret,
                        false,
                    );
                    let recv_wrapped = self.adapt_receiver(cur_recv.clone(), receiver);
                    let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                    return Some(InferredExpr {
                        kind: InferredExprKind::CallMethod {
                            receiver: Box::new(recv_wrapped),
                            receiver_kind: to_method_recv_kind(receiver),
                            target: InferredMethodTarget::GenericBoundMethod {
                                param_index: *index,
                                trait_target: ResolvedTraitTarget::User(tid),
                                method_name: method.to_string(),
                            },
                            args: args_out,
                        },
                        ty: ret,
                        span,
                    });
                }
            }
        }

        // 6. User trait impls for `cur_ty`
        let matching_impls: Vec<_> = self
            .raw
            .trait_impls
            .iter()
            .filter(|imp| self.impl_matches_ty(&imp.self_ty, cur_ty) && imp.methods.contains_key(method))
            .cloned()
            .collect();
        if let Some(imp) = matching_impls.first() {
            let fid = imp.methods[method];
            let owner_args = match cur_ty {
                InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
                _ => Vec::new(),
            };
            return Some(self.finish_user_method_call(cur_recv, cur_ty, fid, &owner_args, targs, args, expected, span));
        }

        // 6b. Iterator adapters/consumers on user types with `impl Iterator`, and default `Error::source`
        if let Some((item_ty, de)) = self.find_user_iter_info(cur_ty)
            && let Some(expr) = self.try_iterator_method(
                cur_recv,
                &item_ty,
                de,
                false,
                method,
                targs,
                args,
                expected,
                span,
            )
        {
            return Some(expr);
        }
        if method == "source"
            && args.is_empty()
            && self.satisfies_builtin_trait(cur_ty, BuiltinTrait::Error)
            && matches!(cur_ty, InferTy::Struct { .. } | InferTy::Enum { .. })
        {
            let _ = self.adapt_receiver(cur_recv.clone(), ReceiverKind::Ref);
            return Some(InferredExpr {
                kind: InferredExprKind::BuiltinVariantLit {
                    kind: BuiltinVariantKind::OptionNone,
                    fields: Vec::new(),
                },
                ty: InferTy::Option(Box::new(InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::DynError),
                })),
                span,
            });
        }

        // 7. Universal trait methods (`clone`, `to_string`, `cmp`, `partial_cmp`)
        let allow_ref_clone = match cur_ty {
            InferTy::Ref { is_mut: false, inner } => {
                let resolved_inner = self.tcx.resolve_shallow(inner);
                !self.satisfies_builtin_trait(&resolved_inner, BuiltinTrait::Clone)
            }
            InferTy::Ref { is_mut: true, .. } | InferTy::RefGuard { .. } => false,
            _ => true,
        };
        match method {
            "clone" if args.is_empty() && allow_ref_clone => {
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: cur_ty.clone(),
                    tr: BuiltinTrait::Clone,
                    span,
                });
                let recv_wrapped = self.adapt_receiver(cur_recv.clone(), ReceiverKind::Ref);
                return Some(InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(recv_wrapped),
                        receiver_kind: MethodReceiverKind::Ref,
                        target: InferredMethodTarget::Builtin {
                            owner: "Clone".to_string(),
                            method: "clone".to_string(),
                            type_args: vec![cur_ty.clone()],
                        },
                        args: Vec::new(),
                    },
                    ty: cur_ty.clone(),
                    span,
                });
            }
            "to_string" if args.is_empty() && !matches!(cur_ty, InferTy::Ref { .. }) => {
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: cur_ty.clone(),
                    tr: BuiltinTrait::ToString,
                    span,
                });
                let recv_wrapped = self.adapt_receiver(cur_recv.clone(), ReceiverKind::Ref);
                return Some(InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(recv_wrapped),
                        receiver_kind: MethodReceiverKind::Ref,
                        target: InferredMethodTarget::Builtin {
                            owner: "ToString".to_string(),
                            method: "to_string".to_string(),
                            type_args: vec![],
                        },
                        args: Vec::new(),
                    },
                    ty: InferTy::String,
                    span,
                });
            }
            "cmp" if !matches!(cur_ty, InferTy::Ref { .. }) => {
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: cur_ty.clone(),
                    tr: BuiltinTrait::Ord,
                    span,
                });
                let recv_wrapped = self.adapt_receiver(cur_recv.clone(), ReceiverKind::Ref);
                let ref_self = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(cur_ty.clone()),
                };
                let pnames = vec!["other".to_string()];
                let params = vec![ref_self];
                let sig = self.format_call_signature("Ord::cmp", Some(&pnames), &params, &InferTy::Ordering, false);
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                return Some(InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(recv_wrapped),
                        receiver_kind: MethodReceiverKind::Ref,
                        target: InferredMethodTarget::Builtin {
                            owner: "Ord".to_string(),
                            method: "cmp".to_string(),
                            type_args: vec![],
                        },
                        args: args_out,
                    },
                    ty: InferTy::Ordering,
                    span,
                });
            }
            "partial_cmp" if !matches!(cur_ty, InferTy::Ref { .. }) => {
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: cur_ty.clone(),
                    tr: BuiltinTrait::PartialOrd,
                    span,
                });
                let recv_wrapped = self.adapt_receiver(cur_recv.clone(), ReceiverKind::Ref);
                let ref_self = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(cur_ty.clone()),
                };
                let pnames = vec!["other".to_string()];
                let params = vec![ref_self];
                let ret = InferTy::Option(Box::new(InferTy::Ordering));
                let sig = self.format_call_signature("PartialOrd::partial_cmp", Some(&pnames), &params, &ret, false);
                let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
                return Some(InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(recv_wrapped),
                        receiver_kind: MethodReceiverKind::Ref,
                        target: InferredMethodTarget::Builtin {
                            owner: "PartialOrd".to_string(),
                            method: "partial_cmp".to_string(),
                            type_args: vec![],
                        },
                        args: args_out,
                    },
                    ty: ret,
                    span,
                });
            }
            "into" if !matches!(cur_ty, InferTy::Str | InferTy::Slice(_)) => {
                let target_ty = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                    Some(InferTy::ImplInto(inner)) => *inner,
                    Some(other) => other,
                    None => self.tcx.fresh_var(),
                };
                if !args.is_empty() {
                    let sig = self.format_call_signature("Into::into", None, &[], &target_ty, false);
                    let _ = self.check_call_args_with_sig(&[], args, Some(&sig), span);
                }
                self.obligations.push(Obligation::FromConversion {
                    from: cur_ty.clone(),
                    into: target_ty.clone(),
                    span,
                });
                return Some(InferredExpr {
                    kind: InferredExprKind::CallMethod {
                        receiver: Box::new(cur_recv.clone()),
                        receiver_kind: MethodReceiverKind::Value,
                        target: InferredMethodTarget::Builtin {
                            owner: "Into".to_string(),
                            method: "into".to_string(),
                            type_args: vec![cur_ty.clone(), target_ty.clone()],
                        },
                        args: Vec::new(),
                    },
                    ty: target_ty,
                    span,
                });
            }
            _ => {}
        }

        None
    }

    fn match_raw_ty_bindings(
        &self,
        pattern: &InferTy,
        concrete: &InferTy,
        bindings: &mut BTreeMap<usize, InferTy>,
    ) -> bool {
        let concrete = self.tcx.peek_shallow(concrete);
        match (pattern, &concrete) {
            (InferTy::Error, _) | (_, InferTy::Error | InferTy::Never) => true,
            (InferTy::GenericParam { index, .. }, actual) => {
                if let Some(prev) = bindings.get(index) {
                    prev == actual || matches!(prev, InferTy::Error) || matches!(actual, InferTy::Error)
                } else {
                    bindings.insert(*index, actual.clone());
                    true
                }
            }
            (InferTy::Struct { id: a, args: a_args }, InferTy::Struct { id: b, args: b_args }) => {
                a == b
                    && a_args.len() == b_args.len()
                    && a_args
                        .iter()
                        .zip(b_args.iter())
                        .all(|(p, c)| self.match_raw_ty_bindings(p, c, bindings))
            }
            (InferTy::Enum { id: a, args: a_args }, InferTy::Enum { id: b, args: b_args }) => {
                a == b
                    && a_args.len() == b_args.len()
                    && a_args
                        .iter()
                        .zip(b_args.iter())
                        .all(|(p, c)| self.match_raw_ty_bindings(p, c, bindings))
            }
            (
                InferTy::Ref {
                    is_mut: ma,
                    inner: ia,
                },
                InferTy::Ref {
                    is_mut: mb,
                    inner: ib,
                },
            ) => ma == mb && self.match_raw_ty_bindings(ia, ib, bindings),
            (InferTy::Slice(a), InferTy::Slice(b))
            | (InferTy::Vec(a), InferTy::Vec(b))
            | (InferTy::Option(a), InferTy::Option(b))
            | (InferTy::Box(a), InferTy::Box(b))
            | (InferTy::Rc(a), InferTy::Rc(b))
            | (InferTy::Weak(a), InferTy::Weak(b))
            | (InferTy::RefCell(a), InferTy::RefCell(b))
            | (InferTy::Cell(a), InferTy::Cell(b))
            | (InferTy::BTreeSet(a), InferTy::BTreeSet(b))
            | (InferTy::HashSet(a), InferTy::HashSet(b))
            | (InferTy::Range(a), InferTy::Range(b))
            | (InferTy::RangeInclusive(a), InferTy::RangeInclusive(b))
            | (InferTy::Future(a), InferTy::Future(b)) => {
                self.match_raw_ty_bindings(a, b, bindings)
            }
            (InferTy::Array { elem: a, len: la }, InferTy::Array { elem: b, len: lb }) => {
                la == lb && self.match_raw_ty_bindings(a, b, bindings)
            }
            (
                InferTy::Result { ok: ok1, err: err1 },
                InferTy::Result { ok: ok2, err: err2 },
            ) => {
                self.match_raw_ty_bindings(ok1, ok2, bindings)
                    && self.match_raw_ty_bindings(err1, err2, bindings)
            }
            (
                InferTy::BTreeMap { key: k1, val: v1 },
                InferTy::BTreeMap { key: k2, val: v2 },
            )
            | (
                InferTy::HashMap { key: k1, val: v1 },
                InferTy::HashMap { key: k2, val: v2 },
            ) => {
                self.match_raw_ty_bindings(k1, k2, bindings)
                    && self.match_raw_ty_bindings(v1, v2, bindings)
            }
            (InferTy::Tuple(a), InferTy::Tuple(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| self.match_raw_ty_bindings(x, y, bindings))
            }
            (
                InferTy::FnPtr { params: p1, ret: r1 },
                InferTy::FnPtr { params: p2, ret: r2 },
            ) => {
                p1.len() == p2.len()
                    && p1
                        .iter()
                        .zip(p2.iter())
                        .all(|(x, y)| self.match_raw_ty_bindings(x, y, bindings))
                    && self.match_raw_ty_bindings(r1, r2, bindings)
            }
            (a, b) => a == b,
        }
    }

    fn impl_matches_ty(&self, pattern_ty: &InferTy, concrete: &InferTy) -> bool {
        let mut bindings = BTreeMap::new();
        self.match_raw_ty_bindings(pattern_ty, concrete, &mut bindings)
    }

    fn select_inherent_method(
        &mut self,
        candidates: &[RawFnId],
        cur_ty: &InferTy,
    ) -> Option<(RawFnId, Vec<InferTy>)> {
        for &fid in candidates {
            let Some(owner_self) = &self.raw.fns[fid.0].owner_self_ty else {
                continue;
            };
            let mut bindings = BTreeMap::new();
            if self.match_raw_ty_bindings(owner_self, cur_ty, &mut bindings) {
                let max_gp = max_infer_ty_generic_idx(owner_self).map_or(0, |m| m + 1);
                let owner_args = (0..max_gp)
                    .map(|i| {
                        bindings
                            .get(&i)
                            .cloned()
                            .unwrap_or_else(|| self.tcx.fresh_var())
                    })
                    .collect();
                return Some((fid, owner_args));
            }
        }
        if candidates.len() == 1 {
            let fid = candidates[0];
            if let Some(owner_self) = self.raw.fns[fid.0].owner_self_ty.clone() {
                let max_gp = max_infer_ty_generic_idx(&owner_self).map_or(0, |m| m + 1);
                let owner_args: Vec<InferTy> =
                    (0..max_gp).map(|_| self.tcx.fresh_var()).collect();
                let inst_self = substitute_infer_ty(&owner_self, &owner_args, None);
                if self.tcx.unify(cur_ty, &inst_self).is_ok() {
                    return Some((fid, owner_args));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_user_method_call(
        &mut self,
        cur_recv: &InferredExpr,
        cur_ty: &InferTy,
        fid: RawFnId,
        owner_args: &[InferTy],
        method_targs: &[InferTy],
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        let fdef = &self.raw.fns[fid.0];
        let mut all_targs = owner_args.to_vec();
        let method_own_count = fdef.generic_params.len().saturating_sub(owner_args.len());
        if !method_targs.is_empty() {
            all_targs.extend_from_slice(method_targs);
        } else {
            for _ in 0..method_own_count {
                all_targs.push(self.tcx.fresh_var());
            }
        }
        let params: Vec<InferTy> = fdef
            .params
            .iter()
            .skip(usize::from(fdef.receiver != ReceiverKind::None))
            .map(|p| substitute_infer_ty(&p.ty, &all_targs, Some(cur_ty)))
            .collect();
        let mut ret = substitute_infer_ty(&fdef.ret_ty, &all_targs, Some(cur_ty));
        if fdef.is_async {
            ret = InferTy::Future(Box::new(ret));
        }
        self.push_fn_bound_obligations(fid, &all_targs, Some(cur_ty), span);
        let (fn_name, is_async, pnames, receiver) = {
            let fdef = &self.raw.fns[fid.0];
            let pnames: Vec<String> = fdef
                .params
                .iter()
                .skip(usize::from(fdef.receiver != ReceiverKind::None))
                .map(|p| p.name.clone())
                .collect();
            (fdef.name.clone(), fdef.is_async, pnames, fdef.receiver)
        };
        if let Some(exp) = expected {
            let _ = self.tcx.unify(&ret, exp);
        }
        let owner_name = self.format_sig_ty(cur_ty);
        let sig = self.format_call_signature(
            &format!("{owner_name}::{fn_name}"),
            Some(&pnames),
            &params,
            &ret,
            is_async,
        );
        let recv_wrapped = self.adapt_receiver(cur_recv.clone(), receiver);
        let args_out = self.check_call_args_with_sig(&params, args, Some(&sig), span);
        InferredExpr {
            kind: InferredExprKind::CallMethod {
                receiver: Box::new(recv_wrapped),
                receiver_kind: to_method_recv_kind(receiver),
                target: InferredMethodTarget::Fn {
                    fn_id: fid,
                    type_args: all_targs,
                },
                args: args_out,
            },
            ty: ret,
            span,
        }
    }

    fn adapt_receiver(&mut self, recv: InferredExpr, needed: ReceiverKind) -> InferredExpr {
        let span = recv.span;
        match needed {
            ReceiverKind::None | ReceiverKind::Value => recv,
            ReceiverKind::Ref => {
                if matches!(self.tcx.resolve_shallow(&recv.ty), InferTy::Ref { .. }) {
                    recv
                } else {
                    let ty = InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(recv.ty.clone()),
                    };
                    InferredExpr {
                        kind: InferredExprKind::AutoRef {
                            is_mut: false,
                            expr: Box::new(recv),
                        },
                        ty,
                        span,
                    }
                }
            }
            ReceiverKind::RefMut => {
                self.mark_expr_mutated(&recv);
                if matches!(
                    self.tcx.resolve_shallow(&recv.ty),
                    InferTy::Ref { is_mut: true, .. }
                ) {
                    recv
                } else {
                    let ty = InferTy::Ref {
                        is_mut: true,
                        inner: Box::new(recv.ty.clone()),
                    };
                    InferredExpr {
                        kind: InferredExprKind::AutoRef {
                            is_mut: true,
                            expr: Box::new(recv),
                        },
                        ty,
                        span,
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_builtin_method(
        &mut self,
        cur_recv: &InferredExpr,
        cur_ty: &InferTy,
        method: &str,
        targs: &[InferTy],
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> Option<InferredExpr> {
        let ref_str = InferTy::Ref {
            is_mut: false,
            inner: Box::new(InferTy::Str),
        };
        match cur_ty {
            InferTy::String => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "push" => (ReceiverKind::RefMut, vec![InferTy::Char], InferTy::Unit),
                    "push_str" => (ReceiverKind::RefMut, vec![ref_str.clone()], InferTy::Unit),
                    "pop" => (ReceiverKind::RefMut, vec![], InferTy::Option(Box::new(InferTy::Char))),
                    "clear" => (ReceiverKind::RefMut, vec![], InferTy::Unit),
                    "truncate" => (ReceiverKind::RefMut, vec![InferTy::Usize], InferTy::Unit),
                    "as_str" => (ReceiverKind::Ref, vec![], ref_str.clone()),
                    "as_mut_str" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(InferTy::Str),
                        },
                    ),
                    "into_bytes" => (ReceiverKind::Value, vec![], InferTy::Vec(Box::new(InferTy::U8))),
                    "to_owned" => (ReceiverKind::Ref, vec![], InferTy::String),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "String", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Str => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "len" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    "is_empty" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "as_bytes" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(InferTy::Slice(Box::new(InferTy::U8))),
                        },
                    ),
                    "chars" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Char),
                            kind: IterKind::StrChars,
                            double_ended: true,
                        },
                    ),
                    "bytes" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(InferTy::U8),
                            kind: IterKind::StrBytes,
                            double_ended: true,
                        },
                    ),
                    "lines" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_str.clone()),
                            kind: IterKind::StrLines,
                            double_ended: true,
                        },
                    ),
                    "split" | "rsplit" => {
                        let pat_ty = self.str_pattern_arg_ty(args);
                        (
                            ReceiverKind::Ref,
                            vec![pat_ty],
                            InferTy::Iterator {
                                item: Box::new(ref_str.clone()),
                                kind: IterKind::StrSplit,
                                double_ended: false,
                            },
                        )
                    }
                    "split_whitespace" | "split_ascii_whitespace" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_str.clone()),
                            kind: IterKind::StrSplitWhitespace,
                            double_ended: false,
                        },
                    ),
                    "split_once" | "rsplit_once" => {
                        let pat_ty = self.str_pattern_arg_ty(args);
                        (
                            ReceiverKind::Ref,
                            vec![pat_ty],
                            InferTy::Option(Box::new(InferTy::Tuple(vec![ref_str.clone(), ref_str.clone()]))),
                        )
                    }
                    "trim" | "trim_start" | "trim_end" => (ReceiverKind::Ref, vec![], ref_str.clone()),
                    "trim_matches" | "trim_start_matches" | "trim_end_matches" => {
                        let pat_ty = self.str_pattern_arg_ty(args);
                        (ReceiverKind::Ref, vec![pat_ty], ref_str.clone())
                    }
                    "starts_with" | "ends_with" | "contains" => {
                        let pat_ty = self.str_pattern_arg_ty(args);
                        (ReceiverKind::Ref, vec![pat_ty], InferTy::Bool)
                    }
                    "find" | "rfind" => {
                        let pat_ty = self.str_pattern_arg_ty(args);
                        (ReceiverKind::Ref, vec![pat_ty], InferTy::Option(Box::new(InferTy::Usize)))
                    }
                    "strip_prefix" | "strip_suffix" => {
                        let pat_ty = self.str_pattern_arg_ty(args);
                        (ReceiverKind::Ref, vec![pat_ty], InferTy::Option(Box::new(ref_str.clone())))
                    }
                    "replace" => (ReceiverKind::Ref, vec![ref_str.clone(), ref_str.clone()], InferTy::String),
                    "replacen" => (
                        ReceiverKind::Ref,
                        vec![ref_str.clone(), ref_str.clone(), InferTy::Usize],
                        InferTy::String,
                    ),
                    "to_lowercase" | "to_uppercase" | "to_ascii_lowercase" | "to_ascii_uppercase" | "to_owned" => {
                        (ReceiverKind::Ref, vec![], InferTy::String)
                    }
                    "repeat" => (ReceiverKind::Ref, vec![InferTy::Usize], InferTy::String),
                    "parse" => {
                        let target_t = targs
                            .first()
                            .cloned()
                            .unwrap_or_else(|| self.tcx.fresh_var());
                        self.obligations.push(Obligation::Parse {
                            target_ty: target_t.clone(),
                            span,
                        });
                        let parse_targs = vec![target_t.clone()];
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "str",
                            method,
                            ReceiverKind::Ref,
                            &[],
                            InferTy::Result {
                                ok: Box::new(target_t),
                                err: Box::new(InferTy::TineError),
                            },
                            &parse_targs,
                            args,
                            span,
                        ));
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "str", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Vec(elem) => {
                let elem = (**elem).clone();
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "push" => (ReceiverKind::RefMut, vec![elem], InferTy::Unit),
                    "pop" => (ReceiverKind::RefMut, vec![], InferTy::Option(Box::new(elem))),
                    "insert" => (ReceiverKind::RefMut, vec![InferTy::Usize, elem], InferTy::Unit),
                    "remove" | "swap_remove" => (ReceiverKind::RefMut, vec![InferTy::Usize], elem),
                    "clear" => (ReceiverKind::RefMut, vec![], InferTy::Unit),
                    "truncate" => (ReceiverKind::RefMut, vec![InferTy::Usize], InferTy::Unit),
                    "dedup" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem,
                            tr: BuiltinTrait::PartialEq,
                            span,
                        });
                        (ReceiverKind::RefMut, vec![], InferTy::Unit)
                    }
                    "retain" => (
                        ReceiverKind::RefMut,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnMut,
                            params: vec![InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(elem),
                            }],
                            ret: Box::new(InferTy::Bool),
                        }],
                        InferTy::Unit,
                    ),
                    "extend" => {
                        let ext_iter = self.tcx.fresh_var();
                        (ReceiverKind::RefMut, vec![ext_iter], InferTy::Unit)
                    }
                    "append" => (
                        ReceiverKind::RefMut,
                        vec![InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(InferTy::Vec(Box::new(elem))),
                        }],
                        InferTy::Unit,
                    ),
                    "resize" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem.clone(),
                            tr: BuiltinTrait::Clone,
                            span,
                        });
                        (ReceiverKind::RefMut, vec![InferTy::Usize, elem], InferTy::Unit)
                    }
                    "as_slice" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(InferTy::Slice(Box::new(elem))),
                        },
                    ),
                    "as_mut_slice" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(InferTy::Slice(Box::new(elem))),
                        },
                    ),
                    "into_iter" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(elem),
                            kind: IterKind::VecIntoIter,
                            double_ended: true,
                        },
                    ),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Vec", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Ref { is_mut, inner } if method == "into_iter" => {
                let inner_s = self.tcx.resolve_shallow(inner);
                let slice_elem = match inner_s {
                    InferTy::Array { elem, .. }
                    | InferTy::Vec(elem)
                    | InferTy::Slice(elem) => Some(elem),
                    InferTy::Box(boxed) => match self.tcx.resolve_shallow(&boxed) {
                        InferTy::Array { elem, .. } => Some(elem),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(elem) = slice_elem {
                    let kind = if *is_mut {
                        IterKind::SliceIterMut
                    } else {
                        IterKind::SliceIter
                    };
                    return Some(self.build_builtin_method(
                        cur_recv,
                        "Slice",
                        "into_iter",
                        ReceiverKind::Value,
                        &[],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Ref {
                                is_mut: *is_mut,
                                inner: elem,
                            }),
                            kind,
                            double_ended: true,
                        },
                        targs,
                        args,
                        span,
                    ));
                }
                return None;
            }
            InferTy::Box(inner) if method == "into_iter" => {
                let inner_s = self.tcx.resolve_shallow(inner);
                if let InferTy::Array { elem, .. } = inner_s {
                    return Some(self.build_builtin_method(
                        cur_recv,
                        "Array",
                        "into_iter",
                        ReceiverKind::Value,
                        &[],
                        InferTy::Iterator {
                            item: elem,
                            kind: IterKind::ArrayIntoIter,
                            double_ended: true,
                        },
                        targs,
                        args,
                        span,
                    ));
                }
                return None;
            }
            InferTy::Array { elem, .. } if method == "into_iter" => {
                return Some(self.build_builtin_method(
                    cur_recv,
                    "Array",
                    "into_iter",
                    ReceiverKind::Value,
                    &[],
                    InferTy::Iterator {
                        item: elem.clone(),
                        kind: IterKind::ArrayIntoIter,
                        double_ended: true,
                    },
                    targs,
                    args,
                    span,
                ));
            }
            InferTy::Slice(elem) => {
                let elem = (**elem).clone();
                let ref_elem = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(elem.clone()),
                };
                let ref_mut_elem = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(elem.clone()),
                };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "len" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    "is_empty" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "first" | "last" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(ref_elem))),
                    "get" => (ReceiverKind::Ref, vec![InferTy::Usize], InferTy::Option(Box::new(ref_elem))),
                    "get_mut" => (ReceiverKind::RefMut, vec![InferTy::Usize], InferTy::Option(Box::new(ref_mut_elem))),
                    "contains" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem.clone(),
                            tr: BuiltinTrait::PartialEq,
                            span,
                        });
                        (ReceiverKind::Ref, vec![ref_elem], InferTy::Bool)
                    }
                    "starts_with" | "ends_with" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem.clone(),
                            tr: BuiltinTrait::PartialEq,
                            span,
                        });
                        (
                            ReceiverKind::Ref,
                            vec![InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(InferTy::Slice(Box::new(elem))),
                            }],
                            InferTy::Bool,
                        )
                    }
                    "iter" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_elem),
                            kind: IterKind::SliceIter,
                            double_ended: true,
                        },
                    ),
                    "iter_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_mut_elem),
                            kind: IterKind::SliceIterMut,
                            double_ended: true,
                        },
                    ),
                    "into_iter" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_elem),
                            kind: IterKind::SliceIter,
                            double_ended: true,
                        },
                    ),
                    "to_vec" | "to_owned" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem.clone(),
                            tr: BuiltinTrait::Clone,
                            span,
                        });
                        (ReceiverKind::Ref, vec![], InferTy::Vec(Box::new(elem)))
                    }
                    "join" => {
                        self.obligations.push(Obligation::JoinTarget {
                            elem_ty: elem,
                            span,
                        });
                        (ReceiverKind::Ref, vec![ref_str], InferTy::String)
                    }
                    "sort" | "sort_unstable" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem,
                            tr: BuiltinTrait::Ord,
                            span,
                        });
                        (ReceiverKind::RefMut, vec![], InferTy::Unit)
                    }
                    "sort_by" | "sort_unstable_by" => (
                        ReceiverKind::RefMut,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnMut,
                            params: vec![ref_elem.clone(), ref_elem],
                            ret: Box::new(InferTy::Ordering),
                        }],
                        InferTy::Unit,
                    ),
                    "sort_by_key" | "sort_unstable_by_key" => {
                        let k = self.tcx.fresh_var();
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: k.clone(),
                            tr: BuiltinTrait::Ord,
                            span,
                        });
                        (
                            ReceiverKind::RefMut,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnMut,
                                params: vec![ref_elem],
                                ret: Box::new(k),
                            }],
                            InferTy::Unit,
                        )
                    }
                    "reverse" => (ReceiverKind::RefMut, vec![], InferTy::Unit),
                    "swap" => (ReceiverKind::RefMut, vec![InferTy::Usize, InferTy::Usize], InferTy::Unit),
                    "windows" | "chunks" => (
                        ReceiverKind::Ref,
                        vec![InferTy::Usize],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(InferTy::Slice(Box::new(elem))),
                            }),
                            kind: IterKind::SliceIter,
                            double_ended: true,
                        },
                    ),
                    "binary_search" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem,
                            tr: BuiltinTrait::Ord,
                            span,
                        });
                        (
                            ReceiverKind::Ref,
                            vec![ref_elem],
                            InferTy::Result {
                                ok: Box::new(InferTy::Usize),
                                err: Box::new(InferTy::Usize),
                            },
                        )
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Slice", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Option(inner) => {
                let inner = (**inner).clone();
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "is_some" | "is_none" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "unwrap" => (ReceiverKind::Value, vec![], inner),
                    "expect" => (ReceiverKind::Value, vec![ref_str], inner),
                    "unwrap_or" => (ReceiverKind::Value, vec![inner.clone()], inner),
                    "unwrap_or_else" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![],
                            ret: Box::new(inner.clone()),
                        }],
                        inner,
                    ),
                    "unwrap_or_default" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: inner.clone(),
                            tr: BuiltinTrait::Default,
                            span,
                        });
                        (ReceiverKind::Value, vec![], inner)
                    }
                    "map" => {
                        let u = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![inner],
                                ret: Box::new(u.clone()),
                            }],
                            InferTy::Option(Box::new(u)),
                        )
                    }
                    "and_then" => {
                        let u = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![inner],
                                ret: Box::new(InferTy::Option(Box::new(u.clone()))),
                            }],
                            InferTy::Option(Box::new(u)),
                        )
                    }
                    "or" => (
                        ReceiverKind::Value,
                        vec![InferTy::Option(Box::new(inner.clone()))],
                        InferTy::Option(Box::new(inner)),
                    ),
                    "or_else" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![],
                            ret: Box::new(InferTy::Option(Box::new(inner.clone()))),
                        }],
                        InferTy::Option(Box::new(inner)),
                    ),
                    "filter" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(inner.clone()),
                            }],
                            ret: Box::new(InferTy::Bool),
                        }],
                        InferTy::Option(Box::new(inner)),
                    ),
                    "ok_or" => {
                        let e = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![e.clone()],
                            InferTy::Result {
                                ok: Box::new(inner),
                                err: Box::new(e),
                            },
                        )
                    }
                    "ok_or_else" => {
                        let e = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![],
                                ret: Box::new(e.clone()),
                            }],
                            InferTy::Result {
                                ok: Box::new(inner),
                                err: Box::new(e),
                            },
                        )
                    }
                    "as_ref" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(inner),
                        })),
                    ),
                    "as_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(inner),
                        })),
                    ),
                    "as_deref" => {
                        let deref_t = match self.tcx.resolve_shallow(&inner) {
                            InferTy::String => InferTy::Str,
                            InferTy::Vec(x) => InferTy::Slice(x),
                            InferTy::Box(x) | InferTy::Rc(x) => *x,
                            _ => self.tcx.fresh_var(),
                        };
                        (
                            ReceiverKind::Ref,
                            vec![],
                            InferTy::Option(Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(deref_t),
                            })),
                        )
                    }
                    "copied" => {
                        let u = match self.tcx.resolve_shallow(&inner) {
                            InferTy::Ref { inner: x, .. } => *x,
                            _ => self.tcx.fresh_var(),
                        };
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: u.clone(),
                            tr: BuiltinTrait::Copy,
                            span,
                        });
                        (ReceiverKind::Value, vec![], InferTy::Option(Box::new(u)))
                    }
                    "cloned" => {
                        let u = match self.tcx.resolve_shallow(&inner) {
                            InferTy::Ref { inner: x, .. } => *x,
                            _ => self.tcx.fresh_var(),
                        };
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: u.clone(),
                            tr: BuiltinTrait::Clone,
                            span,
                        });
                        (ReceiverKind::Value, vec![], InferTy::Option(Box::new(u)))
                    }
                    "take" => (ReceiverKind::RefMut, vec![], InferTy::Option(Box::new(inner))),
                    "replace" => (ReceiverKind::RefMut, vec![inner.clone()], InferTy::Option(Box::new(inner))),
                    "iter" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(inner),
                            }),
                            kind: IterKind::OptionIter,
                            double_ended: true,
                        },
                    ),
                    "into_iter" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(inner),
                            kind: IterKind::OptionIntoIter,
                            double_ended: true,
                        },
                    ),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Option", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Result { ok, err } => {
                let (ok, err) = ((**ok).clone(), (**err).clone());
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "is_ok" | "is_err" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "ok" => (ReceiverKind::Value, vec![], InferTy::Option(Box::new(ok))),
                    "err" => (ReceiverKind::Value, vec![], InferTy::Option(Box::new(err))),
                    "unwrap" => (ReceiverKind::Value, vec![], ok),
                    "expect" => (ReceiverKind::Value, vec![ref_str], ok),
                    "unwrap_or" => (ReceiverKind::Value, vec![ok.clone()], ok),
                    "unwrap_or_else" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![err],
                            ret: Box::new(ok.clone()),
                        }],
                        ok,
                    ),
                    "unwrap_or_default" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: ok.clone(),
                            tr: BuiltinTrait::Default,
                            span,
                        });
                        (ReceiverKind::Value, vec![], ok)
                    }
                    "map" => {
                        let u = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![ok],
                                ret: Box::new(u.clone()),
                            }],
                            InferTy::Result {
                                ok: Box::new(u),
                                err: Box::new(err),
                            },
                        )
                    }
                    "map_err" => {
                        let e2 = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![err],
                                ret: Box::new(e2.clone()),
                            }],
                            InferTy::Result {
                                ok: Box::new(ok),
                                err: Box::new(e2),
                            },
                        )
                    }
                    "and_then" => {
                        let u = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![ok],
                                ret: Box::new(InferTy::Result {
                                    ok: Box::new(u.clone()),
                                    err: Box::new(err.clone()),
                                }),
                            }],
                            InferTy::Result {
                                ok: Box::new(u),
                                err: Box::new(err),
                            },
                        )
                    }
                    "as_ref" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Result {
                            ok: Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(ok),
                            }),
                            err: Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(err),
                            }),
                        },
                    ),
                    "as_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Result {
                            ok: Box::new(InferTy::Ref {
                                is_mut: true,
                                inner: Box::new(ok),
                            }),
                            err: Box::new(InferTy::Ref {
                                is_mut: true,
                                inner: Box::new(err),
                            }),
                        },
                    ),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Result", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => {
                let is_btree = matches!(cur_ty, InferTy::BTreeMap { .. });
                let owner = if is_btree { "BTreeMap" } else { "HashMap" };
                let (k, v) = ((**key).clone(), (**val).clone());
                let ref_k = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(k.clone()),
                };
                let ref_v = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(v.clone()),
                };
                let ref_mut_v = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(v.clone()),
                };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "len" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    "is_empty" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "clear" => (ReceiverKind::RefMut, vec![], InferTy::Unit),
                    "get" => {
                        let q = self.map_lookup_param_ty(&k, span);
                        (ReceiverKind::Ref, vec![q], InferTy::Option(Box::new(ref_v)))
                    }
                    "get_mut" => {
                        let q = self.map_lookup_param_ty(&k, span);
                        (ReceiverKind::RefMut, vec![q], InferTy::Option(Box::new(ref_mut_v)))
                    }
                    "contains_key" => {
                        let q = self.map_lookup_param_ty(&k, span);
                        (ReceiverKind::Ref, vec![q], InferTy::Bool)
                    }
                    "remove" => {
                        let q = self.map_lookup_param_ty(&k, span);
                        (ReceiverKind::RefMut, vec![q], InferTy::Option(Box::new(v)))
                    }
                    "insert" => (ReceiverKind::RefMut, vec![k, v.clone()], InferTy::Option(Box::new(v))),
                    "entry" => (
                        ReceiverKind::RefMut,
                        vec![k.clone()],
                        InferTy::MapEntry {
                            key: Box::new(k),
                            val: Box::new(v),
                            is_btree,
                        },
                    ),
                    "iter" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Tuple(vec![ref_k, ref_v])),
                            kind: IterKind::MapIter,
                            double_ended: is_btree,
                        },
                    ),
                    "iter_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Tuple(vec![ref_k, ref_mut_v])),
                            kind: IterKind::MapIterMut,
                            double_ended: is_btree,
                        },
                    ),
                    "into_iter" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(InferTy::Tuple(vec![k, v])),
                            kind: IterKind::MapIntoIter,
                            double_ended: is_btree,
                        },
                    ),
                    "keys" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_k),
                            kind: IterKind::MapKeys,
                            double_ended: is_btree,
                        },
                    ),
                    "values" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_v),
                            kind: IterKind::MapValues,
                            double_ended: is_btree,
                        },
                    ),
                    "values_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_mut_v),
                            kind: IterKind::MapValuesMut,
                            double_ended: is_btree,
                        },
                    ),
                    "into_keys" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(k),
                            kind: IterKind::MapIntoKeys,
                            double_ended: is_btree,
                        },
                    ),
                    "into_values" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(v),
                            kind: IterKind::MapIntoValues,
                            double_ended: is_btree,
                        },
                    ),
                    "extend" => {
                        let it = self.tcx.fresh_var();
                        (ReceiverKind::RefMut, vec![it], InferTy::Unit)
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, owner, method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::MapEntry { key, val, is_btree } => {
                let (k, v, is_btree) = ((**key).clone(), (**val).clone(), *is_btree);
                let ref_mut_v = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(v.clone()),
                };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "or_insert" => (ReceiverKind::Value, vec![v], ref_mut_v),
                    "or_insert_with" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![],
                            ret: Box::new(v),
                        }],
                        ref_mut_v,
                    ),
                    "or_default" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: v,
                            tr: BuiltinTrait::Default,
                            span,
                        });
                        (ReceiverKind::Value, vec![], ref_mut_v)
                    }
                    "and_modify" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![ref_mut_v],
                            ret: Box::new(InferTy::Unit),
                        }],
                        InferTy::MapEntry {
                            key: Box::new(k),
                            val: Box::new(v),
                            is_btree,
                        },
                    ),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "MapEntry", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::BTreeSet(elem) | InferTy::HashSet(elem) => {
                let is_btree = matches!(cur_ty, InferTy::BTreeSet(_));
                let owner = if is_btree { "BTreeSet" } else { "HashSet" };
                let elem = (**elem).clone();
                let ref_elem = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(elem.clone()),
                };
                let ref_self = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(cur_ty.clone()),
                };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "len" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    "is_empty" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "clear" => (ReceiverKind::RefMut, vec![], InferTy::Unit),
                    "insert" => (ReceiverKind::RefMut, vec![elem], InferTy::Bool),
                    "contains" => {
                        let q = self.map_lookup_param_ty(&elem, span);
                        (ReceiverKind::Ref, vec![q], InferTy::Bool)
                    }
                    "remove" => {
                        let q = self.map_lookup_param_ty(&elem, span);
                        (ReceiverKind::RefMut, vec![q], InferTy::Bool)
                    }
                    "iter" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(ref_elem),
                            kind: IterKind::SetIter,
                            double_ended: is_btree,
                        },
                    ),
                    "union" | "intersection" | "difference" | "symmetric_difference" => (
                        ReceiverKind::Ref,
                        vec![ref_self],
                        InferTy::Iterator {
                            item: Box::new(ref_elem),
                            kind: IterKind::SetIter,
                            double_ended: false,
                        },
                    ),
                    "into_iter" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Iterator {
                            item: Box::new(elem),
                            kind: IterKind::SetIntoIter,
                            double_ended: is_btree,
                        },
                    ),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, owner, method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::JsonValue => {
                let ref_self = InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::JsonValue),
                };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "is_null" | "is_bool" | "is_i64" | "is_f64" | "is_string" | "is_array" | "is_object" => {
                        (ReceiverKind::Ref, vec![], InferTy::Bool)
                    }
                    "as_bool" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(InferTy::Bool))),
                    "as_i64" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(InferTy::I64))),
                    "as_u64" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(InferTy::U64))),
                    "as_f64" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(InferTy::F64))),
                    "as_str" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(ref_str.clone()))),
                    "as_array" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(InferTy::Vec(Box::new(InferTy::JsonValue))),
                        })),
                    ),
                    "as_array_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(InferTy::Vec(Box::new(InferTy::JsonValue))),
                        })),
                    ),
                    "as_object" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(InferTy::BTreeMap {
                                key: Box::new(InferTy::String),
                                val: Box::new(InferTy::JsonValue),
                            }),
                        })),
                    ),
                    "as_object_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(InferTy::BTreeMap {
                                key: Box::new(InferTy::String),
                                val: Box::new(InferTy::JsonValue),
                            }),
                        })),
                    ),
                    "get" => (ReceiverKind::Ref, vec![ref_str], InferTy::Option(Box::new(ref_self))),
                    "get_index" => (ReceiverKind::Ref, vec![InferTy::Usize], InferTy::Option(Box::new(ref_self))),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "JsonValue", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Regex => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "as_str" => (ReceiverKind::Ref, vec![], ref_str),
                    "is_match" => (ReceiverKind::Ref, vec![ref_str], InferTy::Bool),
                    "find" => (ReceiverKind::Ref, vec![ref_str], InferTy::Option(Box::new(InferTy::RegexMatch))),
                    "find_all" => (ReceiverKind::Ref, vec![ref_str], InferTy::Vec(Box::new(InferTy::RegexMatch))),
                    "captures" => (ReceiverKind::Ref, vec![ref_str], InferTy::Option(Box::new(InferTy::Captures))),
                    "captures_all" => (ReceiverKind::Ref, vec![ref_str], InferTy::Vec(Box::new(InferTy::Captures))),
                    "replace" | "replace_all" => (
                        ReceiverKind::Ref,
                        vec![ref_str.clone(), ref_str],
                        InferTy::String,
                    ),
                    "split" => (ReceiverKind::Ref, vec![ref_str], InferTy::Vec(Box::new(InferTy::String))),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Regex", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Captures => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "len" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    "is_empty" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "get" => (
                        ReceiverKind::Ref,
                        vec![InferTy::Usize],
                        InferTy::Option(Box::new(InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(InferTy::RegexMatch),
                        })),
                    ),
                    "as_str" => (
                        ReceiverKind::Ref,
                        vec![InferTy::Usize],
                        InferTy::Option(Box::new(ref_str)),
                    ),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Captures", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Range(inner) | InferTy::RangeInclusive(inner) => {
                let inner = (**inner).clone();
                if matches!(method, "contains" | "is_empty") {
                    let (recv_k, params, ret) = if method == "contains" {
                        (
                            ReceiverKind::Ref,
                            vec![InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(inner),
                            }],
                            InferTy::Bool,
                        )
                    } else {
                        (ReceiverKind::Ref, vec![], InferTy::Bool)
                    };
                    return Some(self.build_builtin_method(cur_recv, "Range", method, recv_k, &params, ret, targs, args, span));
                }
                if method == "into_iter" {
                    let kind = if matches!(cur_ty, InferTy::Range(_)) {
                        IterKind::Range
                    } else {
                        IterKind::RangeInclusive
                    };
                    return Some(self.build_builtin_method(
                        cur_recv,
                        "Range",
                        method,
                        ReceiverKind::Value,
                        &[],
                        InferTy::Iterator {
                            item: Box::new(inner),
                            kind,
                            double_ended: true,
                        },
                        targs,
                        args,
                        span,
                    ));
                }
                // Treat Range directly as Iterator for `.rev()`, `.map()`, `.collect()`, etc.
                return self.try_iterator_method(cur_recv, &inner, true, false, method, targs, args, expected, span);
            }
            InferTy::Iterator {
                item,
                kind,
                double_ended,
            } => {
                return self.try_iterator_method(
                    cur_recv,
                    item,
                    *double_ended,
                    *kind == IterKind::Peekable,
                    method,
                    targs,
                    args,
                    expected,
                    span,
                );
            }
            InferTy::ImplIter {
                item,
                double_ended,
                ..
            } => {
                return self.try_iterator_method(cur_recv, item, *double_ended, false, method, targs, args, expected, span);
            }
            InferTy::Ordering => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "then" => (ReceiverKind::Value, vec![InferTy::Ordering], InferTy::Ordering),
                    "then_with" => (
                        ReceiverKind::Value,
                        vec![InferTy::ImplFn {
                            kind: ClosureKind::FnOnce,
                            params: vec![],
                            ret: Box::new(InferTy::Ordering),
                        }],
                        InferTy::Ordering,
                    ),
                    "reverse" => (ReceiverKind::Value, vec![], InferTy::Ordering),
                    "is_eq" | "is_ne" | "is_lt" | "is_le" | "is_gt" | "is_ge" => {
                        (ReceiverKind::Value, vec![], InferTy::Bool)
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Ordering", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Bool => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "then" => {
                        let t = self.tcx.fresh_var();
                        (
                            ReceiverKind::Value,
                            vec![InferTy::ImplFn {
                                kind: ClosureKind::FnOnce,
                                params: vec![],
                                ret: Box::new(t.clone()),
                            }],
                            InferTy::Option(Box::new(t)),
                        )
                    }
                    "then_some" => {
                        let t = self.tcx.fresh_var();
                        (ReceiverKind::Value, vec![t.clone()], InferTy::Option(Box::new(t)))
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "bool", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::Char => {
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "is_alphabetic"
                    | "is_alphanumeric"
                    | "is_numeric"
                    | "is_ascii"
                    | "is_ascii_digit"
                    | "is_ascii_hexdigit"
                    | "is_ascii_alphabetic"
                    | "is_ascii_alphanumeric"
                    | "is_ascii_whitespace"
                    | "is_ascii_punctuation"
                    | "is_ascii_graphic"
                    | "is_ascii_control"
                    | "is_control"
                    | "is_whitespace"
                    | "is_uppercase"
                    | "is_lowercase"
                    | "is_ascii_uppercase"
                    | "is_ascii_lowercase" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "to_ascii_lowercase" | "to_ascii_uppercase" => (ReceiverKind::Ref, vec![], InferTy::Char),
                    "to_digit" => (ReceiverKind::Ref, vec![InferTy::U32], InferTy::Option(Box::new(InferTy::U32))),
                    "len_utf8" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "char", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::F32 | InferTy::F64 => {
                let ft = cur_ty.clone();
                let is_f32 = ft == InferTy::F32;
                let tname = if is_f32 { "f32" } else { "f64" };
                let bits_ty = if is_f32 { InferTy::U32 } else { InferTy::U64 };
                let byte_len = if is_f32 { 4 } else { 8 };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "abs" | "floor" | "ceil" | "round" | "trunc" | "fract" | "sqrt" | "sin"
                    | "cos" | "tan" | "ln" | "log10" | "log2" | "exp" | "signum"
                    | "to_radians" | "to_degrees" | "recip" => {
                        (ReceiverKind::Value, vec![], ft)
                    }
                    "powf" | "min" | "max" | "copysign" => {
                        (ReceiverKind::Value, vec![ft.clone()], ft)
                    }
                    "powi" => (ReceiverKind::Value, vec![InferTy::I32], ft),
                    "clamp" => (ReceiverKind::Value, vec![ft.clone(), ft.clone()], ft),
                    "is_nan"
                    | "is_finite"
                    | "is_infinite"
                    | "is_normal"
                    | "is_subnormal"
                    | "is_sign_positive"
                    | "is_sign_negative" => (ReceiverKind::Value, vec![], InferTy::Bool),
                    "to_bits" => (ReceiverKind::Value, vec![], bits_ty),
                    "to_le_bytes" | "to_be_bytes" | "to_ne_bytes" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Array {
                            elem: Box::new(InferTy::U8),
                            len: byte_len,
                        },
                    ),
                    "total_cmp" => (
                        ReceiverKind::Ref,
                        vec![InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(ft),
                        }],
                        InferTy::Ordering,
                    ),
                    "algebraic_add" | "algebraic_sub" | "algebraic_mul" | "algebraic_div"
                    | "algebraic_rem" => {
                        self.emit(
                            "T0006",
                            format!(
                                "floating-point `{tname}::{method}` is forbidden in Tine because algebraic float optimizations produce non-deterministic results across targets"
                            ),
                            span,
                        );
                        return Some(InferredExpr {
                            kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                            ty: InferTy::Error,
                            span,
                        });
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, tname, method, recv_k, &params, ret, targs, args, span));
            }
            t if t.is_concrete_integer() => {
                let it = t.clone();
                let (byte_len, unsigned_ty, is_signed) = numeric_int_info(&it);
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "abs" | "signum" | "saturating_abs" | "wrapping_abs" if is_signed => {
                        (ReceiverKind::Value, vec![], it)
                    }
                    "unsigned_abs" if is_signed => (ReceiverKind::Value, vec![], unsigned_ty),
                    "checked_abs" if is_signed => {
                        (ReceiverKind::Value, vec![], InferTy::Option(Box::new(it)))
                    }
                    "overflowing_abs" if is_signed => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Tuple(vec![it, InferTy::Bool]),
                    ),
                    "min" | "max" => (ReceiverKind::Value, vec![it.clone()], it),
                    "clamp" => (ReceiverKind::Value, vec![it.clone(), it.clone()], it),
                    "abs_diff" => (ReceiverKind::Value, vec![it], unsigned_ty),
                    "checked_add" | "checked_sub" | "checked_mul" | "checked_div" | "checked_rem" => {
                        (ReceiverKind::Value, vec![it.clone()], InferTy::Option(Box::new(it)))
                    }
                    "checked_shl" | "checked_shr" | "checked_pow" => {
                        (ReceiverKind::Value, vec![InferTy::U32], InferTy::Option(Box::new(it)))
                    }
                    "checked_neg" => (ReceiverKind::Value, vec![], InferTy::Option(Box::new(it))),
                    "saturating_add" | "saturating_sub" | "saturating_mul" | "saturating_div"
                    | "wrapping_add" | "wrapping_sub" | "wrapping_mul" | "wrapping_div"
                    | "wrapping_rem" => (ReceiverKind::Value, vec![it.clone()], it),
                    "saturating_pow" | "wrapping_pow" | "wrapping_shl" | "wrapping_shr"
                    | "rotate_left" | "rotate_right" | "pow" => {
                        (ReceiverKind::Value, vec![InferTy::U32], it)
                    }
                    "wrapping_neg" | "swap_bytes" | "reverse_bits" => {
                        (ReceiverKind::Value, vec![], it)
                    }
                    "overflowing_add" | "overflowing_sub" | "overflowing_mul"
                    | "overflowing_div" | "overflowing_rem" => (
                        ReceiverKind::Value,
                        vec![it.clone()],
                        InferTy::Tuple(vec![it, InferTy::Bool]),
                    ),
                    "overflowing_shl" | "overflowing_shr" | "overflowing_pow" => (
                        ReceiverKind::Value,
                        vec![InferTy::U32],
                        InferTy::Tuple(vec![it, InferTy::Bool]),
                    ),
                    "overflowing_neg" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Tuple(vec![it, InferTy::Bool]),
                    ),
                    "count_ones"
                    | "count_zeros"
                    | "leading_zeros"
                    | "trailing_zeros"
                    | "leading_ones"
                    | "trailing_ones" => (ReceiverKind::Value, vec![], InferTy::U32),
                    "to_le_bytes" | "to_be_bytes" | "to_ne_bytes" => (
                        ReceiverKind::Value,
                        vec![],
                        InferTy::Array {
                            elem: Box::new(InferTy::U8),
                            len: byte_len,
                        },
                    ),
                    "is_ascii"
                    | "is_ascii_digit"
                    | "is_ascii_hexdigit"
                    | "is_ascii_alphabetic"
                    | "is_ascii_alphanumeric"
                    | "is_ascii_whitespace"
                    | "is_ascii_punctuation"
                    | "is_ascii_graphic"
                    | "is_ascii_control"
                    | "is_ascii_uppercase"
                    | "is_ascii_lowercase"
                        if it == InferTy::U8 =>
                    {
                        (ReceiverKind::Ref, vec![], InferTy::Bool)
                    }
                    "to_ascii_lowercase" | "to_ascii_uppercase" if it == InferTy::U8 => {
                        (ReceiverKind::Ref, vec![], InferTy::U8)
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "int", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::FmtFormatter => {
                let fmt_res = InferTy::Result {
                    ok: Box::new(InferTy::Unit),
                    err: Box::new(InferTy::FmtError),
                };
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "write_str" => (ReceiverKind::RefMut, vec![ref_str], fmt_res),
                    "write_char" => (ReceiverKind::RefMut, vec![InferTy::Char], fmt_res),
                    "pad" => (ReceiverKind::RefMut, vec![ref_str], fmt_res),
                    "width" | "precision" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(InferTy::Usize))),
                    "fill" => (ReceiverKind::Ref, vec![], InferTy::Char),
                    "align" => (ReceiverKind::Ref, vec![], InferTy::Option(Box::new(InferTy::FmtAlignment))),
                    "alternate" | "sign_plus" | "sign_aware_zero_pad" => (ReceiverKind::Ref, vec![], InferTy::Bool),
                    "debug_struct" => (ReceiverKind::RefMut, vec![ref_str], InferTy::FmtDebugStruct),
                    "debug_tuple" => (ReceiverKind::RefMut, vec![ref_str], InferTy::FmtDebugTuple),
                    "debug_list" => (ReceiverKind::RefMut, vec![], InferTy::FmtDebugList),
                    "debug_set" => (ReceiverKind::RefMut, vec![], InferTy::FmtDebugSet),
                    "debug_map" => (ReceiverKind::RefMut, vec![], InferTy::FmtDebugMap),
                    _ => return None,
                };
                return Some(self.build_builtin_method(cur_recv, "Formatter", method, recv_k, &params, ret, targs, args, span));
            }
            InferTy::FmtDebugStruct => {
                let fmt_res = InferTy::Result {
                    ok: Box::new(InferTy::Unit),
                    err: Box::new(InferTy::FmtError),
                };
                let ref_mut_self = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(InferTy::FmtDebugStruct),
                };
                match method {
                    "field" => {
                        let vt = self.tcx.fresh_var();
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: vt.clone(),
                            tr: BuiltinTrait::Debug,
                            span,
                        });
                        let ref_vt = InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(vt.clone()),
                        };
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugStruct",
                            "field",
                            ReceiverKind::RefMut,
                            &[ref_str, ref_vt],
                            ref_mut_self,
                            &[vt],
                            args,
                            span,
                        ));
                    }
                    "finish" | "finish_non_exhaustive" => {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugStruct",
                            method,
                            ReceiverKind::RefMut,
                            &[],
                            fmt_res,
                            targs,
                            args,
                            span,
                        ));
                    }
                    _ => return None,
                }
            }
            InferTy::FmtDebugTuple => {
                let fmt_res = InferTy::Result {
                    ok: Box::new(InferTy::Unit),
                    err: Box::new(InferTy::FmtError),
                };
                let ref_mut_self = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(InferTy::FmtDebugTuple),
                };
                match method {
                    "field" => {
                        let vt = self.tcx.fresh_var();
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: vt.clone(),
                            tr: BuiltinTrait::Debug,
                            span,
                        });
                        let ref_vt = InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(vt.clone()),
                        };
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugTuple",
                            "field",
                            ReceiverKind::RefMut,
                            &[ref_vt],
                            ref_mut_self,
                            &[vt],
                            args,
                            span,
                        ));
                    }
                    "finish" => {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugTuple",
                            "finish",
                            ReceiverKind::RefMut,
                            &[],
                            fmt_res,
                            targs,
                            args,
                            span,
                        ));
                    }
                    _ => return None,
                }
            }
            InferTy::FmtDebugList | InferTy::FmtDebugSet => {
                let owner = if *cur_ty == InferTy::FmtDebugList {
                    "DebugList"
                } else {
                    "DebugSet"
                };
                let fmt_res = InferTy::Result {
                    ok: Box::new(InferTy::Unit),
                    err: Box::new(InferTy::FmtError),
                };
                let ref_mut_self = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(cur_ty.clone()),
                };
                match method {
                    "entry" => {
                        let vt = self.tcx.fresh_var();
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: vt.clone(),
                            tr: BuiltinTrait::Debug,
                            span,
                        });
                        let ref_vt = InferTy::Ref {
                            is_mut: false,
                            inner: Box::new(vt.clone()),
                        };
                        return Some(self.build_builtin_method(
                            cur_recv,
                            owner,
                            "entry",
                            ReceiverKind::RefMut,
                            &[ref_vt],
                            ref_mut_self,
                            &[vt],
                            args,
                            span,
                        ));
                    }
                    "entries" if args.len() == 1 => {
                        let raw_it = self.check_expr_expect(&args[0], None);
                        let (it_expr, elem_ty) = self.coerce_into_iter(raw_it, args[0].span());
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: elem_ty.clone(),
                            tr: BuiltinTrait::Debug,
                            span,
                        });
                        let recv_wrapped = self.adapt_receiver(cur_recv.clone(), ReceiverKind::RefMut);
                        return Some(InferredExpr {
                            kind: InferredExprKind::CallMethod {
                                receiver: Box::new(recv_wrapped),
                                receiver_kind: MethodReceiverKind::RefMut,
                                target: InferredMethodTarget::Builtin {
                                    owner: owner.to_string(),
                                    method: "entries".to_string(),
                                    type_args: vec![elem_ty],
                                },
                                args: vec![it_expr],
                            },
                            ty: ref_mut_self,
                            span,
                        });
                    }
                    "finish" => {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            owner,
                            "finish",
                            ReceiverKind::RefMut,
                            &[],
                            fmt_res,
                            targs,
                            args,
                            span,
                        ));
                    }
                    _ => return None,
                }
            }
            InferTy::FmtDebugMap => {
                let fmt_res = InferTy::Result {
                    ok: Box::new(InferTy::Unit),
                    err: Box::new(InferTy::FmtError),
                };
                let ref_mut_self = InferTy::Ref {
                    is_mut: true,
                    inner: Box::new(InferTy::FmtDebugMap),
                };
                match method {
                    "entry" => {
                        let kt = self.tcx.fresh_var();
                        let vt = self.tcx.fresh_var();
                        self.obligations.push(Obligation::BuiltinTrait { ty: kt.clone(), tr: BuiltinTrait::Debug, span });
                        self.obligations.push(Obligation::BuiltinTrait { ty: vt.clone(), tr: BuiltinTrait::Debug, span });
                        let ref_kt = InferTy::Ref { is_mut: false, inner: Box::new(kt.clone()) };
                        let ref_vt = InferTy::Ref { is_mut: false, inner: Box::new(vt.clone()) };
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugMap",
                            "entry",
                            ReceiverKind::RefMut,
                            &[ref_kt, ref_vt],
                            ref_mut_self,
                            &[kt, vt],
                            args,
                            span,
                        ));
                    }
                    "key" | "value" => {
                        let t = self.tcx.fresh_var();
                        self.obligations.push(Obligation::BuiltinTrait { ty: t.clone(), tr: BuiltinTrait::Debug, span });
                        let ref_t = InferTy::Ref { is_mut: false, inner: Box::new(t.clone()) };
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugMap",
                            method,
                            ReceiverKind::RefMut,
                            &[ref_t],
                            ref_mut_self,
                            &[t],
                            args,
                            span,
                        ));
                    }
                    "entries" if args.len() == 1 => {
                        let raw_it = self.check_expr_expect(&args[0], None);
                        let (it_expr, elem_ty) = self.coerce_into_iter(raw_it, args[0].span());
                        let kt = self.tcx.fresh_var();
                        let vt = self.tcx.fresh_var();
                        let pair = InferTy::Tuple(vec![kt.clone(), vt.clone()]);
                        self.unify(&elem_ty, &pair, args[0].span());
                        self.obligations.push(Obligation::BuiltinTrait { ty: kt.clone(), tr: BuiltinTrait::Debug, span });
                        self.obligations.push(Obligation::BuiltinTrait { ty: vt.clone(), tr: BuiltinTrait::Debug, span });
                        let recv_wrapped = self.adapt_receiver(cur_recv.clone(), ReceiverKind::RefMut);
                        return Some(InferredExpr {
                            kind: InferredExprKind::CallMethod {
                                receiver: Box::new(recv_wrapped),
                                receiver_kind: MethodReceiverKind::RefMut,
                                target: InferredMethodTarget::Builtin {
                                    owner: "DebugMap".to_string(),
                                    method: "entries".to_string(),
                                    type_args: vec![kt, vt],
                                },
                                args: vec![it_expr],
                            },
                            ty: ref_mut_self,
                            span,
                        });
                    }
                    "finish" => {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "DebugMap",
                            "finish",
                            ReceiverKind::RefMut,
                            &[],
                            fmt_res,
                            targs,
                            args,
                            span,
                        ));
                    }
                    _ => return None,
                }
            }
            InferTy::DynError | InferTy::FmtError | InferTy::TineError if method == "source" => {
                return Some(self.build_builtin_method(
                    cur_recv,
                    "Error",
                    "source",
                    ReceiverKind::Ref,
                    &[],
                    InferTy::Option(Box::new(InferTy::Ref {
                        is_mut: false,
                        inner: Box::new(InferTy::DynError),
                    })),
                    targs,
                    args,
                    span,
                ));
            }
            InferTy::Rc(inner) if method == "clone" => {
                let inner = inner.as_ref().clone();
                return Some(self.build_builtin_method(
                    cur_recv,
                    "Rc",
                    "clone",
                    ReceiverKind::Ref,
                    &[],
                    cur_ty.clone(),
                    &[inner],
                    args,
                    span,
                ));
            }
            InferTy::Weak(inner) => {
                let inner = inner.as_ref().clone();
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "upgrade" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Option(Box::new(InferTy::Rc(Box::new(inner.clone())))),
                    ),
                    "strong_count" | "weak_count" => (ReceiverKind::Ref, vec![], InferTy::Usize),
                    "clone" => (ReceiverKind::Ref, vec![], cur_ty.clone()),
                    _ => return None,
                };
                return Some(self.build_builtin_method(
                    cur_recv,
                    "Weak",
                    method,
                    recv_k,
                    &params,
                    ret,
                    &[inner],
                    args,
                    span,
                ));
            }
            InferTy::RefCell(inner) => {
                let inner = inner.as_ref().clone();
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "borrow" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::RefGuard {
                            mut_borrow: false,
                            inner: Box::new(inner.clone()),
                        },
                    ),
                    "borrow_mut" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::RefGuard {
                            mut_borrow: true,
                            inner: Box::new(inner.clone()),
                        },
                    ),
                    "try_borrow" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Result {
                            ok: Box::new(InferTy::RefGuard {
                                mut_borrow: false,
                                inner: Box::new(inner.clone()),
                            }),
                            err: Box::new(InferTy::BorrowError),
                        },
                    ),
                    "try_borrow_mut" => (
                        ReceiverKind::Ref,
                        vec![],
                        InferTy::Result {
                            ok: Box::new(InferTy::RefGuard {
                                mut_borrow: true,
                                inner: Box::new(inner.clone()),
                            }),
                            err: Box::new(InferTy::BorrowMutError),
                        },
                    ),
                    "replace" => (ReceiverKind::Ref, vec![inner.clone()], inner.clone()),
                    "take" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: inner.clone(),
                            tr: BuiltinTrait::Default,
                            span,
                        });
                        (ReceiverKind::Ref, vec![], inner.clone())
                    }
                    "into_inner" => (ReceiverKind::Value, vec![], inner.clone()),
                    "get_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(inner.clone()),
                        },
                    ),
                    "clone" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: inner.clone(),
                            tr: BuiltinTrait::Clone,
                            span,
                        });
                        (ReceiverKind::Ref, vec![], cur_ty.clone())
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(
                    cur_recv,
                    "RefCell",
                    method,
                    recv_k,
                    &params,
                    ret,
                    &[inner],
                    args,
                    span,
                ));
            }
            InferTy::Cell(inner) => {
                let inner = inner.as_ref().clone();
                let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
                    "get" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: inner.clone(),
                            tr: BuiltinTrait::Copy,
                            span,
                        });
                        (ReceiverKind::Ref, vec![], inner.clone())
                    }
                    "set" => (ReceiverKind::Ref, vec![inner.clone()], InferTy::Unit),
                    "replace" => (ReceiverKind::Ref, vec![inner.clone()], inner.clone()),
                    "take" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: inner.clone(),
                            tr: BuiltinTrait::Default,
                            span,
                        });
                        (ReceiverKind::Ref, vec![], inner.clone())
                    }
                    "into_inner" => (ReceiverKind::Value, vec![], inner.clone()),
                    "get_mut" => (
                        ReceiverKind::RefMut,
                        vec![],
                        InferTy::Ref {
                            is_mut: true,
                            inner: Box::new(inner.clone()),
                        },
                    ),
                    "clone" => {
                        self.obligations.push(Obligation::BuiltinTrait {
                            ty: inner.clone(),
                            tr: BuiltinTrait::Copy,
                            span,
                        });
                        (ReceiverKind::Ref, vec![], cur_ty.clone())
                    }
                    _ => return None,
                };
                return Some(self.build_builtin_method(
                    cur_recv,
                    "Cell",
                    method,
                    recv_k,
                    &params,
                    ret,
                    &[inner],
                    args,
                    span,
                ));
            }
            InferTy::BorrowError | InferTy::BorrowMutError => {
                match method {
                    "source" => {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "Error",
                            "source",
                            ReceiverKind::Ref,
                            &[],
                            InferTy::Option(Box::new(InferTy::Ref {
                                is_mut: false,
                                inner: Box::new(InferTy::DynError),
                            })),
                            targs,
                            args,
                            span,
                        ));
                    }
                    "clone" => {
                        return Some(self.build_builtin_method(
                            cur_recv,
                            "BorrowError",
                            "clone",
                            ReceiverKind::Ref,
                            &[],
                            cur_ty.clone(),
                            targs,
                            args,
                            span,
                        ));
                    }
                    _ => return None,
                }
            }
            _ => {}
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn try_iterator_method(
        &mut self,
        cur_recv: &InferredExpr,
        item: &InferTy,
        double_ended: bool,
        is_peekable: bool,
        method: &str,
        targs: &[InferTy],
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> Option<InferredExpr> {
        let item = item.clone();
        let ref_item = InferTy::Ref {
            is_mut: false,
            inner: Box::new(item.clone()),
        };
        let (recv_k, params, ret): (ReceiverKind, Vec<InferTy>, InferTy) = match method {
            "next" => (ReceiverKind::RefMut, vec![], InferTy::Option(Box::new(item))),
            "peek" if is_peekable => (ReceiverKind::RefMut, vec![], InferTy::Option(Box::new(ref_item))),
            "map" => {
                let b = self.tcx.fresh_var();
                (
                    ReceiverKind::Value,
                    vec![InferTy::ImplFn {
                        kind: ClosureKind::FnMut,
                        params: vec![item],
                        ret: Box::new(b.clone()),
                    }],
                    InferTy::Iterator {
                        item: Box::new(b),
                        kind: IterKind::Map,
                        double_ended,
                    },
                )
            }
            "filter" => (
                ReceiverKind::Value,
                vec![InferTy::ImplFn {
                    kind: ClosureKind::FnMut,
                    params: vec![ref_item],
                    ret: Box::new(InferTy::Bool),
                }],
                InferTy::Iterator {
                    item: Box::new(item),
                    kind: IterKind::Filter,
                    double_ended,
                },
            ),
            "filter_map" => {
                let b = self.tcx.fresh_var();
                (
                    ReceiverKind::Value,
                    vec![InferTy::ImplFn {
                        kind: ClosureKind::FnMut,
                        params: vec![item],
                        ret: Box::new(InferTy::Option(Box::new(b.clone()))),
                    }],
                    InferTy::Iterator {
                        item: Box::new(b),
                        kind: IterKind::FilterMap,
                        double_ended,
                    },
                )
            }
            "flat_map" => {
                let b = self.tcx.fresh_var();
                let inner_it = self.tcx.fresh_var();
                let _ = &b;
                (
                    ReceiverKind::Value,
                    vec![InferTy::ImplFn {
                        kind: ClosureKind::FnMut,
                        params: vec![item],
                        ret: Box::new(inner_it.clone()),
                    }],
                    {
                        // Determine item from inner_it after checking arg; we resolve below via special case!
                        InferTy::Iterator {
                            item: Box::new(b),
                            kind: IterKind::FlatMap,
                            double_ended: false,
                        }
                    },
                )
            }
            "flatten" => {
                let inner_elem = self.iterator_elem_ty(&item, span);
                (
                    ReceiverKind::Value,
                    vec![],
                    InferTy::Iterator {
                        item: Box::new(inner_elem),
                        kind: IterKind::Flatten,
                        double_ended: false,
                    },
                )
            }
            "enumerate" => (
                ReceiverKind::Value,
                vec![],
                InferTy::Iterator {
                    item: Box::new(InferTy::Tuple(vec![InferTy::Usize, item])),
                    kind: IterKind::Enumerate,
                    double_ended: false,
                },
            ),
            "zip" => {
                let b = if let Some(a0) = args.first() {
                    let raw_a0 = self.check_expr_expect(a0, None);
                    let (a0_out, elem) = self.coerce_into_iter(raw_a0, a0.span());
                    return Some(InferredExpr {
                        kind: InferredExprKind::CallMethod {
                            receiver: Box::new(cur_recv.clone()),
                            receiver_kind: MethodReceiverKind::Value,
                            target: InferredMethodTarget::Builtin {
                                owner: "Iterator".to_string(),
                                method: "zip".to_string(),
                                type_args: targs.to_vec(),
                            },
                            args: vec![a0_out],
                        },
                        ty: InferTy::Iterator {
                            item: Box::new(InferTy::Tuple(vec![item, elem])),
                            kind: IterKind::Zip,
                            double_ended: false,
                        },
                        span,
                    });
                } else {
                    self.tcx.fresh_var()
                };
                (
                    ReceiverKind::Value,
                    vec![b.clone()],
                    InferTy::Iterator {
                        item: Box::new(InferTy::Tuple(vec![item, b])),
                        kind: IterKind::Zip,
                        double_ended: false,
                    },
                )
            }
            "chain" => {
                if let Some(a0) = args.first() {
                    let raw_a0 = self.check_expr_expect(a0, None);
                    let (a0_out, elem) = self.coerce_into_iter(raw_a0, a0.span());
                    self.unify(&item, &elem, a0.span());
                    return Some(InferredExpr {
                        kind: InferredExprKind::CallMethod {
                            receiver: Box::new(cur_recv.clone()),
                            receiver_kind: MethodReceiverKind::Value,
                            target: InferredMethodTarget::Builtin {
                                owner: "Iterator".to_string(),
                                method: "chain".to_string(),
                                type_args: targs.to_vec(),
                            },
                            args: vec![a0_out],
                        },
                        ty: InferTy::Iterator {
                            item: Box::new(item),
                            kind: IterKind::Chain,
                            double_ended,
                        },
                        span,
                    });
                }
                (
                    ReceiverKind::Value,
                    vec![],
                    InferTy::Iterator {
                        item: Box::new(item),
                        kind: IterKind::Chain,
                        double_ended,
                    },
                )
            }
            "take" => (
                ReceiverKind::Value,
                vec![InferTy::Usize],
                InferTy::Iterator {
                    item: Box::new(item),
                    kind: IterKind::Take,
                    double_ended: false,
                },
            ),
            "skip" => (
                ReceiverKind::Value,
                vec![InferTy::Usize],
                InferTy::Iterator {
                    item: Box::new(item),
                    kind: IterKind::Skip,
                    double_ended: false,
                },
            ),
            "rev" => {
                if !double_ended {
                    self.emit(
                        "T0105",
                        "`.rev()` requires a `DoubleEndedIterator` (not supported after `take`, `skip`, `flat_map`, `split`, etc.)",
                        span,
                    );
                }
                (
                    ReceiverKind::Value,
                    vec![],
                    InferTy::Iterator {
                        item: Box::new(item),
                        kind: IterKind::Rev,
                        double_ended: true,
                    },
                )
            }
            "peekable" => (
                ReceiverKind::Value,
                vec![],
                InferTy::Iterator {
                    item: Box::new(item),
                    kind: IterKind::Peekable,
                    double_ended: false,
                },
            ),
            "copied" => {
                let inner_t = match self.tcx.resolve_shallow(&item) {
                    InferTy::Ref { inner, .. } => *inner,
                    _ => self.tcx.fresh_var(),
                };
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: inner_t.clone(),
                    tr: BuiltinTrait::Copy,
                    span,
                });
                (
                    ReceiverKind::Value,
                    vec![],
                    InferTy::Iterator {
                        item: Box::new(inner_t),
                        kind: IterKind::Copied,
                        double_ended,
                    },
                )
            }
            "cloned" => {
                let inner_t = match self.tcx.resolve_shallow(&item) {
                    InferTy::Ref { inner, .. } => *inner,
                    _ => self.tcx.fresh_var(),
                };
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: inner_t.clone(),
                    tr: BuiltinTrait::Clone,
                    span,
                });
                (
                    ReceiverKind::Value,
                    vec![],
                    InferTy::Iterator {
                        item: Box::new(inner_t),
                        kind: IterKind::Cloned,
                        double_ended,
                    },
                )
            }
            "inspect" => (
                ReceiverKind::Value,
                vec![InferTy::ImplFn {
                    kind: ClosureKind::FnMut,
                    params: vec![ref_item],
                    ret: Box::new(InferTy::Unit),
                }],
                InferTy::Iterator {
                    item: Box::new(item),
                    kind: IterKind::Inspect,
                    double_ended,
                },
            ),
            "fold" => {
                let acc = self.tcx.fresh_var();
                (
                    ReceiverKind::Value,
                    vec![
                        acc.clone(),
                        InferTy::ImplFn {
                            kind: ClosureKind::FnMut,
                            params: vec![acc.clone(), item],
                            ret: Box::new(acc.clone()),
                        },
                    ],
                    acc,
                )
            }
            "sum" => {
                let target = targs
                    .first()
                    .cloned()
                    .or_else(|| expected.cloned())
                    .unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::Sum {
                    item_ty: item,
                    target_ty: target.clone(),
                    span,
                });
                (ReceiverKind::Value, vec![], target)
            }
            "count" => (ReceiverKind::Value, vec![], InferTy::Usize),
            "min" | "max" => {
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: item.clone(),
                    tr: BuiltinTrait::Ord,
                    span,
                });
                (ReceiverKind::Value, vec![], InferTy::Option(Box::new(item)))
            }
            "min_by_key" | "max_by_key" => {
                let k = self.tcx.fresh_var();
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: k.clone(),
                    tr: BuiltinTrait::Ord,
                    span,
                });
                (
                    ReceiverKind::Value,
                    vec![InferTy::ImplFn {
                        kind: ClosureKind::FnMut,
                        params: vec![ref_item],
                        ret: Box::new(k),
                    }],
                    InferTy::Option(Box::new(item)),
                )
            }
            "any" | "all" => (
                ReceiverKind::RefMut,
                vec![InferTy::ImplFn {
                    kind: ClosureKind::FnMut,
                    params: vec![item],
                    ret: Box::new(InferTy::Bool),
                }],
                InferTy::Bool,
            ),
            "find" => (
                ReceiverKind::RefMut,
                vec![InferTy::ImplFn {
                    kind: ClosureKind::FnMut,
                    params: vec![ref_item],
                    ret: Box::new(InferTy::Bool),
                }],
                InferTy::Option(Box::new(item)),
            ),
            "position" => (
                ReceiverKind::RefMut,
                vec![InferTy::ImplFn {
                    kind: ClosureKind::FnMut,
                    params: vec![item],
                    ret: Box::new(InferTy::Bool),
                }],
                InferTy::Option(Box::new(InferTy::Usize)),
            ),
            "for_each" => (
                ReceiverKind::Value,
                vec![InferTy::ImplFn {
                    kind: ClosureKind::FnMut,
                    params: vec![item],
                    ret: Box::new(InferTy::Unit),
                }],
                InferTy::Unit,
            ),
            "last" => (ReceiverKind::Value, vec![], InferTy::Option(Box::new(item))),
            "nth" => (ReceiverKind::RefMut, vec![InferTy::Usize], InferTy::Option(Box::new(item))),
            "collect" => {
                let target = targs
                    .first()
                    .cloned()
                    .or_else(|| expected.cloned())
                    .unwrap_or_else(|| self.tcx.fresh_var());
                self.obligations.push(Obligation::Collect {
                    item_ty: item,
                    target_ty: target.clone(),
                    span,
                });
                (ReceiverKind::Value, vec![], target)
            }
            _ => return None,
        };

        if method == "flat_map" && args.len() == 1 {
            // Check closure/fn argument first and link output element type of `flat_map`
            let raw_a0 = self.check_expr_expect(&args[0], Some(&params[0]));
            let a0_out = self.coerce_expr(raw_a0, &params[0]);
            let inner_ret = match self.tcx.resolve_shallow(&a0_out.ty) {
                InferTy::Closure { ret, .. }
                | InferTy::FnPtr { ret, .. }
                | InferTy::FnDef { ret, .. }
                | InferTy::BuiltinFnDef { ret, .. } => *ret,
                _ => self.tcx.fresh_var(),
            };
            let elem = self.iterator_elem_ty(&inner_ret, args[0].span());
            return Some(InferredExpr {
                kind: InferredExprKind::CallMethod {
                    receiver: Box::new(cur_recv.clone()),
                    receiver_kind: MethodReceiverKind::Value,
                    target: InferredMethodTarget::Builtin {
                        owner: "Iterator".to_string(),
                        method: "flat_map".to_string(),
                        type_args: targs.to_vec(),
                    },
                    args: vec![a0_out],
                },
                ty: InferTy::Iterator {
                    item: Box::new(elem),
                    kind: IterKind::FlatMap,
                    double_ended: false,
                },
                span,
            });
        }

        Some(self.build_builtin_method(
            cur_recv,
            "Iterator",
            method,
            recv_k,
            &params,
            ret,
            targs,
            args,
            span,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_builtin_method(
        &mut self,
        cur_recv: &InferredExpr,
        owner: &str,
        method: &str,
        recv_k: ReceiverKind,
        params: &[InferTy],
        ret: InferTy,
        targs: &[InferTy],
        args: &[Expr],
        span: Span,
    ) -> InferredExpr {
        let recv_wrapped = self.adapt_receiver(cur_recv.clone(), recv_k);
        let sig = self.format_call_signature(&format!("{owner}::{method}"), None, params, &ret, false);
        let args_out = self.check_call_args_with_sig(params, args, Some(&sig), span);
        InferredExpr {
            kind: InferredExprKind::CallMethod {
                receiver: Box::new(recv_wrapped),
                receiver_kind: to_method_recv_kind(recv_k),
                target: InferredMethodTarget::Builtin {
                    owner: owner.to_string(),
                    method: method.to_string(),
                    type_args: targs.to_vec(),
                },
                args: args_out,
            },
            ty: ret,
            span,
        }
    }

    fn str_pattern_arg_ty(&mut self, args: &[Expr]) -> InferTy {
        if let Some(a0) = args.first()
            && matches!(a0.peel_parens(), Expr::Lit(Lit::Char { .. }))
        {
            return InferTy::Char;
        }
        InferTy::Ref {
            is_mut: false,
            inner: Box::new(InferTy::Str),
        }
    }

    fn map_lookup_param_ty(&mut self, map_key: &InferTy, span: Span) -> InferTy {
        let mk = self.tcx.resolve_shallow(map_key);
        if mk == InferTy::String || matches!(mk, InferTy::TyVar(_)) {
            let q = self.tcx.fresh_var();
            self.obligations.push(Obligation::MapKeyLookup {
                map_key: mk,
                lookup_ty: q.clone(),
                span,
            });
            q
        } else if self.infer_ty_contains_ref(&mk) {
            InferTy::Error
        } else {
            InferTy::Ref {
                is_mut: false,
                inner: Box::new(mk),
            }
        }
    }

    fn iterator_elem_ty(&mut self, ty: &InferTy, span: Span) -> InferTy {
        let t = self.tcx.resolve_shallow(ty);
        if let Some((item, _)) = self.find_user_iter_info(&t) {
            return item;
        }
        if let Some((_, _, item, _)) = self.find_user_into_iter_info(&t) {
            return item;
        }
        if let InferTy::GenericParam { index, .. } = &t {
            for b in &self.generic_params[*index].bounds {
                if matches!(
                    b.trait_target,
                    ResolvedTraitTarget::Builtin(BuiltinTrait::Iterator | BuiltinTrait::IntoIterator)
                ) && let Some(item) = &b.assoc_item
                {
                    return item.clone();
                }
            }
        }
        match t {
            InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } => *item,
            InferTy::Vec(e) | InferTy::BTreeSet(e) | InferTy::HashSet(e) | InferTy::Option(e) => *e,
            InferTy::Array { elem, .. } => *elem,
            InferTy::Box(inner) => match self.tcx.resolve_shallow(&inner) {
                InferTy::Array { elem, .. } => *elem,
                other => {
                    self.emit(
                        "T0105",
                        format!(
                            "`Box<{}>` is not an iterator",
                            format_infer_ty(&other)
                        ),
                        span,
                    );
                    InferTy::Error
                }
            },
            InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => {
                InferTy::Tuple(vec![*key, *val])
            }
            InferTy::Range(e) | InferTy::RangeInclusive(e) => *e,
            InferTy::Ref { is_mut, inner } => {
                let inner_s = self.tcx.resolve_shallow(&inner);
                match inner_s {
                    InferTy::Vec(e) | InferTy::Slice(e) | InferTy::Array { elem: e, .. } => {
                        InferTy::Ref {
                            is_mut,
                            inner: e,
                        }
                    }
                    InferTy::Box(boxed) => match self.tcx.resolve_shallow(&boxed) {
                        InferTy::Array { elem: e, .. } => InferTy::Ref {
                            is_mut,
                            inner: e,
                        },
                        _ => self.tcx.fresh_var(),
                    },
                    InferTy::BTreeSet(e) | InferTy::HashSet(e) if !is_mut => InferTy::Ref {
                        is_mut: false,
                        inner: e,
                    },
                    InferTy::Option(e) => InferTy::Ref {
                        is_mut,
                        inner: e,
                    },
                    InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => {
                        InferTy::Tuple(vec![
                            InferTy::Ref {
                                is_mut: false,
                                inner: key,
                            },
                            InferTy::Ref { is_mut, inner: val },
                        ])
                    }
                    InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } if is_mut => *item,
                    InferTy::Range(e) | InferTy::RangeInclusive(e) if is_mut => *e,
                    InferTy::Iterator { .. }
                    | InferTy::ImplIter { .. }
                    | InferTy::Range(_)
                    | InferTy::RangeInclusive(_) => {
                        let ref_ty = InferTy::Ref {
                            is_mut,
                            inner: Box::new(inner_s),
                        };
                        self.emit(
                            "T0105",
                            format!("`{}` is not an iterator", format_infer_ty(&ref_ty)),
                            span,
                        );
                        InferTy::Error
                    }
                    _ => self.tcx.fresh_var(),
                }
            }
            InferTy::Error => InferTy::Error,
            other => {
                self.emit(
                    "T0105",
                    format!("`{}` is not an iterator", format_infer_ty(&other)),
                    span,
                );
                InferTy::Error
            }
        }
    }

    fn check_call_join(
        &mut self,
        path: String,
        args: &[Expr],
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        let is_any = path == "tine_std::cx::join_any";
        if args.len() != 1 {
            let short = path.rsplit("::").next().unwrap_or(&path);
            let sig = if is_any {
                format!("{short}(items: Vec<T>) -> Result<(usize, T::Output, Vec<T::Remaining>)>")
            } else {
                format!("{short}(items: Vec<T>) -> Vec<T::Output>")
            };
            self.emit(
                "T0105",
                format!("expected 1 argument, found {}: {sig}", args.len()),
                span,
            );
            return InferredExpr {
                kind: InferredExprKind::CallBuiltin {
                    path,
                    args: Vec::new(),
                    type_args: Vec::new(),
                },
                ty: InferTy::Error,
                span,
            };
        }
        let elem_var = self.tcx.fresh_var();
        let expected_vec = InferTy::Vec(Box::new(elem_var.clone()));
        let arg0 = self.check_expr_expect(&args[0], Some(&expected_vec));
        let arg0 = self.coerce_expr(arg0, &expected_vec);

        let mut resolved_elem = self.tcx.resolve_shallow(&elem_var);
        if matches!(resolved_elem, InferTy::TyVar(_)) {
            let mut hint_elem = None;
            if let Some(exp) = expected
                && let InferTy::Future(exp_out) = self.tcx.resolve_shallow(exp)
                && !is_any
                && let InferTy::Vec(out_elem) = self.tcx.resolve_shallow(&exp_out)
            {
                let out_elem_res = self.tcx.resolve_deep(&out_elem);
                let agent_res = InferTy::Result {
                    ok: Box::new(InferTy::Cap(CapTyKind::Report)),
                    err: Box::new(InferTy::TineError),
                };
                if !matches!(out_elem_res, InferTy::TyVar(_)) && out_elem_res != agent_res {
                    hint_elem = Some(InferTy::Future(Box::new(out_elem_res)));
                }
            }
            let default_ty = hint_elem.unwrap_or(InferTy::Cap(CapTyKind::AgentHandle));
            let _ = self.tcx.unify(&elem_var, &default_ty);
            resolved_elem = self.tcx.resolve_shallow(&elem_var);
        }

        let ret_inner = match &resolved_elem {
            InferTy::Cap(CapTyKind::AgentHandle) => {
                if is_any {
                    InferTy::Result {
                        ok: Box::new(InferTy::Tuple(vec![
                            InferTy::Usize,
                            InferTy::Cap(CapTyKind::Report),
                            InferTy::Vec(Box::new(InferTy::Cap(CapTyKind::AgentHandle))),
                        ])),
                        err: Box::new(InferTy::TineError),
                    }
                } else {
                    InferTy::Vec(Box::new(InferTy::Result {
                        ok: Box::new(InferTy::Cap(CapTyKind::Report)),
                        err: Box::new(InferTy::TineError),
                    }))
                }
            }
            InferTy::Future(out_ty) => {
                if is_any {
                    InferTy::Result {
                        ok: Box::new(InferTy::Tuple(vec![
                            InferTy::Usize,
                            (**out_ty).clone(),
                            InferTy::Vec(Box::new(InferTy::Future(out_ty.clone()))),
                        ])),
                        err: Box::new(InferTy::TineError),
                    }
                } else {
                    InferTy::Vec(out_ty.clone())
                }
            }
            InferTy::Error => InferTy::Error,
            other => {
                self.emit(
                    "T0105",
                    format!(
                        "`{}` expects `Vec<AgentHandle>` or `Vec<impl Future>`, found `Vec<{}>`",
                        if is_any { "join_any" } else { "join_all" },
                        format_infer_ty(other)
                    ),
                    span,
                );
                InferTy::Error
            }
        };

        let ret = InferTy::Future(Box::new(ret_inner));
        self.unify_call_ret_with_expected(&ret, expected);
        InferredExpr {
            kind: InferredExprKind::CallBuiltin {
                path,
                args: vec![arg0],
                type_args: vec![resolved_elem],
            },
            ty: ret,
            span,
        }
    }

    fn check_async_block(
        &mut self,
        block: &Block,
        expected: Option<&InferTy>,
    ) -> InferredExpr {
        let mut sync_block = block.clone();
        sync_block.is_async = false;
        sync_block.is_move = false;
        let span = block.span;
        let body = Expr::Block(sync_block);
        let exp_ret = match expected.map(|e| self.tcx.resolve_shallow(e)) {
            Some(InferTy::Future(inner)) => Some(*inner),
            _ => None,
        };
        let (cid, c_ret_ty, _param_tys, _kind, _has_captures) = self.check_closure_common(
            block.is_move,
            true,
            &[],
            exp_ret,
            &body,
            span,
        );
        InferredExpr {
            kind: InferredExprKind::AsyncBlock(cid),
            ty: InferTy::Future(Box::new(c_ret_ty)),
            span,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_closure(
        &mut self,
        is_move: bool,
        is_async: bool,
        params: &[ast::ClosureParam],
        ret_ty: Option<&ast::Ty>,
        body: &Expr,
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        let (exp_params, exp_ret_outer) = match expected.map(|e| self.tcx.resolve_shallow(e)) {
            Some(InferTy::FnPtr { params: ps, ret })
            | Some(InferTy::Closure { params: ps, ret, .. })
            | Some(InferTy::DynFn { params: ps, ret, .. })
            | Some(InferTy::ImplFn { params: ps, ret, .. }) => (Some(ps), Some(*ret)),
            _ => (None, None),
        };

        if let Some(ep) = &exp_params
            && ep.len() != params.len()
        {
            self.emit(
                "T0105",
                format!(
                    "closure takes {} parameter(s), expected {}",
                    params.len(),
                    ep.len()
                ),
                span,
            );
        }

        let explicit_ret = ret_ty.map(|rt| self.resolve_ty_infer(rt));
        let exp_body_ret = if is_async {
            match exp_ret_outer.map(|r| self.tcx.resolve_shallow(&r)) {
                Some(InferTy::Future(inner)) => Some(*inner),
                Some(other @ InferTy::TyVar(_)) => {
                    let inner = explicit_ret.clone().unwrap_or_else(|| self.tcx.fresh_var());
                    let _ = self.tcx.unify(&other, &InferTy::Future(Box::new(inner.clone())));
                    Some(inner)
                }
                _ => explicit_ret,
            }
        } else {
            explicit_ret.or(exp_ret_outer)
        };

        let saved_param_tys = exp_params;
        let param_inputs: Vec<(Option<&ast::Ty>, &ast::Pat, Span, Option<InferTy>)> = params
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let ep = saved_param_tys.as_ref().and_then(|v| v.get(i)).cloned();
                (p.ty.as_ref(), &p.pat, p.span, ep)
            })
            .collect();

        let (cid, c_ret_ty, param_tys, kind, has_captures) = self.check_closure_common(
            is_move,
            is_async,
            &param_inputs,
            exp_body_ret,
            body,
            span,
        );

        let ret_out = if is_async {
            InferTy::Future(Box::new(c_ret_ty))
        } else {
            c_ret_ty
        };

        InferredExpr {
            kind: InferredExprKind::Closure(cid),
            ty: InferTy::Closure {
                id: cid,
                params: param_tys,
                ret: Box::new(ret_out),
                kind,
                has_captures,
            },
            span,
        }
    }

    fn check_closure_common(
        &mut self,
        is_move: bool,
        is_async: bool,
        params: &[(Option<&ast::Ty>, &ast::Pat, Span, Option<InferTy>)],
        exp_ret: Option<InferTy>,
        body: &Expr,
        span: Span,
    ) -> (RawClosureId, InferTy, Vec<InferTy>, ClosureKind, bool) {
        let cid = RawClosureId(self.closures.len());
        self.closures.push(InferredClosure {
            id: cid,
            owner_fn: self.fn_id,
            kind: ClosureKind::Fn,
            is_move,
            is_async,
            captures: Vec::new(),
            params: Vec::new(),
            ret_ty: InferTy::Unit,
            locals: Vec::new(),
            body: InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                ty: InferTy::Unit,
                span,
            },
            span,
        });
        let saved_ret_ty = self.ret_ty.clone();
        let saved_break = std::mem::take(&mut self.break_stack);

        self.closure_stack.push(ClosureScopeState {
            owner_fn: self.fn_id,
            locals: Vec::new(),
            next_var_id: 0,
            captures: Vec::new(),
            capture_map: BTreeMap::new(),
            is_move,
            kind: ClosureKind::Fn,
        });
        self.push_scope();

        let mut param_tys = Vec::with_capacity(params.len());
        let mut params_out = Vec::with_capacity(params.len());
        for (i, (ty_opt, pat, pspan, exp_p)) in params.iter().enumerate() {
            let pty = if let Some(ty_ast) = ty_opt {
                let resolved = self.resolve_ty_infer(ty_ast);
                if let Some(ep) = exp_p {
                    self.unify(&resolved, ep, *pspan);
                }
                resolved
            } else if let Some(ep) = exp_p {
                ep.clone()
            } else {
                self.tcx.fresh_var()
            };
            let pat_out = self.bind_pat(pat, &pty, false, None, true);
            let var_id = first_pat_var(&pat_out).unwrap_or_else(|| self.alloc_var(format!("_p{i}"), pty.clone(), false, *pspan));
            param_tys.push(pty.clone());
            params_out.push((var_id, format!("_p{i}"), pty, false, pat_out, *pspan));
        }

        let c_ret_ty = exp_ret.unwrap_or_else(|| self.tcx.fresh_var());
        self.ret_ty = c_ret_ty.clone();

        let body_out = self.check_expr_expect(body, Some(&c_ret_ty));
        let body_coerced = self.coerce_expr(body_out, &c_ret_ty);

        self.pop_scope();
        let mut cs = self.closure_stack.pop().unwrap();
        self.ret_ty = saved_ret_ty;
        self.break_stack = saved_break;

        for cap in &mut cs.captures {
            let resolved_cap_ty = self.tcx.resolve_deep(&cap.ty);
            if !self.is_infer_ty_copy_prelim(&resolved_cap_ty)
                && self.inferred_expr_consumes_var(&body_coerced, cap.inner_var, true)
            {
                cap.is_by_value = true;
                cap.is_mut_borrow = false;
                cs.kind = ClosureKind::FnOnce;
            }
        }

        let kind = cs.kind;
        let has_captures = !cs.captures.is_empty();
        let cl = InferredClosure {
            id: cid,
            owner_fn: cs.owner_fn,
            kind,
            is_move: cs.is_move,
            is_async,
            captures: cs.captures,
            params: params_out,
            ret_ty: c_ret_ty.clone(),
            locals: cs.locals,
            body: body_coerced,
            span,
        };
        self.closures[cid.0] = cl;
        (cid, c_ret_ty, param_tys, kind, has_captures)
    }

    fn check_cond_expr(&mut self, expr: &Expr) -> InferredExpr {
        match expr {
            Expr::Let {
                pat,
                expr: scrut,
                span,
            } => {
                let scrut_out = self.check_expr_expect(scrut, None);
                let pat_out = self.bind_pat(pat, &scrut_out.ty, false, None, false);
                InferredExpr {
                    kind: InferredExprKind::Let {
                        pat: pat_out,
                        scrutinee: Box::new(scrut_out),
                    },
                    ty: InferTy::Bool,
                    span: *span,
                }
            }
            Expr::Binary {
                op: BinOp::And,
                lhs,
                rhs,
                span,
            } => {
                let l_out = self.check_cond_expr(lhs);
                let r_out = self.check_cond_expr(rhs);
                InferredExpr {
                    kind: InferredExprKind::Binary {
                        op: BinOp::And,
                        lhs: Box::new(l_out),
                        rhs: Box::new(r_out),
                    },
                    ty: InferTy::Bool,
                    span: *span,
                }
            }
            _ => {
                let out = self.check_expr_expect(expr, Some(&InferTy::Bool));
                self.unify(&out.ty, &InferTy::Bool, expr.span());
                out
            }
        }
    }

    fn check_if(
        &mut self,
        cond: &Expr,
        then_branch: &Block,
        else_branch: Option<&Expr>,
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        if let Expr::Let { pat, expr: scrut, .. } = cond.peel_parens() {
            let scrut_out = self.check_expr_expect(scrut, None);
            self.push_scope();
            let pat_out = self.bind_pat(pat, &scrut_out.ty, false, None, false);
            let mut then_out = self.check_block(then_branch, expected);
            self.pop_scope();
            let (else_out, res_ty) = if let Some(eb) = else_branch {
                let e = self.check_expr_expect(eb, expected);
                let (e_out, res_ty) =
                    self.coerce_or_unify_if_branches(&mut then_out, e, expected, span);
                (Some(Box::new(e_out)), res_ty)
            } else {
                self.coerce_or_unify(&then_out.ty, &InferTy::Unit, then_branch.span);
                (None, InferTy::Unit)
            };
            return InferredExpr {
                kind: InferredExprKind::IfLet {
                    pat: pat_out,
                    scrutinee: Box::new(scrut_out),
                    then_branch: then_out,
                    else_branch: else_out,
                },
                ty: res_ty,
                span,
            };
        }

        self.push_scope();
        let cond_out = self.check_cond_expr(cond);
        let mut then_out = self.check_block(then_branch, expected);
        self.pop_scope();
        let (else_out, res_ty) = if let Some(eb) = else_branch {
            let e = self.check_expr_expect(eb, expected);
            let (e_out, res_ty) =
                self.coerce_or_unify_if_branches(&mut then_out, e, expected, span);
            (Some(Box::new(e_out)), res_ty)
        } else {
            self.coerce_or_unify(&then_out.ty, &InferTy::Unit, then_branch.span);
            (None, InferTy::Unit)
        };
        InferredExpr {
            kind: InferredExprKind::If {
                cond: Box::new(cond_out),
                then_branch: then_out,
                else_branch: else_out,
            },
            ty: res_ty,
            span,
        }
    }

    fn check_match(
        &mut self,
        scrut: &Expr,
        arms: &[ast::MatchArm],
        expected: Option<&InferTy>,
        span: Span,
    ) -> InferredExpr {
        let scrut_out = self.check_expr_expect(scrut, None);
        if arms.is_empty() {
            return InferredExpr {
                kind: InferredExprKind::Match {
                    scrutinee: Box::new(scrut_out),
                    arms: Vec::new(),
                },
                ty: InferTy::Never,
                span,
            };
        }
        let result_ty = expected.cloned().unwrap_or_else(|| self.tcx.fresh_var());
        let mut arms_out = Vec::with_capacity(arms.len());
        for arm in arms {
            self.push_scope();
            let pat_out = self.bind_pat(&arm.pat, &scrut_out.ty, false, None, false);
            let guard_out = arm.guard.as_ref().map(|g| self.check_cond_expr(g));
            let body_out = self.check_expr_expect(&arm.body, Some(&result_ty));
            let body_coerced = self.coerce_expr(body_out, &result_ty);
            self.pop_scope();
            arms_out.push(InferredMatchArm {
                pat: pat_out,
                guard: guard_out,
                body: body_coerced,
                span: arm.span,
            });
        }
        let all_arms_diverge = !arms_out.is_empty()
            && arms_out
                .iter()
                .all(|a| self.tcx.resolve_shallow(&a.body.ty) == InferTy::Never);
        let final_ty = if all_arms_diverge && matches!(self.tcx.resolve_shallow(&result_ty), InferTy::TyVar(_)) {
            InferTy::Never
        } else {
            result_ty
        };
        InferredExpr {
            kind: InferredExprKind::Match {
                scrutinee: Box::new(scrut_out),
                arms: arms_out,
            },
            ty: final_ty,
            span,
        }
    }

    fn unify_branch_types(&mut self, a: &InferTy, b: &InferTy, span: Span) -> InferTy {
        let as_ = self.tcx.resolve_shallow(a);
        let bs = self.tcx.resolve_shallow(b);
        if as_ == InferTy::Never {
            return bs;
        }
        if bs == InferTy::Never {
            return as_;
        }
        self.unify(&as_, &bs, span);
        self.tcx.resolve_shallow(&as_)
    }

    fn matches_or_can_coerce(&mut self, actual: &InferTy, expected: &InferTy, span: Span) -> bool {
        let a = self.tcx.resolve_shallow(actual);
        let e = self.tcx.resolve_shallow(expected);
        if matches!(a, InferTy::Never | InferTy::Error) || matches!(e, InferTy::Error) {
            return true;
        }
        if matches!(e, InferTy::ImplInto(_)) {
            return false;
        }
        a == e || self.can_coerce_without_wrap(&a, &e, span)
    }

    fn coerce_block_tail(&mut self, block: &mut InferredBlock, target: &InferTy) {
        if let Some(tail) = block.tail_expr.take() {
            let coerced = self.coerce_expr(*tail, target);
            block.ty = coerced.ty.clone();
            block.tail_expr = Some(Box::new(coerced));
        }
    }

    fn coerce_or_unify_if_branches(
        &mut self,
        then_out: &mut InferredBlock,
        else_out: InferredExpr,
        expected: Option<&InferTy>,
        span: Span,
    ) -> (InferredExpr, InferTy) {
        if let Some(exp) = expected {
            let exp_s = self.tcx.resolve_shallow(exp);
            if !matches!(exp_s, InferTy::ImplInto(_))
                && self.matches_or_can_coerce(&then_out.ty, &exp_s, span)
                && self.matches_or_can_coerce(&else_out.ty, &exp_s, span)
            {
                self.coerce_block_tail(then_out, &exp_s);
                let else_coerced = self.coerce_expr(else_out, &exp_s);
                return (else_coerced, exp_s);
            }
        }
        let ts = self.tcx.resolve_shallow(&then_out.ty);
        let es = self.tcx.resolve_shallow(&else_out.ty);
        if !matches!(es, InferTy::ImplInto(_)) && self.can_coerce_without_wrap(&ts, &es, span) {
            self.coerce_block_tail(then_out, &es);
            return (else_out, es);
        }
        if !matches!(ts, InferTy::ImplInto(_)) && self.can_coerce_without_wrap(&es, &ts, span) {
            let else_coerced = self.coerce_expr(else_out, &ts);
            return (else_coerced, ts);
        }
        let unified = self.unify_branch_types(&then_out.ty, &else_out.ty, span);
        (else_out, unified)
    }

    fn unify_call_ret_with_expected(&mut self, ret: &InferTy, expected: Option<&InferTy>) {
        let Some(exp) = expected else {
            return;
        };
        let exp_s = self.tcx.resolve_shallow(exp);
        let ret_s = self.tcx.resolve_shallow(ret);
        if matches!(
            (&ret_s, &exp_s),
            (InferTy::Box(_), InferTy::Box(ei))
                if matches!(
                    self.tcx.resolve_shallow(ei),
                    InferTy::DynTrait { .. } | InferTy::DynFn { .. } | InferTy::DynError
                )
        ) {
            return;
        }
        let _ = self.tcx.unify(ret, exp);
    }

    fn peel_ref_layers(&mut self, ty: &InferTy) -> (usize, InferTy) {
        let mut depth = 0;
        let mut cur = self.tcx.resolve_shallow(ty);
        while let InferTy::Ref { inner, .. } = cur {
            depth += 1;
            cur = self.tcx.resolve_shallow(&inner);
        }
        (depth, cur)
    }

    fn is_string_str_eq_pair(&mut self, lhs: &InferTy, rhs: &InferTy) -> bool {
        let (_, lb) = self.peel_ref_layers(lhs);
        let (_, rb) = self.peel_ref_layers(rhs);
        matches!(
            (&lb, &rb),
            (InferTy::String, InferTy::Str) | (InferTy::Str, InferTy::String)
        )
    }

    fn peel_expr_refs(&mut self, mut expr: InferredExpr) -> InferredExpr {
        let (_, innermost) = self.peel_ref_layers(&expr.ty);
        if !(innermost.is_numeric()
            || matches!(
                innermost,
                InferTy::Bool
                    | InferTy::Char
                    | InferTy::IntVar(_)
                    | InferTy::FloatVar(_)
                    | InferTy::TyVar(_)
                    | InferTy::GenericParam { .. }
            ))
        {
            return expr;
        }
        while let InferTy::Ref { inner, .. } = self.tcx.resolve_shallow(&expr.ty) {
            let inner_ty = (*inner).clone();
            let span = expr.span;
            expr = InferredExpr {
                kind: InferredExprKind::AutoDeref(Box::new(expr)),
                ty: inner_ty,
                span,
            };
        }
        expr
    }

    fn infer_ty_contains_ref(&mut self, ty: &InferTy) -> bool {
        let r = self.tcx.resolve_shallow(ty);
        match r {
            InferTy::Ref { .. } | InferTy::RefGuard { .. } => true,
            InferTy::Slice(inner)
            | InferTy::Array { elem: inner, .. }
            | InferTy::Vec(inner)
            | InferTy::Option(inner)
            | InferTy::Box(inner)
            | InferTy::Rc(inner)
            | InferTy::Weak(inner)
            | InferTy::RefCell(inner)
            | InferTy::Cell(inner)
            | InferTy::BTreeSet(inner)
            | InferTy::HashSet(inner)
            | InferTy::Range(inner)
            | InferTy::RangeInclusive(inner)
            | InferTy::Future(inner) => self.infer_ty_contains_ref(&inner),
            InferTy::Result { ok, err } => {
                self.infer_ty_contains_ref(&ok) || self.infer_ty_contains_ref(&err)
            }
            InferTy::BTreeMap { key, val }
            | InferTy::HashMap { key, val }
            | InferTy::MapEntry { key, val, .. } => {
                self.infer_ty_contains_ref(&key) || self.infer_ty_contains_ref(&val)
            }
            InferTy::Tuple(elems) => elems.iter().any(|e| self.infer_ty_contains_ref(e)),
            InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } => {
                self.infer_ty_contains_ref(&item)
            }
            _ => false,
        }
    }

    fn check_map_set_ty_refs(&mut self, ty: &InferTy, span: Span) -> bool {
        let r = self.tcx.resolve_deep(ty);
        let mut emitted = false;
        match &r {
            InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => {
                if self.infer_ty_contains_ref(key) {
                    self.emit(
                        "T0105",
                        "references cannot be stored as map/set keys or elements in Tine; use owned String keys (.to_string())",
                        span,
                    );
                    emitted = true;
                } else {
                    emitted |= self.check_map_set_ty_refs(key, span);
                }
                emitted |= self.check_map_set_ty_refs(val, span);
            }
            InferTy::BTreeSet(elem) | InferTy::HashSet(elem) => {
                if self.infer_ty_contains_ref(elem) {
                    self.emit(
                        "T0105",
                        "references cannot be stored as map/set keys or elements in Tine; use owned String keys (.to_string())",
                        span,
                    );
                    emitted = true;
                } else {
                    emitted |= self.check_map_set_ty_refs(elem, span);
                }
            }
            InferTy::Slice(inner)
            | InferTy::Array { elem: inner, .. }
            | InferTy::Ref { inner, .. }
            | InferTy::Vec(inner)
            | InferTy::Option(inner)
            | InferTy::Box(inner)
            | InferTy::Rc(inner)
            | InferTy::Weak(inner)
            | InferTy::RefCell(inner)
            | InferTy::Cell(inner)
            | InferTy::RefGuard { inner, .. }
            | InferTy::Future(inner) => {
                emitted |= self.check_map_set_ty_refs(inner, span);
            }
            InferTy::Result { ok, err } => {
                emitted |= self.check_map_set_ty_refs(ok, span);
                emitted |= self.check_map_set_ty_refs(err, span);
            }
            InferTy::Tuple(elems) => {
                for e in elems {
                    emitted |= self.check_map_set_ty_refs(e, span);
                }
            }
            InferTy::FnPtr { params, ret } => {
                for p in params {
                    emitted |= self.check_map_set_ty_refs(p, span);
                }
                emitted |= self.check_map_set_ty_refs(ret, span);
            }
            _ => {}
        }
        emitted
    }

    fn format_sig_ty(&mut self, ty: &InferTy) -> String {
        let r = self.tcx.resolve_deep(ty);
        match &r {
            InferTy::Ref { is_mut, inner } => {
                if *is_mut {
                    format!("&mut {}", self.format_sig_ty(inner))
                } else {
                    format!("&{}", self.format_sig_ty(inner))
                }
            }
            InferTy::Slice(t) => format!("[{}]", self.format_sig_ty(t)),
            InferTy::Array { elem, len } => format!("[{}; {len}]", self.format_sig_ty(elem)),
            InferTy::Tuple(elems) => {
                let parts: Vec<String> = elems.iter().map(|e| self.format_sig_ty(e)).collect();
                format!("({})", parts.join(", "))
            }
            InferTy::Vec(t) => format!("Vec<{}>", self.format_sig_ty(t)),
            InferTy::Option(t) => format!("Option<{}>", self.format_sig_ty(t)),
            InferTy::Result { ok, err } => {
                if **err == InferTy::TineError {
                    format!("Result<{}>", self.format_sig_ty(ok))
                } else {
                    format!("Result<{}, {}>", self.format_sig_ty(ok), self.format_sig_ty(err))
                }
            }
            InferTy::Box(t) => format!("Box<{}>", self.format_sig_ty(t)),
            InferTy::Rc(t) => format!("Rc<{}>", self.format_sig_ty(t)),
            InferTy::Weak(t) => format!("Weak<{}>", self.format_sig_ty(t)),
            InferTy::RefCell(t) => format!("RefCell<{}>", self.format_sig_ty(t)),
            InferTy::Cell(t) => format!("Cell<{}>", self.format_sig_ty(t)),
            InferTy::BTreeMap { key, val } => {
                format!("BTreeMap<{}, {}>", self.format_sig_ty(key), self.format_sig_ty(val))
            }
            InferTy::BTreeSet(t) => format!("BTreeSet<{}>", self.format_sig_ty(t)),
            InferTy::HashMap { key, val } => {
                format!("HashMap<{}, {}>", self.format_sig_ty(key), self.format_sig_ty(val))
            }
            InferTy::HashSet(t) => format!("HashSet<{}>", self.format_sig_ty(t)),
            InferTy::Struct { id, args } => {
                let name = self.raw.structs[id.0].name.clone();
                if args.is_empty() {
                    name
                } else {
                    let a: Vec<String> = args.iter().map(|t| self.format_sig_ty(t)).collect();
                    format!("{name}<{}>", a.join(", "))
                }
            }
            InferTy::Enum { id, args } => {
                let name = self.raw.enums[id.0].name.clone();
                if args.is_empty() {
                    name
                } else {
                    let a: Vec<String> = args.iter().map(|t| self.format_sig_ty(t)).collect();
                    format!("{name}<{}>", a.join(", "))
                }
            }
            InferTy::DynTrait { id, .. } => format!("dyn {}", self.raw.traits[id.0].name),
            InferTy::DynFn { kind, params, ret } => {
                let p: Vec<String> = params.iter().map(|t| self.format_sig_ty(t)).collect();
                if matches!(**ret, InferTy::Unit) {
                    format!("dyn {}({})", kind.trait_name(), p.join(", "))
                } else {
                    format!(
                        "dyn {}({}) -> {}",
                        kind.trait_name(),
                        p.join(", "),
                        self.format_sig_ty(ret)
                    )
                }
            }
            InferTy::ImplFn { kind, params, ret } => {
                let p: Vec<String> = params.iter().map(|t| self.format_sig_ty(t)).collect();
                if matches!(**ret, InferTy::Unit) {
                    format!("impl {}({})", kind.trait_name(), p.join(", "))
                } else {
                    format!(
                        "impl {}({}) -> {}",
                        kind.trait_name(),
                        p.join(", "),
                        self.format_sig_ty(ret)
                    )
                }
            }
            InferTy::Future(inner) => format!("impl Future<Output = {}>", self.format_sig_ty(inner)),
            _ => format_infer_ty(&r),
        }
    }

    fn format_call_signature(
        &mut self,
        label: &str,
        param_names: Option<&[String]>,
        params: &[InferTy],
        ret: &InferTy,
        is_async: bool,
    ) -> String {
        let formatted_params: Vec<String> = params
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let ty_str = self.format_sig_ty(p);
                if let Some(names) = param_names
                    && let Some(name) = names.get(idx)
                    && !name.is_empty()
                {
                    format!("{name}: {ty_str}")
                } else {
                    ty_str
                }
            })
            .collect();
        let ret_resolved = self.tcx.resolve_deep(ret);
        let effective_ret = if is_async {
            match ret_resolved {
                InferTy::Future(inner) => *inner,
                other => other,
            }
        } else {
            ret_resolved
        };
        let ret_str = self.format_sig_ty(&effective_ret);
        format!("{label}({}) -> {ret_str}", formatted_params.join(", "))
    }

    fn collect_available_methods(&mut self, recv_ty: &InferTy, query: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        let mut cur = self.tcx.resolve_deep(recv_ty);
        for _step in 0..=4 {
            let mut batch = Vec::new();
            self.collect_methods_for_single_ty(&cur, &mut batch);
            for m in batch {
                if seen.insert(m.clone()) {
                    ordered.push(m);
                }
            }
            cur = match cur {
                InferTy::Ref { inner, .. }
                | InferTy::Box(inner)
                | InferTy::Rc(inner)
                | InferTy::RefGuard { inner, .. } => self.tcx.resolve_shallow(&inner),
                InferTy::String => InferTy::Str,
                InferTy::Vec(elem) | InferTy::Array { elem, .. } => InferTy::Slice(elem),
                _ => break,
            };
        }
        ordered.sort_by(|a, b| {
            let da = levenshtein(query, a);
            let db = levenshtein(query, b);
            da.cmp(&db).then_with(|| a.cmp(b))
        });
        ordered
    }

    fn collect_methods_for_single_ty(&self, cur_ty: &InferTy, out: &mut Vec<String>) {
        match cur_ty {
            InferTy::Struct { id, .. } => {
                if let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Struct(*id)) {
                    out.extend(methods.keys().cloned());
                }
            }
            InferTy::Enum { id, .. } => {
                if let Some(methods) = self.raw.inherent_methods.get(&MethodOwnerKey::Enum(*id)) {
                    out.extend(methods.keys().cloned());
                }
            }
            InferTy::Cap(cap) => {
                if let Some(info) = builtins().cap_types.get(cap.as_str()) {
                    for (name, msig) in &info.methods {
                        if msig.receiver != ReceiverKind::None {
                            out.push(name.clone());
                        }
                    }
                }
                return;
            }
            InferTy::DynTrait { id, .. } => {
                for m in &self.raw.traits[id.0].methods {
                    out.push(m.name.clone());
                }
                return;
            }
            InferTy::GenericParam { index, .. } => {
                for b in &self.generic_params[*index].bounds {
                    match b.trait_target {
                        ResolvedTraitTarget::Builtin(BuiltinTrait::Iterator | BuiltinTrait::IntoIterator) => {
                            if matches!(b.trait_target, ResolvedTraitTarget::Builtin(BuiltinTrait::IntoIterator)) {
                                out.push("into_iter".to_string());
                            }
                            out.extend(ITERATOR_METHOD_NAMES.iter().map(|s| (*s).to_string()));
                        }
                        ResolvedTraitTarget::Builtin(BuiltinTrait::Error) => {
                            out.push("source".to_string());
                        }
                        ResolvedTraitTarget::User(tid) => {
                            for m in &self.raw.traits[tid.0].methods {
                                out.push(m.name.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }
            InferTy::String => {
                out.extend(
                    [
                        "push",
                        "push_str",
                        "pop",
                        "clear",
                        "truncate",
                        "as_str",
                        "as_mut_str",
                        "into_bytes",
                        "to_owned",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Str => {
                out.extend(
                    [
                        "len",
                        "is_empty",
                        "as_bytes",
                        "chars",
                        "bytes",
                        "lines",
                        "split",
                        "rsplit",
                        "split_whitespace",
                        "split_ascii_whitespace",
                        "split_once",
                        "rsplit_once",
                        "trim",
                        "trim_start",
                        "trim_end",
                        "trim_matches",
                        "trim_start_matches",
                        "trim_end_matches",
                        "starts_with",
                        "ends_with",
                        "contains",
                        "find",
                        "rfind",
                        "strip_prefix",
                        "strip_suffix",
                        "replace",
                        "replacen",
                        "to_lowercase",
                        "to_uppercase",
                        "to_ascii_lowercase",
                        "to_ascii_uppercase",
                        "to_owned",
                        "repeat",
                        "parse",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Vec(_) => {
                out.extend(
                    [
                        "push",
                        "pop",
                        "insert",
                        "remove",
                        "swap_remove",
                        "clear",
                        "truncate",
                        "dedup",
                        "retain",
                        "extend",
                        "append",
                        "resize",
                        "as_slice",
                        "as_mut_slice",
                        "into_iter",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Slice(_) => {
                out.extend(
                    [
                        "len",
                        "is_empty",
                        "first",
                        "last",
                        "get",
                        "get_mut",
                        "contains",
                        "starts_with",
                        "ends_with",
                        "iter",
                        "iter_mut",
                        "into_iter",
                        "to_vec",
                        "to_owned",
                        "join",
                        "sort",
                        "sort_unstable",
                        "sort_by",
                        "sort_unstable_by",
                        "sort_by_key",
                        "sort_unstable_by_key",
                        "reverse",
                        "swap",
                        "windows",
                        "chunks",
                        "binary_search",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Option(_) => {
                out.extend(
                    [
                        "is_some",
                        "is_none",
                        "unwrap",
                        "expect",
                        "unwrap_or",
                        "unwrap_or_else",
                        "unwrap_or_default",
                        "map",
                        "and_then",
                        "or",
                        "or_else",
                        "filter",
                        "ok_or",
                        "ok_or_else",
                        "as_ref",
                        "as_mut",
                        "as_deref",
                        "copied",
                        "cloned",
                        "take",
                        "replace",
                        "iter",
                        "into_iter",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Result { .. } => {
                out.extend(
                    [
                        "is_ok",
                        "is_err",
                        "ok",
                        "err",
                        "unwrap",
                        "expect",
                        "unwrap_or",
                        "unwrap_or_else",
                        "unwrap_or_default",
                        "map",
                        "map_err",
                        "and_then",
                        "as_ref",
                        "as_mut",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::BTreeMap { .. } | InferTy::HashMap { .. } => {
                out.extend(
                    [
                        "len",
                        "is_empty",
                        "clear",
                        "get",
                        "get_mut",
                        "contains_key",
                        "remove",
                        "insert",
                        "entry",
                        "iter",
                        "iter_mut",
                        "into_iter",
                        "keys",
                        "values",
                        "values_mut",
                        "into_keys",
                        "into_values",
                        "extend",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::MapEntry { .. } => {
                out.extend(
                    ["or_insert", "or_insert_with", "or_default", "and_modify"]
                        .iter()
                        .map(|s| (*s).to_string()),
                );
            }
            InferTy::BTreeSet(_) | InferTy::HashSet(_) => {
                out.extend(
                    [
                        "len",
                        "is_empty",
                        "clear",
                        "insert",
                        "contains",
                        "remove",
                        "iter",
                        "into_iter",
                        "union",
                        "intersection",
                        "difference",
                        "symmetric_difference",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::JsonValue => {
                out.extend(
                    [
                        "is_null",
                        "is_bool",
                        "is_i64",
                        "is_f64",
                        "is_string",
                        "is_array",
                        "is_object",
                        "as_bool",
                        "as_i64",
                        "as_u64",
                        "as_f64",
                        "as_str",
                        "as_array",
                        "as_array_mut",
                        "as_object",
                        "as_object_mut",
                        "get",
                        "get_index",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Regex => {
                out.extend(
                    [
                        "as_str",
                        "is_match",
                        "find",
                        "find_all",
                        "captures",
                        "captures_all",
                        "replace",
                        "replace_all",
                        "split",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Captures => {
                out.extend(
                    ["len", "is_empty", "get", "as_str"]
                        .iter()
                        .map(|s| (*s).to_string()),
                );
            }
            InferTy::Range(_) | InferTy::RangeInclusive(_) => {
                out.extend(["contains", "is_empty", "into_iter"].iter().map(|s| (*s).to_string()));
                out.extend(ITERATOR_METHOD_NAMES.iter().map(|s| (*s).to_string()));
            }
            InferTy::Iterator { kind, .. } => {
                out.extend(ITERATOR_METHOD_NAMES.iter().map(|s| (*s).to_string()));
                if *kind == IterKind::Peekable {
                    out.push("peek".to_string());
                }
            }
            InferTy::ImplIter { .. } => {
                out.extend(ITERATOR_METHOD_NAMES.iter().map(|s| (*s).to_string()));
            }
            InferTy::Ordering => {
                out.extend(
                    ["then", "then_with", "reverse", "is_eq", "is_ne", "is_lt", "is_le", "is_gt", "is_ge"]
                        .iter()
                        .map(|s| (*s).to_string()),
                );
            }
            InferTy::Bool => {
                out.extend(["then", "then_some"].iter().map(|s| (*s).to_string()));
            }
            InferTy::Char => {
                out.extend(
                    [
                        "is_alphabetic",
                        "is_alphanumeric",
                        "is_numeric",
                        "is_ascii",
                        "is_ascii_digit",
                        "is_ascii_hexdigit",
                        "is_ascii_alphabetic",
                        "is_ascii_alphanumeric",
                        "is_ascii_whitespace",
                        "is_ascii_punctuation",
                        "is_ascii_graphic",
                        "is_ascii_control",
                        "is_control",
                        "is_whitespace",
                        "is_uppercase",
                        "is_lowercase",
                        "is_ascii_uppercase",
                        "is_ascii_lowercase",
                        "to_ascii_lowercase",
                        "to_ascii_uppercase",
                        "to_digit",
                        "len_utf8",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::F32 | InferTy::F64 => {
                out.extend(
                    [
                        "abs", "floor", "ceil", "round", "trunc", "fract", "sqrt", "sin", "cos",
                        "tan", "ln", "log10", "log2", "exp", "signum", "to_radians", "to_degrees",
                        "recip", "powf", "min", "max", "copysign", "powi", "clamp", "is_nan",
                        "is_finite", "is_infinite", "is_normal", "is_subnormal",
                        "is_sign_positive", "is_sign_negative", "to_bits", "to_le_bytes",
                        "to_be_bytes", "to_ne_bytes", "total_cmp",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            t if t.is_concrete_integer() => {
                let (_, _, is_signed) = numeric_int_info(t);
                if is_signed {
                    out.extend(
                        ["abs", "signum", "saturating_abs", "wrapping_abs", "unsigned_abs", "checked_abs", "overflowing_abs", "checked_neg", "wrapping_neg", "overflowing_neg"]
                            .iter()
                            .map(|s| (*s).to_string()),
                    );
                }
                out.extend(
                    [
                        "min", "max", "clamp", "abs_diff", "checked_add", "checked_sub",
                        "checked_mul", "checked_div", "checked_rem", "checked_shl",
                        "checked_shr", "checked_pow", "saturating_add", "saturating_sub",
                        "saturating_mul", "saturating_div", "wrapping_add", "wrapping_sub",
                        "wrapping_mul", "wrapping_div", "wrapping_rem", "saturating_pow",
                        "wrapping_pow", "wrapping_shl", "wrapping_shr", "rotate_left",
                        "rotate_right", "pow", "swap_bytes", "reverse_bits",
                        "overflowing_add", "overflowing_sub", "overflowing_mul",
                        "overflowing_div", "overflowing_rem", "overflowing_shl",
                        "overflowing_shr", "overflowing_pow", "count_ones", "count_zeros",
                        "leading_zeros", "trailing_zeros", "leading_ones", "trailing_ones",
                        "to_le_bytes", "to_be_bytes", "to_ne_bytes", "is_ascii",
                        "is_power_of_two", "next_power_of_two",
                    ]
                    .iter()
                    .map(|s| (*s).to_string()),
                );
            }
            InferTy::Rc(_) => {
                out.push("clone".to_string());
            }
            InferTy::Weak(_) => {
                out.extend(["upgrade", "strong_count", "weak_count", "clone"].iter().map(|s| (*s).to_string()));
            }
            InferTy::RefCell(_) => {
                out.extend(["borrow", "borrow_mut", "try_borrow", "try_borrow_mut", "replace", "take", "into_inner"].iter().map(|s| (*s).to_string()));
            }
            InferTy::Cell(_) => {
                out.extend(["get", "set", "replace", "take", "into_inner"].iter().map(|s| (*s).to_string()));
            }
            InferTy::DynError | InferTy::FmtError | InferTy::TineError => {
                out.push("source".to_string());
            }
            InferTy::BorrowError | InferTy::BorrowMutError => {
                out.extend(["source", "clone"].iter().map(|s| (*s).to_string()));
            }
            _ => {}
        }

        // User trait impl methods
        for imp in &self.raw.trait_impls {
            if self.impl_matches_ty(&imp.self_ty, cur_ty) {
                out.extend(imp.methods.keys().cloned());
            }
        }
        if self.find_user_iter_info(cur_ty).is_some() {
            out.extend(ITERATOR_METHOD_NAMES.iter().map(|s| (*s).to_string()));
        }
        if self.satisfies_builtin_trait(cur_ty, BuiltinTrait::Clone) {
            out.push("clone".to_string());
        }
        if !matches!(cur_ty, InferTy::Ref { .. }) {
            if self.satisfies_builtin_trait(cur_ty, BuiltinTrait::ToString) {
                out.push("to_string".to_string());
            }
            if self.satisfies_builtin_trait(cur_ty, BuiltinTrait::Ord) {
                out.push("cmp".to_string());
            }
            if self.satisfies_builtin_trait(cur_ty, BuiltinTrait::PartialOrd) {
                out.push("partial_cmp".to_string());
            }
        }
    }

    fn check_macro(&mut self, mc: &MacroCall, expected: Option<&InferTy>) -> InferredExpr {
        let span = mc.span;
        let name = crate::lint::allowed_macro_name(&mc.path).unwrap_or("");
        match (name, &mc.args) {
            ("vec", MacroArgs::Exprs(exprs)) => {
                let elem_exp = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                    Some(InferTy::Vec(t)) => Some(*t),
                    _ => None,
                };
                let elem_ty = elem_exp.unwrap_or_else(|| self.tcx.fresh_var());
                let mut out = Vec::with_capacity(exprs.len());
                for e in exprs {
                    let ce = self.check_expr_expect(e, Some(&elem_ty));
                    out.push(self.coerce_expr(ce, &elem_ty));
                }
                InferredExpr {
                    kind: InferredExprKind::VecLit(out),
                    ty: InferTy::Vec(Box::new(elem_ty)),
                    span,
                }
            }
            ("vec", MacroArgs::Repeat { value, count }) => {
                let elem_exp = match expected.map(|e| self.tcx.resolve_shallow(e)) {
                    Some(InferTy::Vec(t)) => Some(*t),
                    _ => None,
                };
                let val_out = self.check_expr_expect(value, elem_exp.as_ref());
                let cnt_out = self.check_expr_expect(count, Some(&InferTy::Usize));
                self.unify(&cnt_out.ty, &InferTy::Usize, count.span());
                let ty = InferTy::Vec(Box::new(val_out.ty.clone()));
                InferredExpr {
                    kind: InferredExprKind::VecRepeat {
                        value: Box::new(val_out),
                        count: Box::new(cnt_out),
                    },
                    ty,
                    span,
                }
            }
            ("matches", MacroArgs::Matches { expr, pat, guard }) => {
                let e_out = self.check_expr_expect(expr, None);
                self.push_scope();
                let p_out = self.bind_pat(pat, &e_out.ty, false, None, false);
                let g_out = guard.as_ref().map(|g| {
                    let cg = self.check_expr_expect(g, Some(&InferTy::Bool));
                    self.unify(&cg.ty, &InferTy::Bool, g.span());
                    Box::new(cg)
                });
                self.pop_scope();
                InferredExpr {
                    kind: InferredExprKind::Matches {
                        expr: Box::new(e_out),
                        pat: p_out,
                        guard: g_out,
                    },
                    ty: InferTy::Bool,
                    span,
                }
            }
            (
                "println" | "eprintln" | "print" | "format" | "write" | "writeln",
                MacroArgs::Format {
                    writer,
                    template,
                    template_span,
                    template_expr,
                    args,
                },
            ) => {
                let kind = match name {
                    "println" => FormatMacroKind::Println,
                    "eprintln" => FormatMacroKind::Eprintln,
                    "print" => FormatMacroKind::Print,
                    "format" => FormatMacroKind::Format,
                    "write" => FormatMacroKind::Write,
                    _ => FormatMacroKind::Writeln,
                };
                let mut writer_is_fmt = false;
                let writer_out = writer.as_ref().map(|w| {
                    let wo = self.check_expr_expect(w, None);
                    let wty = self.tcx.resolve_shallow(&wo.ty);
                    let (ok_writer, is_fmt) = match wty {
                        InferTy::Ref { is_mut: true, ref inner } => {
                            let inner_s = self.tcx.peek_shallow(inner);
                            match inner_s {
                                InferTy::String => (true, false),
                                InferTy::FmtFormatter => (true, true),
                                _ => (false, false),
                            }
                        }
                        _ => (false, false),
                    };
                    writer_is_fmt = is_fmt;
                    if !ok_writer && wty != InferTy::Error {
                        self.emit(
                            "T0105",
                            "`write!`/`writeln!` destination must be `&mut String` or `&mut fmt::Formatter`",
                            w.span(),
                        );
                    }
                    Box::new(wo)
                });
                let (tpl, fargs) = self.check_format_parts(
                    template.as_deref(),
                    *template_span,
                    template_expr.as_deref(),
                    args,
                    true,
                    span,
                );
                let ret_ty = match kind {
                    FormatMacroKind::Format => InferTy::String,
                    FormatMacroKind::Write | FormatMacroKind::Writeln => InferTy::Result {
                        ok: Box::new(InferTy::Unit),
                        err: Box::new(if writer_is_fmt {
                            InferTy::FmtError
                        } else {
                            InferTy::TineError
                        }),
                    },
                    _ => InferTy::Unit,
                };
                InferredExpr {
                    kind: InferredExprKind::FormatCall {
                        kind,
                        writer: writer_out,
                        template: tpl,
                        args: fargs,
                    },
                    ty: ret_ty,
                    span,
                }
            }
            (
                "assert",
                MacroArgs::Assert {
                    cond,
                    template,
                    template_span,
                    template_expr,
                    args,
                },
            ) => {
                let c_out = self.check_expr_expect(cond, Some(&InferTy::Bool));
                self.unify(&c_out.ty, &InferTy::Bool, cond.span());
                let message = if template.is_some() || template_expr.is_some() {
                    Some(self.check_format_parts(
                        template.as_deref(),
                        *template_span,
                        template_expr.as_deref(),
                        args,
                        false,
                        span,
                    ))
                } else {
                    None
                };
                InferredExpr {
                    kind: InferredExprKind::Assert {
                        cond: Box::new(c_out),
                        message,
                    },
                    ty: InferTy::Unit,
                    span,
                }
            }
            (
                "assert_eq" | "assert_ne",
                MacroArgs::AssertEq {
                    left,
                    right,
                    template,
                    template_span,
                    template_expr,
                    args,
                },
            ) => {
                let l_out = self.check_expr_expect(left, None);
                let r_out = self.check_expr_expect(right, Some(&l_out.ty));
                if !self.is_string_str_eq_pair(&l_out.ty, &r_out.ty) {
                    self.unify(&l_out.ty, &r_out.ty, span);
                    self.obligations.push(Obligation::BuiltinTrait {
                        ty: l_out.ty.clone(),
                        tr: BuiltinTrait::PartialEq,
                        span,
                    });
                    self.obligations.push(Obligation::BuiltinTrait {
                        ty: l_out.ty.clone(),
                        tr: BuiltinTrait::Debug,
                        span,
                    });
                }
                let message = if template.is_some() || template_expr.is_some() {
                    Some(self.check_format_parts(
                        template.as_deref(),
                        *template_span,
                        template_expr.as_deref(),
                        args,
                        false,
                        span,
                    ))
                } else {
                    None
                };
                InferredExpr {
                    kind: InferredExprKind::AssertEq {
                        negate: name == "assert_ne",
                        left: Box::new(l_out),
                        right: Box::new(r_out),
                        message,
                    },
                    ty: InferTy::Unit,
                    span,
                }
            }
            (
                "assert_matches",
                MacroArgs::AssertMatches {
                    expr,
                    pat,
                    guard,
                    pat_text,
                    template,
                    template_span,
                    template_expr,
                    args,
                },
            ) => {
                let e_out = self.check_expr_expect(expr, None);
                self.obligations.push(Obligation::BuiltinTrait {
                    ty: e_out.ty.clone(),
                    tr: BuiltinTrait::Debug,
                    span,
                });
                self.push_scope();
                let p_out = self.bind_pat(pat, &e_out.ty, false, None, false);
                let g_out = guard.as_ref().map(|g| {
                    let cg = self.check_expr_expect(g, Some(&InferTy::Bool));
                    self.unify(&cg.ty, &InferTy::Bool, g.span());
                    Box::new(cg)
                });
                self.pop_scope();
                let message = if template.is_some() || template_expr.is_some() {
                    Some(self.check_format_parts(
                        template.as_deref(),
                        *template_span,
                        template_expr.as_deref(),
                        args,
                        false,
                        span,
                    ))
                } else {
                    None
                };
                InferredExpr {
                    kind: InferredExprKind::AssertMatches {
                        expr: Box::new(e_out),
                        pat: p_out,
                        guard: g_out,
                        pat_text: pat_text.clone(),
                        message,
                    },
                    ty: InferTy::Unit,
                    span,
                }
            }
            (
                "panic" | "unreachable" | "todo",
                MacroArgs::Format {
                    template,
                    template_span,
                    template_expr,
                    args,
                    ..
                },
            ) => {
                let pkind = match name {
                    "panic" => PanicKind::Panic,
                    "unreachable" => PanicKind::Unreachable,
                    _ => PanicKind::Todo,
                };
                let message = if template.is_some() || template_expr.is_some() {
                    Some(self.check_format_parts(
                        template.as_deref(),
                        *template_span,
                        template_expr.as_deref(),
                        args,
                        false,
                        span,
                    ))
                } else {
                    None
                };
                InferredExpr {
                    kind: InferredExprKind::Panic {
                        kind: pkind,
                        message,
                    },
                    ty: InferTy::Never,
                    span,
                }
            }
            _ => InferredExpr {
                kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                ty: InferTy::Error,
                span,
            },
        }
    }

    fn check_format_parts(
        &mut self,
        template: Option<&str>,
        template_span: Option<Span>,
        template_expr: Option<&Expr>,
        explicit_args: &[FormatArg],
        allow_empty: bool,
        macro_span: Span,
    ) -> (crate::hir::CheckedFormatTemplate, Vec<InferredFormatArg>) {
        let Some(raw_tpl) = template else {
            if let Some(te) = template_expr {
                let _ = self.check_expr_expect(te, None);
                self.emit("T0110", "format string must be a string literal", te.span());
            } else if !allow_empty {
                self.emit("T0110", "expected format string literal", macro_span);
            }
            return (
                crate::hir::CheckedFormatTemplate {
                    raw: String::new(),
                    segments: Vec::new(),
                },
                Vec::new(),
            );
        };
        let tspan = template_span.unwrap_or(macro_span);
        let parsed = parse_format_template(raw_tpl, tspan, explicit_args, self.diags);
        let mut checked_explicit = Vec::with_capacity(explicit_args.len());
        for arg in explicit_args {
            let e = self.check_expr_expect(&arg.value, None);
            checked_explicit.push(InferredFormatArg {
                name: arg.name.clone(),
                expr: e,
                is_captured: false,
                spec: FormatSpec {
                    mode: FormatMode::Display,
                    raw_spec: String::new(),
                },
            });
        }

        let Some(parsed) = parsed else {
            return (
                crate::hir::CheckedFormatTemplate {
                    raw: raw_tpl.to_string(),
                    segments: Vec::new(),
                },
                checked_explicit,
            );
        };

        let mut fargs = checked_explicit;
        // Resolve captured variable slots in exact order
        for cap_name in &parsed.captures {
            if let Some((vid, ty, _)) = self.lookup_local(cap_name, tspan) {
                fargs.push(InferredFormatArg {
                    name: Some(cap_name.clone()),
                    expr: InferredExpr {
                        kind: InferredExprKind::Var(vid),
                        ty,
                        span: tspan,
                    },
                    is_captured: true,
                    spec: FormatSpec {
                        mode: FormatMode::Display,
                        raw_spec: String::new(),
                    },
                });
            } else {
                self.emit(
                    "T0112",
                    format!("cannot find value `{cap_name}` in this scope (captured in format string)"),
                    tspan,
                );
                fargs.push(InferredFormatArg {
                    name: Some(cap_name.clone()),
                    expr: InferredExpr {
                        kind: InferredExprKind::Lit(InferredLit::Bool(false)),
                        ty: InferTy::Error,
                        span: tspan,
                    },
                    is_captured: true,
                    spec: FormatSpec {
                        mode: FormatMode::Display,
                        raw_spec: String::new(),
                    },
                });
            }
        }

        // Check formatting trait obligations for every placeholder!
        for seg in &parsed.template.segments {
            if let crate::hir::FormatSegment::Placeholder { arg_index, spec } = seg
                && let Some(arg) = fargs.get_mut(*arg_index)
            {
                arg.spec = spec.clone();
                let _ = &parsed.placeholders;
                self.obligations.push(Obligation::FormatMode {
                    ty: arg.expr.ty.clone(),
                    mode: spec.mode,
                    span: arg.expr.span,
                });
            }
        }
        // Keep `FormatPlaceholderTarget` referenced cleanly
        let _ = parsed
            .placeholders
            .first()
            .map(|p| matches!(p.target, FormatPlaceholderTarget::Positional(_)));

        (parsed.template, fargs)
    }

    fn push_fn_bound_obligations(
        &mut self,
        fid: RawFnId,
        targs: &[InferTy],
        self_ty: Option<&InferTy>,
        span: Span,
    ) {
        let obligations: Vec<Obligation> = {
            let fdef = &self.raw.fns[fid.0];
            let mut out = Vec::new();
            for gp in &fdef.generic_params {
                let Some(concrete_arg) = targs.get(gp.index) else {
                    continue;
                };
                for b in &gp.bounds {
                    match b.trait_target {
                        ResolvedTraitTarget::FnTrait(req_kind) => {
                            if b.type_args.len() == 2
                                && let InferTy::Tuple(ins) = &b.type_args[0]
                            {
                                let params = ins
                                    .iter()
                                    .map(|p| substitute_infer_ty(p, targs, self_ty))
                                    .collect();
                                let ret = substitute_infer_ty(&b.type_args[1], targs, self_ty);
                                out.push(Obligation::FnTraitBound {
                                    ty: concrete_arg.clone(),
                                    req_kind,
                                    params,
                                    ret,
                                    span,
                                });
                            }
                        }
                        ResolvedTraitTarget::Builtin(bt) => {
                            if !matches!(
                                bt,
                                BuiltinTrait::From | BuiltinTrait::Into | BuiltinTrait::FromIterator
                            ) {
                                out.push(Obligation::BuiltinTrait {
                                    ty: concrete_arg.clone(),
                                    tr: bt,
                                    span,
                                });
                            }
                        }
                        ResolvedTraitTarget::User(trait_id) => {
                            out.push(Obligation::UserTrait {
                                ty: concrete_arg.clone(),
                                trait_id,
                                span,
                            });
                        }
                    }
                }
            }
            out
        };
        self.obligations.extend(obligations);
    }

    fn solve_obligations(&mut self) {
        let obligations = std::mem::take(&mut self.obligations);
        let mut deferred = Vec::new();
        for ob in obligations {
            match &ob {
                Obligation::BuiltinTrait { ty, tr, span } => {
                    let r = self.tcx.resolve_deep(ty);
                    if has_unresolved_var(&r) {
                        deferred.push(ob);
                        continue;
                    }
                    if !self.satisfies_builtin_trait(&r, *tr) {
                        self.emit(
                            "T0105",
                            format!(
                                "the trait `{}` is not implemented for `{}`",
                                tr.name(),
                                format_infer_ty(&r)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::UserTrait { ty, trait_id, span } => {
                    let r = self.tcx.resolve_deep(ty);
                    if has_unresolved_var(&r) {
                        deferred.push(ob);
                        continue;
                    }
                    if !self.satisfies_user_trait(&r, *trait_id) {
                        let tname = &self.raw.traits[trait_id.0].name;
                        self.emit(
                            "T0105",
                            format!(
                                "the trait `{tname}` is not implemented for `{}`",
                                format_infer_ty(&r)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::FnTraitCall {
                    callee_ty,
                    arg_tys,
                    ret_ty,
                    span,
                } => {
                    let c = self.tcx.resolve_deep(callee_ty);
                    if matches!(c, InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    match c {
                        InferTy::FnPtr { params, ret }
                        | InferTy::Closure { params, ret, .. }
                        | InferTy::FnDef { params, ret, .. }
                        | InferTy::BuiltinFnDef { params, ret, .. } => {
                            if params.len() == arg_tys.len() {
                                for (p, a) in params.iter().zip(arg_tys.iter()) {
                                    self.coerce_or_unify(a, p, *span);
                                }
                                self.unify(&ret, ret_ty, *span);
                            } else {
                                let sig = self.format_call_signature("fn", None, &params, &ret, false);
                                let noun = if params.len() == 1 { "argument" } else { "arguments" };
                                self.emit(
                                    "T0105",
                                    format!(
                                        "expected {} {noun}, found {}: {sig}",
                                        params.len(),
                                        arg_tys.len()
                                    ),
                                    *span,
                                );
                            }
                        }
                        InferTy::Error => {}
                        other => {
                            self.emit(
                                "T0105",
                                format!("expected callable type, found `{}`", format_infer_ty(&other)),
                                *span,
                            );
                        }
                    }
                }
                Obligation::FnTraitBound {
                    ty,
                    req_kind,
                    params,
                    ret,
                    span,
                } => {
                    let c = self.tcx.resolve_deep(ty);
                    if matches!(c, InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    let req_name = match req_kind {
                        ClosureKind::Fn => "Fn",
                        ClosureKind::FnMut => "FnMut",
                        ClosureKind::FnOnce => "FnOnce",
                    };
                    let check_sig = |this: &mut Self, cp: &[InferTy], cr: &InferTy| {
                        if cp.len() == params.len() {
                            for (c_p, e_p) in cp.iter().zip(params.iter()) {
                                this.unify(c_p, e_p, *span);
                            }
                            this.coerce_or_unify(cr, ret, *span);
                        } else {
                            this.emit(
                                "T0105",
                                format!(
                                    "expected `{req_name}` closure taking {} argument(s), found {}",
                                    params.len(),
                                    cp.len()
                                ),
                                *span,
                            );
                        }
                    };
                    match c {
                        InferTy::Closure {
                            kind: cl_kind,
                            params: cp,
                            ret: cr,
                            ..
                        } => {
                            let kind_ok = match req_kind {
                                ClosureKind::Fn => cl_kind == ClosureKind::Fn,
                                ClosureKind::FnMut => {
                                    matches!(cl_kind, ClosureKind::Fn | ClosureKind::FnMut)
                                }
                                ClosureKind::FnOnce => true,
                            };
                            if !kind_ok {
                                let cl_name = match cl_kind {
                                    ClosureKind::Fn => "Fn",
                                    ClosureKind::FnMut => "FnMut",
                                    ClosureKind::FnOnce => "FnOnce",
                                };
                                self.emit(
                                    "T0105",
                                    format!(
                                        "expected a closure implementing `{req_name}`, found `{cl_name}`"
                                    ),
                                    *span,
                                );
                            }
                            check_sig(self, &cp, &cr);
                        }
                        InferTy::FnPtr { params: cp, ret: cr }
                        | InferTy::FnDef {
                            params: cp,
                            ret: cr,
                            ..
                        }
                        | InferTy::BuiltinFnDef {
                            params: cp,
                            ret: cr,
                            ..
                        } => {
                            check_sig(self, &cp, &cr);
                        }
                        InferTy::GenericParam { index, .. } => {
                            let found_bound = self.generic_params[index].bounds.iter().find_map(|b| {
                                if let ResolvedTraitTarget::FnTrait(k) = b.trait_target
                                    && match req_kind {
                                        ClosureKind::Fn => k == ClosureKind::Fn,
                                        ClosureKind::FnMut => {
                                            matches!(k, ClosureKind::Fn | ClosureKind::FnMut)
                                        }
                                        ClosureKind::FnOnce => true,
                                    }
                                    && b.type_args.len() == 2
                                    && let InferTy::Tuple(ins) = &b.type_args[0]
                                {
                                    Some((ins.clone(), b.type_args[1].clone()))
                                } else {
                                    None
                                }
                            });
                            if let Some((cp, cr)) = found_bound {
                                check_sig(self, &cp, &cr);
                            } else {
                                self.emit(
                                    "T0105",
                                    format!(
                                        "type parameter `{}` does not satisfy `{req_name}` bound",
                                        self.generic_params[index].name
                                    ),
                                    *span,
                                );
                            }
                        }
                        InferTy::Error => {}
                        other => {
                            self.emit(
                                "T0105",
                                format!(
                                    "expected a type implementing `{req_name}`, found `{}`",
                                    format_infer_ty(&other)
                                ),
                                *span,
                            );
                        }
                    }
                }
                Obligation::FormatMode { ty, mode, span } => {
                    let r = self.tcx.resolve_deep(ty);
                    if has_unresolved_var(&r) {
                        deferred.push(ob);
                        continue;
                    }
                    let needed = match mode {
                        FormatMode::Display => BuiltinTrait::Display,
                        FormatMode::Debug | FormatMode::DebugPretty => BuiltinTrait::Debug,
                        FormatMode::LowerHex
                        | FormatMode::UpperHex
                        | FormatMode::Binary
                        | FormatMode::Octal => {
                            if !r.is_integer() && r != InferTy::Error {
                                self.emit(
                                    "T0105",
                                    format!("integer formatting specifier requires integer type, found `{}`", format_infer_ty(&r)),
                                    *span,
                                );
                            }
                            continue;
                        }
                        FormatMode::LowerExp | FormatMode::UpperExp => {
                            if !r.is_float() && r != InferTy::Error {
                                self.emit(
                                    "T0105",
                                    format!("scientific notation specifier requires float type, found `{}`", format_infer_ty(&r)),
                                    *span,
                                );
                            }
                            continue;
                        }
                        FormatMode::Pointer => BuiltinTrait::Debug,
                    };
                    if !self.satisfies_builtin_trait(&r, needed) {
                        self.emit(
                            "T0105",
                            format!(
                                "`{}` does not implement `{}` required by format placeholder",
                                format_infer_ty(&r),
                                needed.name()
                            ),
                            *span,
                        );
                    }
                }
                Obligation::Collect {
                    item_ty,
                    target_ty,
                    span,
                } => {
                    let item_r = self.tcx.resolve_deep(item_ty);
                    let target_r = self.tcx.resolve_deep(target_ty);
                    if matches!(target_r, InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    self.check_collect(&item_r, &target_r, *span);
                }
                Obligation::Sum {
                    item_ty,
                    target_ty,
                    span,
                } => {
                    let item_r = self.tcx.resolve_deep(item_ty);
                    let target_r = self.tcx.resolve_deep(target_ty);
                    let elem = match &item_r {
                        InferTy::Ref { inner, .. } => self.tcx.resolve_deep(inner),
                        _ => item_r.clone(),
                    };
                    if matches!(target_r, InferTy::TyVar(_)) && !elem.is_numeric() {
                        deferred.push(ob);
                        continue;
                    }
                    self.unify(&elem, &target_r, *span);
                    let final_t = self.tcx.resolve_deep(&target_r);
                    if !final_t.is_numeric() && final_t != InferTy::Error && !matches!(final_t, InferTy::TyVar(_)) {
                        self.emit(
                            "T0105",
                            format!("cannot `.sum()` iterator of `{}`", format_infer_ty(&final_t)),
                            *span,
                        );
                    }
                }
                Obligation::Parse { target_ty, span } => {
                    let r = self.tcx.resolve_deep(target_ty);
                    if matches!(r, InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    if !self.satisfies_builtin_trait(&r, BuiltinTrait::FromStr) {
                        self.emit(
                            "T0105",
                            format!("cannot `.parse::<{}>()`", format_infer_ty(&r)),
                            *span,
                        );
                    }
                }
                Obligation::MapKeyLookup {
                    map_key,
                    lookup_ty,
                    span,
                } => {
                    let mk = self.tcx.resolve_deep(map_key);
                    let lt = self.tcx.resolve_deep(lookup_ty);
                    if self.infer_ty_contains_ref(&mk) {
                        continue;
                    }
                    if matches!(mk, InferTy::TyVar(_)) || matches!(lt, InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    let valid = match (&mk, &lt) {
                        (InferTy::String, InferTy::Ref { is_mut: false, inner }) => {
                            let i = self.tcx.resolve_deep(inner);
                            matches!(i, InferTy::Str | InferTy::String)
                        }
                        (k, InferTy::Ref { is_mut: false, inner }) => self.tcx.unify(k, inner).is_ok(),
                        _ => false,
                    };
                    if !valid && mk != InferTy::Error && lt != InferTy::Error {
                        self.emit(
                            "T0105",
                            format!(
                                "invalid map/set lookup key `{}` for key type `{}`",
                                format_infer_ty(&lt),
                                format_infer_ty(&mk)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::IntRange {
                    val,
                    is_neg,
                    ty,
                    span,
                } => {
                    let r = self.tcx.resolve_deep(ty);
                    if matches!(r, InferTy::IntVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    let ok = match r {
                        InferTy::I8 => {
                            if *is_neg {
                                *val <= i8::MIN.unsigned_abs() as u128
                            } else {
                                *val <= i8::MAX as u128
                            }
                        }
                        InferTy::I16 => {
                            if *is_neg {
                                *val <= i16::MIN.unsigned_abs() as u128
                            } else {
                                *val <= i16::MAX as u128
                            }
                        }
                        InferTy::I32 => {
                            if *is_neg {
                                *val <= (i32::MIN as i64).unsigned_abs() as u128
                            } else {
                                *val <= i32::MAX as u128
                            }
                        }
                        InferTy::I64 | InferTy::Isize => {
                            if *is_neg {
                                *val <= i64::MIN.unsigned_abs() as u128
                            } else {
                                *val <= i64::MAX as u128
                            }
                        }
                        InferTy::I128 => {
                            if *is_neg {
                                *val <= i128::MIN.unsigned_abs()
                            } else {
                                *val <= i128::MAX as u128
                            }
                        }
                        InferTy::U8 => !*is_neg && *val <= u8::MAX as u128,
                        InferTy::U16 => !*is_neg && *val <= u16::MAX as u128,
                        InferTy::U32 => !*is_neg && *val <= u32::MAX as u128,
                        InferTy::U64 | InferTy::Usize => !*is_neg && *val <= u64::MAX as u128,
                        InferTy::U128 => !*is_neg,
                        _ => true,
                    };
                    if !ok {
                        self.emit(
                            "T0105",
                            format!(
                                "integer literal `{}{}` out of range for `{}`",
                                if *is_neg { "-" } else { "" },
                                val,
                                format_infer_ty(&r)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::FloatRange {
                    value_str,
                    f64_ok,
                    ty,
                    span,
                } => {
                    let r = self.tcx.resolve_deep(ty);
                    if matches!(r, InferTy::FloatVar(_) | InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    let ok = match r {
                        InferTy::F32 => value_str.parse::<f32>().is_ok_and(|v| v.is_finite()),
                        InferTy::F64 => *f64_ok,
                        _ => true,
                    };
                    if !ok {
                        self.emit(
                            "T0105",
                            format!(
                                "float literal `{value_str}` out of range for `{}`",
                                format_infer_ty(&r)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::FromConversion { from, into, span } => {
                    let f = self.tcx.resolve_deep(from);
                    let i = self.tcx.resolve_deep(into);
                    if has_unresolved_var(&f) || has_unresolved_var(&i) {
                        deferred.push(ob);
                        continue;
                    }
                    if !self.supports_from(&f, &i) {
                        self.emit(
                            "T0105",
                            format!(
                                "cannot convert `{}` into `{}`",
                                format_infer_ty(&f),
                                format_infer_ty(&i)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::JoinTarget { elem_ty, span } => {
                    let r = self.tcx.resolve_deep(elem_ty);
                    if has_unresolved_var(&r) {
                        deferred.push(ob);
                        continue;
                    }
                    let ok = matches!(
                        r,
                        InferTy::String
                            | InferTy::Error
                    ) || matches!(
                        r,
                        InferTy::Ref { is_mut: false, ref inner } if matches!(self.tcx.resolve_deep(inner), InferTy::Str)
                    );
                    if !ok {
                        self.emit(
                            "T0105",
                            format!("`.join()` requires slice of `String` or `&str`, found `{}`", format_infer_ty(&r)),
                            *span,
                        );
                    }
                }
                Obligation::Cast { from, to, span } => {
                    let f = self.tcx.resolve_deep(from);
                    let t = self.tcx.resolve_deep(to);
                    if matches!(f, InferTy::IntVar(_) | InferTy::FloatVar(_) | InferTy::TyVar(_)) {
                        deferred.push(ob);
                        continue;
                    }
                    if !self.supports_cast(&f, &t) {
                        self.emit(
                            "T0105",
                            format!(
                                "non-primitive or invalid cast `{}` as `{}`",
                                format_infer_ty(&f),
                                format_infer_ty(&t)
                            ),
                            *span,
                        );
                    }
                }
                Obligation::MapSetKey { ty, is_btree, span } => {
                    let r = self.tcx.resolve_deep(ty);
                    if has_unresolved_var(&r) {
                        deferred.push(ob);
                        continue;
                    }
                    if r == InferTy::Error {
                        continue;
                    }
                    if self.infer_ty_contains_ref(&r) {
                        let already_reported = self
                            .reported_ref_map_spans
                            .iter()
                            .any(|rs| span.start >= rs.start && span.end <= rs.end);
                        if !already_reported {
                            self.emit(
                                "T0105",
                                "references cannot be stored as map/set keys or elements in Tine; use owned String keys (.to_string())",
                                *span,
                            );
                        }
                        continue;
                    }
                    if *is_btree {
                        if !self.satisfies_builtin_trait(&r, BuiltinTrait::Ord) {
                            self.emit(
                                "T0105",
                                format!(
                                    "the trait `{}` is not implemented for `{}`",
                                    BuiltinTrait::Ord.name(),
                                    format_infer_ty(&r)
                                ),
                                *span,
                            );
                        }
                    } else {
                        for tr in [BuiltinTrait::Eq, BuiltinTrait::Hash] {
                            if !self.satisfies_builtin_trait(&r, tr) {
                                self.emit(
                                    "T0105",
                                    format!(
                                        "the trait `{}` is not implemented for `{}`",
                                        tr.name(),
                                        format_infer_ty(&r)
                                    ),
                                    *span,
                                );
                            }
                        }
                    }
                }
            }
        }
        self.obligations = deferred;
    }

    fn check_collect(&mut self, item: &InferTy, target: &InferTy, span: Span) {
        let ref_str = InferTy::Ref {
            is_mut: false,
            inner: Box::new(InferTy::Str),
        };
        match target {
            InferTy::Vec(elem) => {
                self.unify(item, elem, span);
            }
            InferTy::String => {
                let ok = item == &InferTy::Char || item == &InferTy::String || item == &ref_str;
                if !ok && item != &InferTy::Error {
                    self.emit(
                        "T0105",
                        format!("cannot `.collect::<String>()` from iterator of `{}`", format_infer_ty(item)),
                        span,
                    );
                }
            }
            InferTy::BTreeSet(elem) => {
                self.unify(item, elem, span);
                self.obligations.push(Obligation::MapSetKey {
                    ty: (**elem).clone(),
                    is_btree: true,
                    span,
                });
            }
            InferTy::HashSet(elem) => {
                self.unify(item, elem, span);
                self.obligations.push(Obligation::MapSetKey {
                    ty: (**elem).clone(),
                    is_btree: false,
                    span,
                });
            }
            InferTy::BTreeMap { key, val } => {
                let pair = InferTy::Tuple(vec![(**key).clone(), (**val).clone()]);
                self.unify(item, &pair, span);
                self.obligations.push(Obligation::MapSetKey {
                    ty: (**key).clone(),
                    is_btree: true,
                    span,
                });
            }
            InferTy::HashMap { key, val } => {
                let pair = InferTy::Tuple(vec![(**key).clone(), (**val).clone()]);
                self.unify(item, &pair, span);
                self.obligations.push(Obligation::MapSetKey {
                    ty: (**key).clone(),
                    is_btree: false,
                    span,
                });
            }
            InferTy::Result { ok, err } => {
                if let InferTy::Result { ok: i_ok, err: i_err } = item {
                    self.unify(i_err, err, span);
                    self.check_collect(i_ok, ok, span);
                } else if item != &InferTy::Error {
                    self.emit(
                        "T0105",
                        format!("collecting into `Result` requires iterator of `Result`, found `{}`", format_infer_ty(item)),
                        span,
                    );
                }
            }
            InferTy::Error => {}
            InferTy::Struct { .. } | InferTy::Enum { .. } => {
                let matching: Vec<_> = self
                    .raw
                    .trait_impls
                    .iter()
                    .filter(|imp| {
                        imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::FromIterator)
                            && self.impl_matches_ty(&imp.self_ty, target)
                    })
                    .collect();
                if let Some(imp) = matching.first() {
                    let owner_args = match target {
                        InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
                        _ => Vec::new(),
                    };
                    if let Some(elem_pat) = imp.trait_args.first() {
                        let expected_item = substitute_infer_ty(elem_pat, &owner_args, Some(target));
                        self.unify(item, &expected_item, span);
                    }
                    return;
                }
                self.emit(
                    "T0105",
                    format!("cannot `.collect()` into `{}`", format_infer_ty(target)),
                    span,
                );
            }
            other => {
                self.emit(
                    "T0105",
                    format!("cannot `.collect()` into `{}`", format_infer_ty(other)),
                    span,
                );
            }
        }
    }

    fn satisfies_builtin_trait(&self, ty: &InferTy, tr: BuiltinTrait) -> bool {
        self.satisfies_builtin_trait_inner(ty, tr, 0, false)
    }

    fn satisfies_builtin_trait_derive(&self, ty: &InferTy, tr: BuiltinTrait) -> bool {
        self.satisfies_builtin_trait_inner(ty, tr, 0, true)
    }

    fn satisfies_builtin_trait_inner(
        &self,
        ty: &InferTy,
        tr: BuiltinTrait,
        depth: u8,
        allow_unbound_gen: bool,
    ) -> bool {
        if depth > 16 || matches!(ty, InferTy::Error | InferTy::Never) {
            return true;
        }
        if let InferTy::GenericParam { index, .. } = ty {
            if allow_unbound_gen {
                return true;
            }
            let bounds = &self.generic_params[*index].bounds;
            return bounds.iter().any(|b| match b.trait_target {
                ResolvedTraitTarget::Builtin(bt) => {
                    bt == tr
                        || (tr == BuiltinTrait::Clone && bt == BuiltinTrait::Copy)
                        || (tr == BuiltinTrait::PartialEq && bt == BuiltinTrait::Eq)
                        || (tr == BuiltinTrait::PartialOrd && bt == BuiltinTrait::Ord)
                        || (tr == BuiltinTrait::ToString && bt == BuiltinTrait::Display)
                        || (tr == BuiltinTrait::IntoIterator && bt == BuiltinTrait::Iterator)
                        || (tr == BuiltinTrait::Iterator
                            && matches!(
                                bt,
                                BuiltinTrait::DoubleEndedIterator | BuiltinTrait::ExactSizeIterator
                            ))
                }
                _ => false,
            });
        }
        // Check manual trait impls first
        if self.raw.trait_impls.iter().any(|imp| {
            imp.trait_target == ResolvedTraitTarget::Builtin(tr)
                && self.impl_matches_ty(&imp.self_ty, ty)
        }) {
            return true;
        }
        if tr == BuiltinTrait::IntoIterator
            && self.raw.trait_impls.iter().any(|imp| {
                imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::Iterator)
                    && self.impl_matches_ty(&imp.self_ty, ty)
            })
        {
            return true;
        }
        if tr == BuiltinTrait::ToString
            && self.satisfies_builtin_trait_inner(ty, BuiltinTrait::Display, depth + 1, allow_unbound_gen)
        {
            return true;
        }
        if tr == BuiltinTrait::PartialEq
            && self.satisfies_builtin_trait_inner(ty, BuiltinTrait::Eq, depth + 1, allow_unbound_gen)
        {
            return true;
        }
        if tr == BuiltinTrait::PartialOrd
            && self.satisfies_builtin_trait_inner(ty, BuiltinTrait::Ord, depth + 1, allow_unbound_gen)
        {
            return true;
        }

        let standard_trait = matches!(
            tr,
            BuiltinTrait::Copy
                | BuiltinTrait::Clone
                | BuiltinTrait::Debug
                | BuiltinTrait::Display
                | BuiltinTrait::ToString
                | BuiltinTrait::PartialEq
                | BuiltinTrait::Eq
                | BuiltinTrait::PartialOrd
                | BuiltinTrait::Ord
                | BuiltinTrait::Hash
                | BuiltinTrait::Default
                | BuiltinTrait::TineJson
                | BuiltinTrait::FromStr
        );

        match ty {
            InferTy::Bool
            | InferTy::Char
            | InferTy::I8
            | InferTy::I16
            | InferTy::I32
            | InferTy::I64
            | InferTy::I128
            | InferTy::Isize
            | InferTy::U8
            | InferTy::U16
            | InferTy::U32
            | InferTy::U64
            | InferTy::U128
            | InferTy::Usize => standard_trait,
            InferTy::F32 | InferTy::F64 => {
                standard_trait
                    && !matches!(
                        tr,
                        BuiltinTrait::Eq | BuiltinTrait::Ord | BuiltinTrait::Hash
                    )
            }
            InferTy::Unit => {
                standard_trait
                    && !matches!(
                        tr,
                        BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr
                    )
            }
            InferTy::String => standard_trait && !matches!(tr, BuiltinTrait::Copy),
            InferTy::Str => matches!(tr, BuiltinTrait::Debug | BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::PartialEq | BuiltinTrait::Eq | BuiltinTrait::PartialOrd | BuiltinTrait::Ord | BuiltinTrait::Hash),
            InferTy::Ref { is_mut, inner } => match tr {
                BuiltinTrait::Copy | BuiltinTrait::Clone => !*is_mut,
                BuiltinTrait::Debug
                | BuiltinTrait::Display
                | BuiltinTrait::ToString
                | BuiltinTrait::PartialEq
                | BuiltinTrait::Eq
                | BuiltinTrait::PartialOrd
                | BuiltinTrait::Ord
                | BuiltinTrait::Hash => {
                    self.satisfies_builtin_trait_inner(inner, tr, depth + 1, allow_unbound_gen)
                }
                BuiltinTrait::Iterator
                | BuiltinTrait::DoubleEndedIterator
                | BuiltinTrait::ExactSizeIterator => {
                    *is_mut
                        && self.satisfies_builtin_trait_inner(
                            inner,
                            tr,
                            depth + 1,
                            allow_unbound_gen,
                        )
                }
                BuiltinTrait::IntoIterator => {
                    let inner_s = self.tcx.peek_shallow(inner);
                    matches!(
                        inner_s,
                        InferTy::Slice(_)
                            | InferTy::Array { .. }
                            | InferTy::Vec(_)
                            | InferTy::BTreeSet(_)
                            | InferTy::HashSet(_)
                            | InferTy::BTreeMap { .. }
                            | InferTy::HashMap { .. }
                            | InferTy::Option(_)
                    ) || (*is_mut
                        && self.satisfies_builtin_trait_inner(
                            inner,
                            BuiltinTrait::Iterator,
                            depth + 1,
                            allow_unbound_gen,
                        ))
                }
                _ => false,
            },
            InferTy::Slice(inner) => match tr {
                BuiltinTrait::Debug | BuiltinTrait::PartialEq | BuiltinTrait::Eq | BuiltinTrait::PartialOrd | BuiltinTrait::Ord | BuiltinTrait::Hash => {
                    self.satisfies_builtin_trait_inner(inner, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Array { elem, .. } => match tr {
                BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr | BuiltinTrait::TineJson => false,
                BuiltinTrait::IntoIterator => true,
                _ => self.satisfies_builtin_trait_inner(elem, tr, depth + 1, allow_unbound_gen),
            },
            InferTy::Tuple(elems) => match tr {
                BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr => false,
                BuiltinTrait::TineJson => {
                    (elems.len() == 2 || elems.len() == 3)
                        && elems.iter().all(|e| {
                            self.satisfies_builtin_trait_inner(
                                e,
                                BuiltinTrait::TineJson,
                                depth + 1,
                                allow_unbound_gen,
                            )
                        })
                }
                _ if standard_trait => elems
                    .iter()
                    .all(|e| self.satisfies_builtin_trait_inner(e, tr, depth + 1, allow_unbound_gen)),
                _ => false,
            },
            InferTy::Vec(t) | InferTy::BTreeSet(t) | InferTy::HashSet(t) => match tr {
                BuiltinTrait::Copy | BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr => false,
                BuiltinTrait::PartialOrd | BuiltinTrait::Ord | BuiltinTrait::Hash
                    if matches!(ty, InferTy::HashSet(_)) =>
                {
                    false
                }
                BuiltinTrait::Default | BuiltinTrait::IntoIterator => true,
                BuiltinTrait::TineJson => {
                    matches!(ty, InferTy::Vec(_))
                        && self.satisfies_builtin_trait_inner(
                            t,
                            BuiltinTrait::TineJson,
                            depth + 1,
                            allow_unbound_gen,
                        )
                }
                _ if standard_trait => {
                    self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Option(t) => match tr {
                BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr => false,
                BuiltinTrait::Default | BuiltinTrait::IntoIterator => true,
                _ if standard_trait => {
                    self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Result { ok, err } => match tr {
                BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr | BuiltinTrait::Default | BuiltinTrait::TineJson => false,
                _ if standard_trait => {
                    self.satisfies_builtin_trait_inner(ok, tr, depth + 1, allow_unbound_gen)
                        && self.satisfies_builtin_trait_inner(err, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Box(t) => match tr {
                BuiltinTrait::Copy | BuiltinTrait::FromStr | BuiltinTrait::TineJson => false,
                _ => self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen),
            },
            InferTy::Rc(t) => match tr {
                BuiltinTrait::Clone | BuiltinTrait::Deref => true,
                BuiltinTrait::Copy
                | BuiltinTrait::DerefMut
                | BuiltinTrait::FromStr
                | BuiltinTrait::TineJson => false,
                BuiltinTrait::Default
                | BuiltinTrait::Display
                | BuiltinTrait::ToString
                | BuiltinTrait::Debug
                | BuiltinTrait::PartialEq
                | BuiltinTrait::Eq
                | BuiltinTrait::PartialOrd
                | BuiltinTrait::Ord
                | BuiltinTrait::Hash => {
                    self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Weak(_) => matches!(
                tr,
                BuiltinTrait::Clone | BuiltinTrait::Default | BuiltinTrait::Debug
            ),
            InferTy::RefCell(t) => match tr {
                BuiltinTrait::Clone
                | BuiltinTrait::Default
                | BuiltinTrait::Debug
                | BuiltinTrait::PartialEq
                | BuiltinTrait::Eq
                | BuiltinTrait::PartialOrd
                | BuiltinTrait::Ord => {
                    self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Cell(t) => match tr {
                BuiltinTrait::Default => {
                    self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen)
                }
                BuiltinTrait::Clone => {
                    self.satisfies_builtin_trait_inner(t, BuiltinTrait::Copy, depth + 1, allow_unbound_gen)
                }
                BuiltinTrait::Debug
                | BuiltinTrait::PartialEq
                | BuiltinTrait::Eq
                | BuiltinTrait::PartialOrd
                | BuiltinTrait::Ord => {
                    self.satisfies_builtin_trait_inner(t, BuiltinTrait::Copy, depth + 1, allow_unbound_gen)
                        && self.satisfies_builtin_trait_inner(t, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::RefGuard { inner, mut_borrow } => match tr {
                BuiltinTrait::Display
                | BuiltinTrait::ToString
                | BuiltinTrait::Debug
                | BuiltinTrait::PartialEq
                | BuiltinTrait::Eq
                | BuiltinTrait::PartialOrd
                | BuiltinTrait::Ord => {
                    self.satisfies_builtin_trait_inner(inner, tr, depth + 1, allow_unbound_gen)
                }
                BuiltinTrait::Deref => true,
                BuiltinTrait::DerefMut => *mut_borrow,
                _ => false,
            },
            InferTy::BorrowError | InferTy::BorrowMutError => matches!(
                tr,
                BuiltinTrait::Debug
                    | BuiltinTrait::Display
                    | BuiltinTrait::ToString
                    | BuiltinTrait::Error
            ),
            InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => match tr {
                BuiltinTrait::Copy | BuiltinTrait::Display | BuiltinTrait::ToString | BuiltinTrait::FromStr => false,
                BuiltinTrait::PartialOrd | BuiltinTrait::Ord | BuiltinTrait::Hash
                    if matches!(ty, InferTy::HashMap { .. }) =>
                {
                    false
                }
                BuiltinTrait::Default | BuiltinTrait::IntoIterator => true,
                BuiltinTrait::TineJson => {
                    **key == InferTy::String
                        && self.satisfies_builtin_trait_inner(
                            val,
                            BuiltinTrait::TineJson,
                            depth + 1,
                            allow_unbound_gen,
                        )
                }
                _ if standard_trait => {
                    self.satisfies_builtin_trait_inner(key, tr, depth + 1, allow_unbound_gen)
                        && self.satisfies_builtin_trait_inner(val, tr, depth + 1, allow_unbound_gen)
                }
                _ => false,
            },
            InferTy::Iterator { double_ended, .. } => match tr {
                BuiltinTrait::Iterator | BuiltinTrait::IntoIterator => true,
                BuiltinTrait::DoubleEndedIterator => *double_ended,
                _ => false,
            },
            InferTy::ImplIter { double_ended, .. } => match tr {
                BuiltinTrait::Iterator | BuiltinTrait::IntoIterator => true,
                BuiltinTrait::DoubleEndedIterator => *double_ended,
                _ => false,
            },
            InferTy::Range(t) | InferTy::RangeInclusive(t) => match tr {
                BuiltinTrait::Iterator | BuiltinTrait::IntoIterator => t.is_integer(),
                BuiltinTrait::Debug | BuiltinTrait::Clone | BuiltinTrait::PartialEq => true,
                _ => false,
            },
            InferTy::Ordering | InferTy::DiffTag => matches!(
                tr,
                BuiltinTrait::Copy
                    | BuiltinTrait::Clone
                    | BuiltinTrait::Debug
                    | BuiltinTrait::PartialEq
                    | BuiltinTrait::Eq
                    | BuiltinTrait::PartialOrd
                    | BuiltinTrait::Ord
                    | BuiltinTrait::Hash
            ),
            InferTy::FmtAlignment => matches!(
                tr,
                BuiltinTrait::Copy
                    | BuiltinTrait::Clone
                    | BuiltinTrait::Debug
                    | BuiltinTrait::PartialEq
                    | BuiltinTrait::Eq
            ),
            InferTy::FmtError => matches!(
                tr,
                BuiltinTrait::Copy
                    | BuiltinTrait::Clone
                    | BuiltinTrait::Debug
                    | BuiltinTrait::Display
                    | BuiltinTrait::ToString
                    | BuiltinTrait::PartialEq
                    | BuiltinTrait::Eq
                    | BuiltinTrait::PartialOrd
                    | BuiltinTrait::Ord
                    | BuiltinTrait::Hash
                    | BuiltinTrait::Default
                    | BuiltinTrait::Error
            ),
            InferTy::DynError => matches!(
                tr,
                BuiltinTrait::Debug
                    | BuiltinTrait::Display
                    | BuiltinTrait::ToString
                    | BuiltinTrait::Error
            ),
            InferTy::TineError => matches!(
                tr,
                BuiltinTrait::Clone
                    | BuiltinTrait::Debug
                    | BuiltinTrait::Display
                    | BuiltinTrait::ToString
                    | BuiltinTrait::PartialEq
                    | BuiltinTrait::Eq
                    | BuiltinTrait::Error
            ),
            InferTy::JsonValue => matches!(
                tr,
                BuiltinTrait::Clone | BuiltinTrait::Debug | BuiltinTrait::PartialEq | BuiltinTrait::TineJson
            ),
            InferTy::Regex => matches!(tr, BuiltinTrait::Clone | BuiltinTrait::Debug),
            InferTy::RegexMatch | InferTy::Captures | InferTy::DiffLine => {
                matches!(tr, BuiltinTrait::Clone | BuiltinTrait::Debug | BuiltinTrait::PartialEq | BuiltinTrait::Eq)
            }
            InferTy::Cap(c) => match c {
                CapTyKind::Metadata
                | CapTyKind::DirEntry
                | CapTyKind::VcDirEntry
                | CapTyKind::VcMetadata
                | CapTyKind::SearchHit
                | CapTyKind::LogEntry
                | CapTyKind::BlameLine
                | CapTyKind::Diagnostic
                | CapTyKind::VcEdit
                | CapTyKind::CommitReq
                | CapTyKind::RevisionRef
                | CapTyKind::CheckRun
                | CapTyKind::SubmitStatus
                | CapTyKind::ChangeStatus
                | CapTyKind::Grant
                | CapTyKind::Task
                | CapTyKind::JudgeQuestion
                | CapTyKind::CommandCheckMetadata
                | CapTyKind::ExecResult
                | CapTyKind::TranscriptProposeResult => {
                    matches!(tr, BuiltinTrait::Clone | BuiltinTrait::Debug | BuiltinTrait::PartialEq | BuiltinTrait::Eq)
                }
                CapTyKind::ExecOpts => {
                    matches!(
                        tr,
                        BuiltinTrait::Clone
                            | BuiltinTrait::Debug
                            | BuiltinTrait::Default
                            | BuiltinTrait::PartialEq
                            | BuiltinTrait::Eq
                    )
                }
                CapTyKind::Report
                | CapTyKind::JudgeAnswer
                | CapTyKind::JudgeResponse
                | CapTyKind::CommandCheckResult
                | CapTyKind::TranscriptTurn
                | CapTyKind::TranscriptStats => {
                    matches!(tr, BuiltinTrait::Clone | BuiltinTrait::Debug | BuiltinTrait::PartialEq)
                }
                CapTyKind::AgentHandle => matches!(tr, BuiltinTrait::IntoFuture),
                _ => false,
            },
            InferTy::Future(_) => matches!(tr, BuiltinTrait::Future | BuiltinTrait::IntoFuture),
            InferTy::Struct { id, args } => {
                let sdef = &self.raw.structs[id.0];
                let derived = DeriveKind::from_name(tr.name()).is_some_and(|d| sdef.derives.contains(&d));
                if !derived {
                    return false;
                }
                let sty = InferTy::Struct {
                    id: *id,
                    args: args.clone(),
                };
                match &sdef.kind {
                    RawStructKind::Named(fields) => fields.iter().all(|f| {
                        let ft = substitute_infer_ty(&f.ty, args, Some(&sty));
                        self.satisfies_builtin_trait_inner(&ft, tr, depth + 1, allow_unbound_gen)
                    }),
                    RawStructKind::Tuple(elems) => elems.iter().all(|t| {
                        let ft = substitute_infer_ty(t, args, Some(&sty));
                        self.satisfies_builtin_trait_inner(&ft, tr, depth + 1, allow_unbound_gen)
                    }),
                    RawStructKind::Unit => true,
                }
            }
            InferTy::Enum { id, args } => {
                let edef = &self.raw.enums[id.0];
                let derived = DeriveKind::from_name(tr.name()).is_some_and(|d| edef.derives.contains(&d));
                if !derived {
                    return false;
                }
                let ety = InferTy::Enum {
                    id: *id,
                    args: args.clone(),
                };
                edef.variants.iter().all(|v| match &v.kind {
                    RawStructKind::Named(fields) => fields.iter().all(|f| {
                        let ft = substitute_infer_ty(&f.ty, args, Some(&ety));
                        self.satisfies_builtin_trait_inner(&ft, tr, depth + 1, allow_unbound_gen)
                    }),
                    RawStructKind::Tuple(elems) => elems.iter().all(|t| {
                        let ft = substitute_infer_ty(t, args, Some(&ety));
                        self.satisfies_builtin_trait_inner(&ft, tr, depth + 1, allow_unbound_gen)
                    }),
                    RawStructKind::Unit => true,
                })
            }
            InferTy::FnPtr { .. } => matches!(tr, BuiltinTrait::Copy | BuiltinTrait::Clone),
            _ => false,
        }
    }

    fn satisfies_user_trait(&self, ty: &InferTy, trait_id: RawTraitId) -> bool {
        if matches!(ty, InferTy::Error | InferTy::Never) {
            return true;
        }
        if let InferTy::GenericParam { index, .. } = ty {
            return self.generic_params[*index]
                .bounds
                .iter()
                .any(|b| b.trait_target == ResolvedTraitTarget::User(trait_id));
        }
        self.raw.trait_impls.iter().any(|imp| {
            imp.trait_target == ResolvedTraitTarget::User(trait_id)
                && self.impl_matches_ty(&imp.self_ty, ty)
        })
    }

    fn supports_from(&self, from: &InferTy, into: &InferTy) -> bool {
        if from == into || matches!(from, InferTy::Error) || matches!(into, InferTy::Error) {
            return true;
        }
        match (from, into) {
            (InferTy::Ref { is_mut: false, inner }, InferTy::String)
                if matches!(inner.as_ref(), InferTy::Str) =>
            {
                true
            }
            (
                InferTy::Cap(
                    CapTyKind::Dir | CapTyKind::FileCap | CapTyKind::VcRepo | CapTyKind::VcTree,
                ),
                InferTy::Cap(CapTyKind::Grant),
            ) => true,
            (InferTy::String, InferTy::TineError) => true,
            (InferTy::Ref { is_mut: false, inner }, InferTy::TineError)
                if matches!(inner.as_ref(), InferTy::Str) =>
            {
                true
            }
            (
                InferTy::Bool | InferTy::I32 | InferTy::I64 | InferTy::F64 | InferTy::String,
                InferTy::JsonValue,
            ) => true,
            (InferTy::Ref { is_mut: false, inner }, InferTy::JsonValue)
                if matches!(inner.as_ref(), InferTy::Str) =>
            {
                true
            }
            (InferTy::Vec(elem), InferTy::JsonValue) => self.supports_from(elem, &InferTy::JsonValue),
            (
                InferTy::Bool,
                InferTy::U8
                | InferTy::U16
                | InferTy::U32
                | InferTy::U64
                | InferTy::U128
                | InferTy::Usize
                | InferTy::I8
                | InferTy::I16
                | InferTy::I32
                | InferTy::I64
                | InferTy::I128
                | InferTy::Isize,
            ) => true,
            (InferTy::Char, InferTy::U32 | InferTy::U64 | InferTy::U128) => true,
            (
                InferTy::U8,
                InferTy::U16
                | InferTy::U32
                | InferTy::U64
                | InferTy::U128
                | InferTy::Usize
                | InferTy::I16
                | InferTy::I32
                | InferTy::I64
                | InferTy::I128
                | InferTy::Isize
                | InferTy::F32
                | InferTy::F64,
            ) => true,
            (
                InferTy::U16,
                InferTy::U32
                | InferTy::U64
                | InferTy::U128
                | InferTy::Usize
                | InferTy::I32
                | InferTy::I64
                | InferTy::I128
                | InferTy::F32
                | InferTy::F64,
            ) => true,
            (
                InferTy::U32,
                InferTy::U64 | InferTy::U128 | InferTy::I64 | InferTy::I128 | InferTy::F64,
            ) => true,
            (InferTy::U64, InferTy::U128 | InferTy::I128) => true,
            (
                InferTy::I8,
                InferTy::I16
                | InferTy::I32
                | InferTy::I64
                | InferTy::I128
                | InferTy::Isize
                | InferTy::F32
                | InferTy::F64,
            ) => true,
            (
                InferTy::I16,
                InferTy::I32
                | InferTy::I64
                | InferTy::I128
                | InferTy::Isize
                | InferTy::F32
                | InferTy::F64,
            ) => true,
            (InferTy::I32, InferTy::I64 | InferTy::I128 | InferTy::F64) => true,
            (InferTy::I64, InferTy::I128) | (InferTy::F32, InferTy::F64) => true,
            _ => self.raw.trait_impls.iter().any(|imp| {
                if imp.trait_target != ResolvedTraitTarget::Builtin(BuiltinTrait::From) {
                    return false;
                }
                let mut bindings = BTreeMap::new();
                if !self.match_raw_ty_bindings(&imp.self_ty, into, &mut bindings) {
                    return false;
                }
                let Some(src_pat) = imp.trait_args.first() else {
                    return false;
                };
                if !self.match_raw_ty_bindings(src_pat, from, &mut bindings) {
                    return false;
                }
                imp.generic_params.iter().all(|gp| {
                    let Some(bound_ty) = bindings.get(&gp.index) else {
                        return false;
                    };
                    gp.bounds.iter().all(|b| match b.trait_target {
                        ResolvedTraitTarget::Builtin(bt) => {
                            self.satisfies_builtin_trait(bound_ty, bt)
                        }
                        ResolvedTraitTarget::User(tid) => {
                            self.satisfies_user_trait(bound_ty, tid)
                        }
                        ResolvedTraitTarget::FnTrait(_) => false,
                    })
                })
            }),
        }
    }

    fn supports_cast(&self, from: &InferTy, to: &InferTy) -> bool {
        if matches!(from, InferTy::Error | InferTy::Never) || matches!(to, InferTy::Error) {
            return true;
        }
        if from == to && (from.is_numeric() || matches!(from, InferTy::Bool | InferTy::Char)) {
            return true;
        }
        if from.is_numeric() && to.is_numeric() {
            return true;
        }
        if *from == InferTy::Bool && to.is_integer() {
            return true;
        }
        if *from == InferTy::Char && to.is_integer() {
            return true;
        }
        if *from == InferTy::U8 && *to == InferTy::Char {
            return true;
        }
        if *from == InferTy::DiffTag && to.is_integer() {
            return true;
        }
        if let InferTy::Enum { id, .. } = from
            && to.is_integer()
            && self.raw.enums[id.0]
                .variants
                .iter()
                .all(|v| matches!(v.kind, RawStructKind::Unit))
        {
            return true;
        }
        false
    }
}

fn to_method_recv_kind(rk: ReceiverKind) -> MethodReceiverKind {
    match rk {
        ReceiverKind::None => MethodReceiverKind::None,
        ReceiverKind::Value => MethodReceiverKind::Value,
        ReceiverKind::Ref => MethodReceiverKind::Ref,
        ReceiverKind::RefMut => MethodReceiverKind::RefMut,
    }
}

fn first_pat_var(pat: &InferredPat) -> Option<usize> {
    match &pat.kind {
        InferredPatKind::Binding { var_id, .. } => Some(*var_id),
        InferredPatKind::Ref { pat: inner, .. } => first_pat_var(inner),
        _ => None,
    }
}

fn has_unresolved_var(ty: &InferTy) -> bool {
    match ty {
        InferTy::TyVar(_) | InferTy::IntVar(_) | InferTy::FloatVar(_) => true,
        InferTy::Slice(t)
        | InferTy::Array { elem: t, .. }
        | InferTy::Ref { inner: t, .. }
        | InferTy::Vec(t)
        | InferTy::Option(t)
        | InferTy::Box(t)
        | InferTy::Rc(t)
        | InferTy::Weak(t)
        | InferTy::RefCell(t)
        | InferTy::Cell(t)
        | InferTy::RefGuard { inner: t, .. }
        | InferTy::BTreeSet(t)
        | InferTy::HashSet(t)
        | InferTy::Range(t)
        | InferTy::RangeInclusive(t)
        | InferTy::Future(t) => has_unresolved_var(t),
        InferTy::Result { ok, err } => has_unresolved_var(ok) || has_unresolved_var(err),
        InferTy::BTreeMap { key, val }
        | InferTy::HashMap { key, val }
        | InferTy::MapEntry { key, val, .. } => has_unresolved_var(key) || has_unresolved_var(val),
        InferTy::Tuple(elems) => elems.iter().any(has_unresolved_var),
        InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => {
            args.iter().any(has_unresolved_var)
        }
        InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } => has_unresolved_var(item),
        InferTy::DynFn { params, ret, .. }
        | InferTy::ImplFn { params, ret, .. }
        | InferTy::FnPtr { params, ret }
        | InferTy::Closure { params, ret, .. } => {
            params.iter().any(has_unresolved_var) || has_unresolved_var(ret)
        }
        _ => false,
    }
}

fn numeric_int_info(ty: &InferTy) -> (usize, InferTy, bool) {
    match ty {
        InferTy::I8 => (1, InferTy::U8, true),
        InferTy::I16 => (2, InferTy::U16, true),
        InferTy::I32 => (4, InferTy::U32, true),
        InferTy::I64 => (8, InferTy::U64, true),
        InferTy::I128 => (16, InferTy::U128, true),
        InferTy::Isize => (8, InferTy::Usize, true),
        InferTy::U8 => (1, InferTy::U8, false),
        InferTy::U16 => (2, InferTy::U16, false),
        InferTy::U32 => (4, InferTy::U32, false),
        InferTy::U64 => (8, InferTy::U64, false),
        InferTy::U128 => (16, InferTy::U128, false),
        InferTy::Usize => (8, InferTy::Usize, false),
        _ => (4, InferTy::U32, false),
    }
}

fn lookup_numeric_assoc_const(bpath: &str) -> Option<(InferredLit, InferTy)> {
    let (ty_name, cname) = bpath.split_once("::")?;
    match ty_name {
        "f32" => {
            let v32 = match cname {
                "MIN" => f32::MIN,
                "MAX" => f32::MAX,
                "EPSILON" => f32::EPSILON,
                "MIN_POSITIVE" => f32::MIN_POSITIVE,
                "NAN" => f32::NAN,
                "INFINITY" => f32::INFINITY,
                "NEG_INFINITY" => f32::NEG_INFINITY,
                _ => return None,
            };
            return Some((
                InferredLit::Float {
                    val: v32 as f64,
                    val32: v32,
                },
                InferTy::F32,
            ));
        }
        "f64" => {
            let v64 = match cname {
                "MIN" => f64::MIN,
                "MAX" => f64::MAX,
                "EPSILON" => f64::EPSILON,
                "MIN_POSITIVE" => f64::MIN_POSITIVE,
                "NAN" => f64::NAN,
                "INFINITY" => f64::INFINITY,
                "NEG_INFINITY" => f64::NEG_INFINITY,
                _ => return None,
            };
            return Some((
                InferredLit::Float {
                    val: v64,
                    val32: v64 as f32,
                },
                InferTy::F64,
            ));
        }
        _ => {}
    }

    let (ity, bits, min_val, max_u, is_signed): (InferTy, u32, i128, u128, bool) = match ty_name {
        "i8" => (InferTy::I8, i8::BITS, i8::MIN as i128, i8::MAX as u128, true),
        "i16" => (InferTy::I16, i16::BITS, i16::MIN as i128, i16::MAX as u128, true),
        "i32" => (InferTy::I32, i32::BITS, i32::MIN as i128, i32::MAX as u128, true),
        "i64" => (InferTy::I64, i64::BITS, i64::MIN as i128, i64::MAX as u128, true),
        "i128" => (InferTy::I128, i128::BITS, i128::MIN, i128::MAX as u128, true),
        "isize" => (InferTy::Isize, 64, i64::MIN as i128, i64::MAX as u128, true),
        "u8" => (InferTy::U8, u8::BITS, 0, u8::MAX as u128, false),
        "u16" => (InferTy::U16, u16::BITS, 0, u16::MAX as u128, false),
        "u32" => (InferTy::U32, u32::BITS, 0, u32::MAX as u128, false),
        "u64" => (InferTy::U64, u64::BITS, 0, u64::MAX as u128, false),
        "u128" => (InferTy::U128, u128::BITS, 0, u128::MAX, false),
        "usize" => (InferTy::Usize, 64, 0, u64::MAX as u128, false),
        _ => return None,
    };

    match cname {
        "BITS" => Some((
            InferredLit::Int {
                val: bits as i128,
                raw_u128: bits as u128,
                is_neg: false,
            },
            InferTy::U32,
        )),
        "MIN" => Some((
            InferredLit::Int {
                val: min_val,
                raw_u128: min_val.unsigned_abs(),
                is_neg: is_signed,
            },
            ity,
        )),
        "MAX" => Some((
            InferredLit::Int {
                val: max_u as i128,
                raw_u128: max_u,
                is_neg: false,
            },
            ity,
        )),
        _ => None,
    }
}

fn lookup_numeric_assoc_fn(bpath: &str) -> Option<(Vec<InferTy>, InferTy)> {
    let (ty_name, fname) = bpath.split_once("::")?;
    if ty_name == "f32" || ty_name == "f64" {
        let (ft, bits_ty, byte_len) = if ty_name == "f32" {
            (InferTy::F32, InferTy::U32, 4usize)
        } else {
            (InferTy::F64, InferTy::U64, 8usize)
        };
        return match fname {
            "from_bits" => Some((vec![bits_ty], ft)),
            "from_le_bytes" | "from_be_bytes" | "from_ne_bytes" => Some((
                vec![InferTy::Array {
                    elem: Box::new(InferTy::U8),
                    len: byte_len,
                }],
                ft,
            )),
            "from" => Some((vec![InferTy::ImplInto(Box::new(ft.clone()))], ft)),
            _ => None,
        };
    }

    let (ity, byte_len) = match ty_name {
        "i8" => (InferTy::I8, 1usize),
        "i16" => (InferTy::I16, 2),
        "i32" => (InferTy::I32, 4),
        "i64" => (InferTy::I64, 8),
        "i128" => (InferTy::I128, 16),
        "isize" => (InferTy::Isize, 8),
        "u8" => (InferTy::U8, 1),
        "u16" => (InferTy::U16, 2),
        "u32" => (InferTy::U32, 4),
        "u64" => (InferTy::U64, 8),
        "u128" => (InferTy::U128, 16),
        "usize" => (InferTy::Usize, 8),
        _ => return None,
    };

    match fname {
        "from_le_bytes" | "from_be_bytes" | "from_ne_bytes" => Some((
            vec![InferTy::Array {
                elem: Box::new(InferTy::U8),
                len: byte_len,
            }],
            ity,
        )),
        "from_str_radix" => Some((
            vec![
                InferTy::Ref {
                    is_mut: false,
                    inner: Box::new(InferTy::Str),
                },
                InferTy::U32,
            ],
            InferTy::Result {
                ok: Box::new(ity),
                err: Box::new(InferTy::TineError),
            },
        )),
        "from" => Some((vec![InferTy::ImplInto(Box::new(ity.clone()))], ity)),
        _ => None,
    }
}

fn cx_field_disabled_help(field: &str) -> &'static str {
    match field {
        "repo" => {
            "this program uses cx.repo; run with --profile local or --repo <dir> (or use cx.vc under the default Wot profile)"
        }
        "vc" => {
            "this program uses cx.vc; run with --profile wot (the default) or --profile all"
        }
        "work" => {
            "this program uses cx.work; run with --profile wot, --profile local, or --work <dir>"
        }
        "agents" => {
            "this program uses cx.agents; run with --profile wot, --profile local, or --profile agents"
        }
        "judge" => {
            "this program uses cx.judge; run with --profile wot, --profile local, or --profile judge"
        }
        "exec" => {
            "this program uses cx.exec; run with --profile wot --allow-exec or --profile exec"
        }
        "transcript" => {
            "this program uses cx.transcript; run with --profile wot, --profile local, or --profile transcript"
        }
        "clock" => "this program uses cx.clock; run with --profile wot or --profile clock",
        "rand" => "this program uses cx.rand; run with --profile wot or --profile rand",
        _ => "enable this capability in the active capability profile or host grant configuration",
    }
}

const ITERATOR_METHOD_NAMES: &[&str] = &[
    "next",
    "map",
    "filter",
    "filter_map",
    "flat_map",
    "flatten",
    "enumerate",
    "zip",
    "chain",
    "take",
    "skip",
    "rev",
    "peekable",
    "copied",
    "cloned",
    "inspect",
    "fold",
    "sum",
    "count",
    "min",
    "max",
    "min_by_key",
    "max_by_key",
    "any",
    "all",
    "find",
    "position",
    "for_each",
    "last",
    "nth",
    "collect",
];

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

// Keep unused RawFnDef import used cleanly
fn _unused_raw_fn_def(_f: &RawFnDef) {}

fn validate_derive_field_bounds(
    raw: &ResolvedProgram,
    tcx: &mut TypeCtx,
    diags: &mut Vec<Diagnostic>,
) {
    let mut dummy_closures = Vec::new();
    let mut extra_diags = Vec::new();
    let mut dummy_caps = BTreeSet::new();
    {
        let mod_id = raw
            .structs
            .first()
            .map(|s| s.module_id)
            .or_else(|| raw.enums.first().map(|e| e.module_id))
            .unwrap_or(crate::resolve::ModuleId(0));
        let bc = BodyChecker::new(
            raw,
            tcx,
            &mut dummy_closures,
            diags,
            &mut dummy_caps,
            CapProfile::default(),
            mod_id,
            RawFnId(0),
            Vec::new(),
            None,
            InferTy::Unit,
            None,
            BTreeMap::new(),
        );
        for s in &raw.structs {
            for &d in &s.derives {
                let bt = BuiltinTrait::from_derive(d);
                match &s.kind {
                    RawStructKind::Named(fields) => {
                        for f in fields {
                            if !bc.satisfies_builtin_trait_derive(&f.ty, bt) {
                                extra_diags.push(Diagnostic::new(
                                    "T0108",
                                    format!(
                                        "cannot derive `{}` for `{}`: field `{}` of type `{}` does not implement `{}`",
                                        bt.name(),
                                        s.name,
                                        f.name,
                                        format_infer_ty(&f.ty),
                                        bt.name()
                                    ),
                                    f.span,
                                ));
                            }
                        }
                    }
                    RawStructKind::Tuple(elems) => {
                        for (idx, ty) in elems.iter().enumerate() {
                            if !bc.satisfies_builtin_trait_derive(ty, bt) {
                                extra_diags.push(Diagnostic::new(
                                    "T0108",
                                    format!(
                                        "cannot derive `{}` for `{}`: tuple field `{}` of type `{}` does not implement `{}`",
                                        bt.name(),
                                        s.name,
                                        idx,
                                        format_infer_ty(ty),
                                        bt.name()
                                    ),
                                    s.span,
                                ));
                            }
                        }
                    }
                    RawStructKind::Unit => {}
                }
            }
        }
        for e in &raw.enums {
            for &d in &e.derives {
                let bt = BuiltinTrait::from_derive(d);
                for v in &e.variants {
                    match &v.kind {
                        RawStructKind::Named(fields) => {
                            for f in fields {
                                if !bc.satisfies_builtin_trait_derive(&f.ty, bt) {
                                    extra_diags.push(Diagnostic::new(
                                        "T0108",
                                        format!(
                                            "cannot derive `{}` for `{}`: variant `{}` field `{}` of type `{}` does not implement `{}`",
                                            bt.name(),
                                            e.name,
                                            v.name,
                                            f.name,
                                            format_infer_ty(&f.ty),
                                            bt.name()
                                        ),
                                        f.span,
                                    ));
                                }
                            }
                        }
                        RawStructKind::Tuple(elems) => {
                            for ty in elems {
                                if !bc.satisfies_builtin_trait_derive(ty, bt) {
                                    extra_diags.push(Diagnostic::new(
                                        "T0108",
                                        format!(
                                            "cannot derive `{}` for `{}`: variant `{}` field of type `{}` does not implement `{}`",
                                            bt.name(),
                                            e.name,
                                            v.name,
                                            format_infer_ty(ty),
                                            bt.name()
                                        ),
                                        v.span,
                                    ));
                                }
                            }
                        }
                        RawStructKind::Unit => {}
                    }
                }
            }
        }
    }
    diags.extend(extra_diags);
}

fn validate_trait_impl_supertraits(
    raw: &ResolvedProgram,
    tcx: &mut TypeCtx,
    diags: &mut Vec<Diagnostic>,
) {
    let dummy_closures = Vec::new();
    let mut extra_diags = Vec::new();
    let mut bc_diags = Vec::new();
    let mut dummy_caps = BTreeSet::new();
    for imp in &raw.trait_impls {
        let ResolvedTraitTarget::Builtin(bt) = imp.trait_target else {
            continue;
        };
        let mut closures_clone = dummy_closures.clone();
        let bc = BodyChecker::new(
            raw,
            tcx,
            &mut closures_clone,
            &mut bc_diags,
            &mut dummy_caps,
            CapProfile::default(),
            imp.module_id,
            RawFnId(0),
            imp.generic_params.clone(),
            Some(imp.self_ty.clone()),
            InferTy::Unit,
            None,
            imp.assoc_types.clone(),
        );
        let required: &[BuiltinTrait] = match bt {
            BuiltinTrait::Error => &[BuiltinTrait::Display, BuiltinTrait::Debug],
            BuiltinTrait::Eq => &[BuiltinTrait::PartialEq],
            BuiltinTrait::Ord => &[BuiltinTrait::PartialOrd, BuiltinTrait::Eq],
            BuiltinTrait::DoubleEndedIterator => &[BuiltinTrait::Iterator],
            BuiltinTrait::ExactSizeIterator => &[BuiltinTrait::Iterator],
            _ => &[],
        };
        for &req in required {
            if !bc.satisfies_builtin_trait(&imp.self_ty, req) {
                extra_diags.push(Diagnostic::new(
                    "T0107",
                    format!(
                        "the trait bound `{}: {}` is not satisfied (required by `{}`)",
                        format_infer_ty(&imp.self_ty),
                        req.name(),
                        bt.name(),
                    ),
                    imp.span,
                ));
            }
        }
    }
    diags.extend(extra_diags);
}

fn binop_trait(op: BinOp) -> Option<(BuiltinTrait, &'static str)> {
    match op {
        BinOp::Add => Some((BuiltinTrait::Add, "add")),
        BinOp::Sub => Some((BuiltinTrait::Sub, "sub")),
        BinOp::Mul => Some((BuiltinTrait::Mul, "mul")),
        BinOp::Div => Some((BuiltinTrait::Div, "div")),
        BinOp::Rem => Some((BuiltinTrait::Rem, "rem")),
        BinOp::BitAnd => Some((BuiltinTrait::BitAnd, "bitand")),
        BinOp::BitOr => Some((BuiltinTrait::BitOr, "bitor")),
        BinOp::BitXor => Some((BuiltinTrait::BitXor, "bitxor")),
        BinOp::Shl => Some((BuiltinTrait::Shl, "shl")),
        BinOp::Shr => Some((BuiltinTrait::Shr, "shr")),
        _ => None,
    }
}

fn compound_assign_trait(op: BinOp) -> Option<(BuiltinTrait, &'static str)> {
    match op {
        BinOp::Add => Some((BuiltinTrait::AddAssign, "add_assign")),
        BinOp::Sub => Some((BuiltinTrait::SubAssign, "sub_assign")),
        BinOp::Mul => Some((BuiltinTrait::MulAssign, "mul_assign")),
        BinOp::Div => Some((BuiltinTrait::DivAssign, "div_assign")),
        BinOp::Rem => Some((BuiltinTrait::RemAssign, "rem_assign")),
        BinOp::BitAnd => Some((BuiltinTrait::BitAndAssign, "bitand_assign")),
        BinOp::BitOr => Some((BuiltinTrait::BitOrAssign, "bitor_assign")),
        BinOp::BitXor => Some((BuiltinTrait::BitXorAssign, "bitxor_assign")),
        BinOp::Shl => Some((BuiltinTrait::ShlAssign, "shl_assign")),
        BinOp::Shr => Some((BuiltinTrait::ShrAssign, "shr_assign")),
        _ => None,
    }
}

impl<'a> BodyChecker<'a> {
    fn find_user_iter_info(&self, ty: &InferTy) -> Option<(InferTy, bool)> {
        if !matches!(ty, InferTy::Struct { .. } | InferTy::Enum { .. }) {
            return None;
        }
        let imp = self.raw.trait_impls.iter().find(|imp| {
            imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::Iterator)
                && self.impl_matches_ty(&imp.self_ty, ty)
        })?;
        let owner_args = match ty {
            InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.as_slice(),
            _ => &[],
        };
        let item = imp
            .assoc_types
            .get("Item")
            .map(|t| substitute_infer_ty(t, owner_args, Some(ty)))
            .unwrap_or(InferTy::Error);
        let de = self.raw.trait_impls.iter().any(|d| {
            d.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::DoubleEndedIterator)
                && self.impl_matches_ty(&d.self_ty, ty)
        });
        Some((item, de))
    }

    fn find_user_into_iter_info(&self, ty: &InferTy) -> Option<(RawFnId, Vec<InferTy>, InferTy, InferTy)> {
        let imp = self.raw.trait_impls.iter().find(|imp| {
            imp.trait_target == ResolvedTraitTarget::Builtin(BuiltinTrait::IntoIterator)
                && self.impl_matches_ty(&imp.self_ty, ty)
                && imp.methods.contains_key("into_iter")
        })?;
        let inner = match ty {
            InferTy::Ref { inner, .. } => inner.as_ref(),
            other => other,
        };
        let owner_args = match inner {
            InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
            _ => Vec::new(),
        };
        let item = imp
            .assoc_types
            .get("Item")
            .map(|t| substitute_infer_ty(t, &owner_args, Some(ty)))
            .unwrap_or(InferTy::Error);
        let into_iter_ty = imp
            .assoc_types
            .get("IntoIter")
            .map(|t| substitute_infer_ty(t, &owner_args, Some(ty)))
            .unwrap_or(InferTy::Error);
        Some((imp.methods["into_iter"], owner_args, item, into_iter_ty))
    }

    fn coerce_into_iter(&mut self, expr: InferredExpr, span: Span) -> (InferredExpr, InferTy) {
        let ty_s = self.tcx.resolve_shallow(&expr.ty);
        if let Some((fid, owner_args, item, into_iter_ty)) = self.find_user_into_iter_info(&ty_s) {
            let fdef = &self.raw.fns[fid.0];
            let call = InferredExpr {
                kind: InferredExprKind::CallMethod {
                    receiver: Box::new(expr),
                    receiver_kind: to_method_recv_kind(fdef.receiver),
                    target: InferredMethodTarget::Fn {
                        fn_id: fid,
                        type_args: owner_args,
                    },
                    args: Vec::new(),
                },
                ty: into_iter_ty,
                span,
            };
            return (call, item);
        }
        let elem = self.iterator_elem_ty(&ty_s, span);
        (expr, elem)
    }

    fn unique_ops_rhs(&self, lhs_ty: &InferTy, tr: BuiltinTrait) -> Option<InferTy> {
        let matches: Vec<_> = self
            .raw
            .trait_impls
            .iter()
            .filter(|imp| {
                imp.trait_target == ResolvedTraitTarget::Builtin(tr)
                    && self.impl_matches_ty(&imp.self_ty, lhs_ty)
            })
            .collect();
        if matches.len() == 1 {
            let imp = matches[0];
            let owner_args = match lhs_ty {
                InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.as_slice(),
                _ => &[],
            };
            let rhs_pat = imp.trait_args.first().unwrap_or(&imp.self_ty);
            Some(substitute_infer_ty(rhs_pat, owner_args, Some(lhs_ty)))
        } else {
            None
        }
    }

    fn try_user_unary_op(
        &mut self,
        inner_out: &InferredExpr,
        ty: &InferTy,
        tr: BuiltinTrait,
        method: &str,
        span: Span,
    ) -> Option<InferredExpr> {
        let imp = self.raw.trait_impls.iter().find(|imp| {
            imp.trait_target == ResolvedTraitTarget::Builtin(tr)
                && self.impl_matches_ty(&imp.self_ty, ty)
                && imp.methods.contains_key(method)
        })?;
        let fid = imp.methods[method];
        let owner_args = match ty {
            InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
            _ => Vec::new(),
        };
        let out_ty = imp
            .assoc_types
            .get("Output")
            .map(|t| substitute_infer_ty(t, &owner_args, Some(ty)))
            .unwrap_or(ty.clone());
        let fdef = &self.raw.fns[fid.0];
        let recv = self.adapt_receiver(inner_out.clone(), fdef.receiver);
        Some(InferredExpr {
            kind: InferredExprKind::CallMethod {
                receiver: Box::new(recv),
                receiver_kind: to_method_recv_kind(fdef.receiver),
                target: InferredMethodTarget::Fn {
                    fn_id: fid,
                    type_args: owner_args,
                },
                args: Vec::new(),
            },
            ty: out_ty,
            span,
        })
    }

    fn select_ops_impl(
        &mut self,
        lhs_ty: &InferTy,
        tr: BuiltinTrait,
        method: &str,
        rhs_ty: &InferTy,
    ) -> Option<crate::resolve::RawTraitImpl> {
        let r_resolved = self.tcx.resolve_shallow(rhs_ty);
        let owner_args = match lhs_ty {
            InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.as_slice(),
            _ => &[],
        };
        let candidates: Vec<_> = self
            .raw
            .trait_impls
            .iter()
            .filter(|imp| {
                imp.trait_target == ResolvedTraitTarget::Builtin(tr)
                    && self.impl_matches_ty(&imp.self_ty, lhs_ty)
                    && imp.methods.contains_key(method)
            })
            .collect();
        if candidates.len() <= 1 {
            return candidates.into_iter().next().cloned();
        }
        if let Some(exact) = candidates.iter().copied().find(|imp| {
            let rhs_pat = imp.trait_args.first().unwrap_or(&imp.self_ty);
            let exp_rhs = substitute_infer_ty(rhs_pat, owner_args, Some(lhs_ty));
            exp_rhs == r_resolved
        }) {
            return Some(exact.clone());
        }
        candidates.into_iter().next().cloned()
    }

    fn try_user_binary_op(
        &mut self,
        lhs_out: &InferredExpr,
        lhs_ty: &InferTy,
        tr: BuiltinTrait,
        method: &str,
        rhs_out: InferredExpr,
        span: Span,
    ) -> Option<InferredExpr> {
        let imp = self.select_ops_impl(lhs_ty, tr, method, &rhs_out.ty)?;
        let fid = imp.methods[method];
        let owner_args = match lhs_ty {
            InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
            _ => Vec::new(),
        };
        let rhs_pat = imp.trait_args.first().unwrap_or(&imp.self_ty);
        let expected_rhs = substitute_infer_ty(rhs_pat, &owner_args, Some(lhs_ty));
        let rhs_coerced = self.coerce_expr(rhs_out, &expected_rhs);
        let out_ty = imp
            .assoc_types
            .get("Output")
            .map(|t| substitute_infer_ty(t, &owner_args, Some(lhs_ty)))
            .unwrap_or_else(|| self.tcx.fresh_var());
        let fdef = &self.raw.fns[fid.0];
        let recv = self.adapt_receiver(lhs_out.clone(), fdef.receiver);
        Some(InferredExpr {
            kind: InferredExprKind::CallMethod {
                receiver: Box::new(recv),
                receiver_kind: to_method_recv_kind(fdef.receiver),
                target: InferredMethodTarget::Fn {
                    fn_id: fid,
                    type_args: owner_args,
                },
                args: vec![rhs_coerced],
            },
            ty: out_ty,
            span,
        })
    }

    fn try_user_compound_assign(
        &mut self,
        lhs_out: &InferredExpr,
        lhs_ty: &InferTy,
        tr: BuiltinTrait,
        method: &str,
        rhs_out: InferredExpr,
        span: Span,
    ) -> Option<InferredExpr> {
        let imp = self.select_ops_impl(lhs_ty, tr, method, &rhs_out.ty)?;
        let fid = imp.methods[method];
        let owner_args = match lhs_ty {
            InferTy::Struct { args, .. } | InferTy::Enum { args, .. } => args.clone(),
            _ => Vec::new(),
        };
        let rhs_pat = imp.trait_args.first().unwrap_or(&imp.self_ty);
        let expected_rhs = substitute_infer_ty(rhs_pat, &owner_args, Some(lhs_ty));
        let rhs_coerced = self.coerce_expr(rhs_out, &expected_rhs);
        let recv = self.adapt_receiver(lhs_out.clone(), ReceiverKind::RefMut);
        Some(InferredExpr {
            kind: InferredExprKind::CallMethod {
                receiver: Box::new(recv),
                receiver_kind: MethodReceiverKind::RefMut,
                target: InferredMethodTarget::Fn {
                    fn_id: fid,
                    type_args: owner_args,
                },
                args: vec![rhs_coerced],
            },
            ty: InferTy::Unit,
            span,
        })
    }

    fn is_infer_ty_copy_prelim(&self, ty: &InferTy) -> bool {
        let resolved = self.tcx.peek_shallow(ty);
        match resolved {
            InferTy::TyVar(_) | InferTy::IntVar(_) | InferTy::FloatVar(_) => true,
            InferTy::Tuple(elems) => elems.iter().all(|e| self.is_infer_ty_copy_prelim(e)),
            InferTy::Array { elem, .. } => self.is_infer_ty_copy_prelim(&elem),
            other => self.satisfies_builtin_trait(&other, BuiltinTrait::Copy),
        }
    }

    fn inferred_block_consumes_var(&self, block: &InferredBlock, target: usize) -> bool {
        for st in &block.stmts {
            match st {
                InferredStmt::Let {
                    init, else_branch, ..
                } => {
                    if let Some(i) = init
                        && self.inferred_expr_consumes_var(i, target, true)
                    {
                        return true;
                    }
                    if let Some(eb) = else_branch
                        && self.inferred_block_consumes_var(eb, target)
                    {
                        return true;
                    }
                }
                InferredStmt::Expr { expr, has_semi } => {
                    let consume = *has_semi && !matches!(expr.kind, InferredExprKind::Var(_));
                    if self.inferred_expr_consumes_var(expr, target, consume) {
                        return true;
                    }
                }
            }
        }
        if let Some(tail) = &block.tail_expr {
            self.inferred_expr_consumes_var(tail, target, true)
        } else {
            false
        }
    }

    fn inferred_expr_consumes_var(
        &self,
        expr: &InferredExpr,
        target: usize,
        consume: bool,
    ) -> bool {
        match &expr.kind {
            InferredExprKind::Var(vid) => consume && *vid == target,
            InferredExprKind::Closure(cid) | InferredExprKind::AsyncBlock(cid) => {
                self.closures.get(cid.0).is_some_and(|cl| {
                    cl.captures
                        .iter()
                        .any(|c| c.outer_var == target && c.is_by_value)
                })
            }
            InferredExprKind::Tuple(es)
            | InferredExprKind::Array(es)
            | InferredExprKind::VecLit(es) => es
                .iter()
                .any(|e| self.inferred_expr_consumes_var(e, target, true)),
            InferredExprKind::ArrayRepeat { value, .. } => {
                self.inferred_expr_consumes_var(value, target, true)
            }
            InferredExprKind::VecRepeat { value, count } => {
                self.inferred_expr_consumes_var(value, target, true)
                    || self.inferred_expr_consumes_var(count, target, true)
            }
            InferredExprKind::StructLit { fields, rest, .. } => {
                fields
                    .iter()
                    .any(|(_, e)| self.inferred_expr_consumes_var(e, target, true))
                    || rest
                        .as_ref()
                        .is_some_and(|r| self.inferred_expr_consumes_var(r, target, false))
            }
            InferredExprKind::CapStructLit { fields, .. } => fields
                .iter()
                .any(|(_, e)| self.inferred_expr_consumes_var(e, target, true)),
            InferredExprKind::EnumVariantLit { fields, .. } => fields
                .iter()
                .any(|(_, e)| self.inferred_expr_consumes_var(e, target, true)),
            InferredExprKind::BuiltinVariantLit { fields, .. } => fields
                .iter()
                .any(|(_, e)| self.inferred_expr_consumes_var(e, target, true)),
            InferredExprKind::Field { base, .. } => {
                let field_ty = self.tcx.peek_shallow(&expr.ty);
                let field_copy = self.is_infer_ty_copy_prelim(&field_ty);
                self.inferred_expr_consumes_var(base, target, consume && !field_copy)
            }
            InferredExprKind::Index { base, index, .. } => {
                let elem_ty = self.tcx.peek_shallow(&expr.ty);
                let elem_copy = self.is_infer_ty_copy_prelim(&elem_ty);
                self.inferred_expr_consumes_var(base, target, consume && !elem_copy)
                    || self.inferred_expr_consumes_var(index, target, true)
            }
            InferredExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Deref => {
                    let inner_ty = self.tcx.peek_shallow(&inner.ty);
                    let out_ty = self.tcx.peek_shallow(&expr.ty);
                    let out_copy = self.is_infer_ty_copy_prelim(&out_ty);
                    self.inferred_expr_consumes_var(
                        inner,
                        target,
                        consume && !out_copy && matches!(inner_ty, InferTy::Box(_)),
                    )
                }
                _ => self.inferred_expr_consumes_var(inner, target, false),
            },
            InferredExprKind::Ref { .. } | InferredExprKind::AutoRef { .. } => false,
            InferredExprKind::AutoDeref(inner) => {
                let inner_ty = self.tcx.peek_shallow(&inner.ty);
                if matches!(inner_ty, InferTy::Ref { .. }) {
                    false
                } else {
                    self.inferred_expr_consumes_var(inner, target, consume)
                }
            }
            InferredExprKind::Unsize { expr: inner, .. }
            | InferredExprKind::Try { expr: inner, .. }
            | InferredExprKind::Await(inner) => {
                self.inferred_expr_consumes_var(inner, target, consume)
            }
            InferredExprKind::Cast { expr: inner, .. } => {
                self.inferred_expr_consumes_var(inner, target, true)
            }
            InferredExprKind::Binary { op, lhs, rhs } => {
                let c = !op.is_comparison();
                self.inferred_expr_consumes_var(lhs, target, c)
                    || self.inferred_expr_consumes_var(rhs, target, c)
            }
            InferredExprKind::Assign { value, .. } => {
                self.inferred_expr_consumes_var(value, target, true)
            }
            InferredExprKind::CallFn { args, .. } | InferredExprKind::CallBuiltin { args, .. } => {
                args.iter()
                    .any(|a| self.inferred_expr_consumes_var(a, target, true))
            }
            InferredExprKind::CallMethod {
                receiver,
                receiver_kind,
                target: mtarget,
                args,
            } => {
                let recv_consume = *receiver_kind == MethodReceiverKind::Value
                    && !matches!(
                        mtarget,
                        InferredMethodTarget::Builtin { method, .. } if method == "clone"
                    );
                self.inferred_expr_consumes_var(receiver, target, recv_consume)
                    || args
                        .iter()
                        .any(|a| self.inferred_expr_consumes_var(a, target, true))
            }
            InferredExprKind::CallClosure { callee, args, kind } => {
                let resolved_kind = kind.or_else(|| {
                    match self.tcx.peek_shallow(&callee.ty) {
                        InferTy::Closure { kind, .. } => Some(kind),
                        InferTy::FnPtr { .. } => Some(ClosureKind::Fn),
                        _ => None,
                    }
                });
                let callee_consume = resolved_kind == Some(ClosureKind::FnOnce);
                self.inferred_expr_consumes_var(callee, target, callee_consume)
                    || args
                        .iter()
                        .any(|a| self.inferred_expr_consumes_var(a, target, true))
            }
            InferredExprKind::Block(b) => self.inferred_block_consumes_var(b, target),
            InferredExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                self.inferred_expr_consumes_var(cond, target, false)
                    || self.inferred_block_consumes_var(then_branch, target)
                    || else_branch
                        .as_ref()
                        .is_some_and(|e| self.inferred_expr_consumes_var(e, target, true))
            }
            InferredExprKind::IfLet {
                scrutinee,
                then_branch,
                else_branch,
                ..
            } => {
                self.inferred_expr_consumes_var(scrutinee, target, false)
                    || self.inferred_block_consumes_var(then_branch, target)
                    || else_branch
                        .as_ref()
                        .is_some_and(|e| self.inferred_expr_consumes_var(e, target, true))
            }
            InferredExprKind::Let { scrutinee, .. } => {
                self.inferred_expr_consumes_var(scrutinee, target, false)
            }
            InferredExprKind::Match { scrutinee, arms } => {
                self.inferred_expr_consumes_var(scrutinee, target, false)
                    || arms.iter().any(|arm| {
                        arm.guard
                            .as_ref()
                            .is_some_and(|g| self.inferred_expr_consumes_var(g, target, false))
                            || self.inferred_expr_consumes_var(&arm.body, target, true)
                    })
            }
            InferredExprKind::While { cond, body, .. } => {
                self.inferred_expr_consumes_var(cond, target, false)
                    || self.inferred_block_consumes_var(body, target)
            }
            InferredExprKind::WhileLet {
                scrutinee, body, ..
            } => {
                self.inferred_expr_consumes_var(scrutinee, target, false)
                    || self.inferred_block_consumes_var(body, target)
            }
            InferredExprKind::Loop { body, .. } => self.inferred_block_consumes_var(body, target),
            InferredExprKind::For { iter, body, .. } => {
                self.inferred_expr_consumes_var(iter, target, true)
                    || self.inferred_block_consumes_var(body, target)
            }
            InferredExprKind::Break { value, .. } | InferredExprKind::Return { value } => value
                .as_ref()
                .is_some_and(|v| self.inferred_expr_consumes_var(v, target, true)),
            InferredExprKind::Matches { expr: inner, guard, .. } => {
                self.inferred_expr_consumes_var(inner, target, false)
                    || guard
                        .as_ref()
                        .is_some_and(|g| self.inferred_expr_consumes_var(g, target, false))
            }
            InferredExprKind::Assert { cond, .. } => {
                self.inferred_expr_consumes_var(cond, target, false)
            }
            InferredExprKind::AssertEq { left, right, .. } => {
                self.inferred_expr_consumes_var(left, target, false)
                    || self.inferred_expr_consumes_var(right, target, false)
            }
            InferredExprKind::AssertMatches { expr: inner, guard, .. } => {
                self.inferred_expr_consumes_var(inner, target, false)
                    || guard
                        .as_ref()
                        .is_some_and(|g| self.inferred_expr_consumes_var(g, target, false))
            }
            InferredExprKind::Range { start, end, .. } => {
                start
                    .as_ref()
                    .is_some_and(|s| self.inferred_expr_consumes_var(s, target, true))
                    || end
                        .as_ref()
                        .is_some_and(|e| self.inferred_expr_consumes_var(e, target, true))
            }
            _ => false,
        }
    }
}

fn max_infer_ty_generic_idx(ty: &InferTy) -> Option<usize> {
    match ty {
        InferTy::GenericParam { index, .. } => Some(*index),
        InferTy::Slice(t)
        | InferTy::Array { elem: t, .. }
        | InferTy::Ref { inner: t, .. }
        | InferTy::Vec(t)
        | InferTy::Option(t)
        | InferTy::Box(t)
        | InferTy::Rc(t)
        | InferTy::Weak(t)
        | InferTy::RefCell(t)
        | InferTy::Cell(t)
        | InferTy::RefGuard { inner: t, .. }
        | InferTy::BTreeSet(t)
        | InferTy::HashSet(t)
        | InferTy::Range(t)
        | InferTy::RangeInclusive(t)
        | InferTy::Future(t)
        | InferTy::ImplInto(t)
        | InferTy::Iterator { item: t, .. }
        | InferTy::ImplIter { item: t, .. } => max_infer_ty_generic_idx(t),
        InferTy::Result { ok, err } => {
            max_infer_ty_generic_idx(ok).into_iter().chain(max_infer_ty_generic_idx(err)).max()
        }
        InferTy::BTreeMap { key, val }
        | InferTy::HashMap { key, val }
        | InferTy::MapEntry { key, val, .. } => {
            max_infer_ty_generic_idx(key).into_iter().chain(max_infer_ty_generic_idx(val)).max()
        }
        InferTy::Tuple(elems) | InferTy::Struct { args: elems, .. } | InferTy::Enum { args: elems, .. } => {
            elems.iter().filter_map(max_infer_ty_generic_idx).max()
        }
        InferTy::FnPtr { params, ret }
        | InferTy::DynFn { params, ret, .. }
        | InferTy::ImplFn { params, ret, .. } => params
            .iter()
            .filter_map(max_infer_ty_generic_idx)
            .chain(max_infer_ty_generic_idx(ret))
            .max(),
        _ => None,
    }
}
