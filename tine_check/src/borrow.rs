use std::collections::{BTreeMap, BTreeSet};
use tine_syntax::Span;
use tine_syntax::ast::UnaryOp;

use crate::diag::Diagnostic;
use crate::hir::{
    CaptureMode, CheckedBlock, CheckedClosure, CheckedEnum, CheckedExpr, CheckedExprKind,
    CheckedFn, CheckedPat, CheckedPatKind, CheckedProgram, CheckedStmt, CheckedStruct,
    CheckedTrait, CheckedTy, ClosureId, ClosureKind, MethodReceiverKind, MethodTarget,
    UnsizeKind, VarId,
};
use crate::types::is_checked_ty_copy;

/// Runs local borrow checking (`T0201`–`T0205`) across all functions and closures
/// in `program`.
pub fn borrow_check_program(program: &CheckedProgram, diags: &mut Vec<Diagnostic>) {
    let mut checker = BorrowChecker {
        structs: &program.structs,
        enums: &program.enums,
        traits: &program.traits,
        closures: &program.closures,
        closure_non_static_captures: BTreeMap::new(),
        closure_actual_kind: BTreeMap::new(),
        diags,
    };
    for func in &program.functions {
        checker.check_fn(func);
    }
}

struct BorrowChecker<'a> {
    structs: &'a [CheckedStruct],
    enums: &'a [CheckedEnum],
    traits: &'a [CheckedTrait],
    closures: &'a [CheckedClosure],
    closure_non_static_captures: BTreeMap<ClosureId, Vec<String>>,
    closure_actual_kind: BTreeMap<ClosureId, ClosureKind>,
    diags: &'a mut Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    root: VarId,
    proj: Vec<PlaceElem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PlaceElem {
    Field(String),
    Deref,
    Index,
}

impl Place {
    fn overlaps(&self, other: &Place) -> bool {
        if self.root != other.root {
            return false;
        }
        let min_len = self.proj.len().min(other.proj.len());
        for i in 0..min_len {
            match (&self.proj[i], &other.proj[i]) {
                (PlaceElem::Field(a), PlaceElem::Field(b)) if a != b => return false,
                (PlaceElem::Field(_), PlaceElem::Field(_)) => {}
                (PlaceElem::Deref, PlaceElem::Deref) => {}
                (PlaceElem::Index, PlaceElem::Index) => {}
                _ => return true,
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
enum InitState {
    Init,
    Uninit,
    MaybeInit,
    Moved(Span),
    MaybeMoved(Span),
    PartialMoved(BTreeMap<String, Span>),
}

#[derive(Debug, Clone)]
struct BorrowOrigin {
    place: Place,
    is_mut: bool,
    owner_scope: usize,
    is_self_rooted: bool,
}

#[derive(Debug, Clone)]
struct ActiveBorrow {
    holder: Option<VarId>,
    origin: BorrowOrigin,
    /// Borrow is active until sequence > `end_seq` (or until `owner_scope` ends if `holder` is None).
    end_seq: usize,
    /// Two-phase mutable borrow reservation (conflicts with `&mut` borrows during arg evaluation).
    reserved: bool,
}

#[derive(Debug, Clone)]
struct LocalInfo<'a> {
    name: &'a str,
    ty: &'a CheckedTy,
    is_mut: bool,
    scope_depth: usize,
    is_copy: bool,
    init: InitState,
    borrows_held: Vec<BorrowOrigin>,
}

#[derive(Clone)]
struct FlowState<'a> {
    locals: BTreeMap<VarId, LocalInfo<'a>>,
    active_borrows: Vec<ActiveBorrow>,
    diverged: bool,
}

impl<'a> FlowState<'a> {
    fn prune_expired(&mut self, cur_seq: usize) {
        self.active_borrows.retain(|b| cur_seq <= b.end_seq);
    }
}

struct FnBorrowCtx<'a, 'b> {
    checker: &'a mut BorrowChecker<'b>,
    state: FlowState<'b>,
    last_use: BTreeMap<VarId, usize>,
    expr_seq: BTreeMap<usize, usize>,
    cur_seq: usize,
    scope_depth: usize,
    self_var: Option<VarId>,
    check_self_return: bool,
    loop_stack: Vec<LoopEnv>,
    capture_vars: BTreeSet<VarId>,
    moved_non_copy_capture: bool,
}

struct LoopEnv {
    label: Option<String>,
    outer_vars: BTreeSet<VarId>,
    continue_moved: BTreeMap<VarId, Span>,
}

impl<'a> BorrowChecker<'a> {
    fn check_fn(&mut self, func: &'a CheckedFn) {
        let mut last_use = BTreeMap::new();
        let mut expr_seq = BTreeMap::new();
        let mut declared = BTreeSet::new();
        let mut pvars = Vec::new();
        for p in &func.params {
            pvars.clear();
            FnBorrowCtx::pat_var_ids(&p.pat, &mut pvars);
            for vid in &pvars {
                declared.insert(*vid);
            }
            declared.insert(p.var_id);
        }
        let mut seq_counter = 0usize;
        compute_block_last_use(
            &func.body,
            self.closures,
            &mut seq_counter,
            &mut expr_seq,
            &mut last_use,
            &mut declared,
        );

        let mut locals = BTreeMap::new();
        let mut self_var = None;
        for p in &func.params {
            let is_copy = is_checked_ty_copy(&p.ty, self.structs, self.enums);
            if p.name == "self" && self_var.is_none() {
                self_var = Some(p.var_id);
            }
            locals.insert(
                p.var_id,
                LocalInfo {
                    name: p.name.as_str(),
                    ty: &p.ty,
                    is_mut: p.is_mut,
                    scope_depth: 0,
                    is_copy,
                    init: InitState::Init,
                    borrows_held: Vec::new(),
                },
            );
        }
        for l in &func.locals {
            if locals.contains_key(&l.id) {
                continue;
            }
            let is_copy = is_checked_ty_copy(&l.ty, self.structs, self.enums);
            locals.insert(
                l.id,
                LocalInfo {
                    name: l.name.as_str(),
                    ty: &l.ty,
                    is_mut: l.is_mut,
                    scope_depth: 1,
                    is_copy,
                    init: InitState::Uninit,
                    borrows_held: Vec::new(),
                },
            );
        }

        let is_ref_self = func
            .params
            .first()
            .is_some_and(|p| p.name == "self" && matches!(p.ty, CheckedTy::Ref { .. }));
        let check_self_return = is_ref_self && func.ret_ty.contains_ref();

        let mut ctx = FnBorrowCtx {
            checker: self,
            state: FlowState {
                locals,
                active_borrows: Vec::new(),
                diverged: false,
            },
            last_use,
            expr_seq,
            cur_seq: 0,
            scope_depth: 1,
            self_var,
            check_self_return,
            loop_stack: Vec::new(),
            capture_vars: BTreeSet::new(),
            moved_non_copy_capture: false,
        };

        for p in &func.params {
            let init_origin = if self_var == Some(p.var_id) || matches!(p.ty, CheckedTy::Ref { .. }) {
                vec![BorrowOrigin {
                    place: Place {
                        root: p.var_id,
                        proj: Vec::new(),
                    },
                    is_mut: matches!(p.ty, CheckedTy::Ref { is_mut: true, .. }),
                    owner_scope: 0,
                    is_self_rooted: self_var == Some(p.var_id),
                }]
            } else {
                Vec::new()
            };
            ctx.bind_pat(&p.pat, init_origin, 0);
        }

        let tail_origins = ctx.visit_block(&func.body);
        if ctx.check_self_return && !ctx.state.diverged && func.body.tail_expr.is_some() {
            ctx.verify_self_rooted_return(&tail_origins, func.body.span);
        }
    }
}

impl<'a, 'b> FnBorrowCtx<'a, 'b> {
    fn advance_seq_for(&mut self, expr: &CheckedExpr) -> usize {
        let addr = expr as *const CheckedExpr as usize;
        if let Some(&s) = self.expr_seq.get(&addr) {
            self.cur_seq = s;
        }
        self.state.prune_expired(self.cur_seq);
        self.cur_seq
    }

    fn emit(&mut self, code: &str, msg: impl Into<String>, span: Span, help: impl Into<String>) {
        self.checker
            .diags
            .push(Diagnostic::new(code, msg, span).with_help(help));
    }

    fn var_end_seq(&self, id: VarId) -> usize {
        self.last_use.get(&id).copied().unwrap_or(self.cur_seq)
    }

    fn bind_pat(&mut self, pat: &CheckedPat, incoming_origins: Vec<BorrowOrigin>, scope: usize) {
        match &pat.kind {
            CheckedPatKind::Binding {
                var_id,
                is_mut,
                by_ref,
                subpat,
                ..
            } => {
                if let Some(info) = self.state.locals.get_mut(var_id) {
                    info.is_mut = *is_mut;
                    info.scope_depth = scope;
                    info.init = InitState::Init;
                    if !incoming_origins.is_empty() {
                        info.borrows_held = incoming_origins.clone();
                    }
                }
                if by_ref.is_some() && !incoming_origins.is_empty() {
                    let end = self.var_end_seq(*var_id);
                    for orig in &incoming_origins {
                        self.state.active_borrows.push(ActiveBorrow {
                            holder: Some(*var_id),
                            origin: orig.clone(),
                            end_seq: end,
                            reserved: false,
                        });
                    }
                }
                if let Some(sp) = subpat {
                    self.bind_pat(sp, incoming_origins, scope);
                }
            }
            CheckedPatKind::Tuple(elems) | CheckedPatKind::Slice(elems) => {
                for p in elems {
                    self.bind_pat(p, incoming_origins.clone(), scope);
                }
            }
            CheckedPatKind::Struct { fields, .. } => {
                for (_, p) in fields {
                    self.bind_pat(p, incoming_origins.clone(), scope);
                }
            }
            CheckedPatKind::CapStruct { fields, .. } => {
                for (_, p) in fields {
                    self.bind_pat(p, incoming_origins.clone(), scope);
                }
            }
            CheckedPatKind::EnumVariant { fields, .. } => {
                for (_, p) in fields {
                    self.bind_pat(p, incoming_origins.clone(), scope);
                }
            }
            CheckedPatKind::BuiltinVariant { fields, .. } => {
                for (_, p) in fields {
                    self.bind_pat(p, incoming_origins.clone(), scope);
                }
            }
            CheckedPatKind::Or(alts) => {
                if let Some(first) = alts.first() {
                    self.bind_pat(first, incoming_origins.clone(), scope);
                }
                for alt in alts.iter().skip(1) {
                    self.bind_pat(alt, incoming_origins.clone(), scope);
                }
            }
            CheckedPatKind::Ref { pat: inner, .. } => {
                self.bind_pat(inner, incoming_origins, scope);
            }
            CheckedPatKind::Wildcard
            | CheckedPatKind::Lit { .. }
            | CheckedPatKind::Rest
            | CheckedPatKind::Range { .. } => {}
        }
    }

    fn pat_var_ids(pat: &CheckedPat, out: &mut Vec<VarId>) {
        match &pat.kind {
            CheckedPatKind::Binding { var_id, subpat, .. } => {
                out.push(*var_id);
                if let Some(sp) = subpat {
                    Self::pat_var_ids(sp, out);
                }
            }
            CheckedPatKind::Tuple(elems) | CheckedPatKind::Slice(elems) => {
                for p in elems {
                    Self::pat_var_ids(p, out);
                }
            }
            CheckedPatKind::Struct { fields, .. } | CheckedPatKind::EnumVariant { fields, .. } => {
                for (_, p) in fields {
                    Self::pat_var_ids(p, out);
                }
            }
            CheckedPatKind::CapStruct { fields, .. } => {
                for (_, p) in fields {
                    Self::pat_var_ids(p, out);
                }
            }
            CheckedPatKind::BuiltinVariant { fields, .. } => {
                for (_, p) in fields {
                    Self::pat_var_ids(p, out);
                }
            }
            CheckedPatKind::Or(alts) => {
                if let Some(first) = alts.first() {
                    Self::pat_var_ids(first, out);
                }
            }
            CheckedPatKind::Ref { pat: inner, .. } => Self::pat_var_ids(inner, out),
            _ => {}
        }
    }

    fn check_pat_conflicts(&mut self, pat: &CheckedPat, scrut_place: Option<&Place>) {
        let Some(place) = scrut_place else {
            return;
        };
        if let Some(mut is_mut_borrow) = pat_binds_by_ref(pat) {
            if let CheckedPatKind::Ref { is_mut, .. } = &pat.kind {
                is_mut_borrow = *is_mut;
            }
            self.check_borrow_conflict(place, is_mut_borrow, pat.span);
        }
    }

    fn visit_block(&mut self, block: &CheckedBlock) -> Vec<BorrowOrigin> {
        self.scope_depth += 1;
        let block_scope = self.scope_depth;
        let mut tail_origins = Vec::new();

        for stmt in &block.stmts {
            if self.state.diverged {
                // Still advance seq deterministically? Better: compute_block_last_use matches AST order;
                // we still check statements so diagnostics aren't hidden, or skip unreachable move checks.
            }
            match stmt {
                CheckedStmt::Let(ls) => {
                    let init_origins = if let Some(init) = &ls.init {
                        let scrut_place = extract_place(init);
                        let origins = self.visit_expr(init, scrut_requires_move(&ls.pat, &init.ty));
                        self.check_pat_conflicts(&ls.pat, scrut_place.as_ref());
                        if let Some(eb) = &ls.else_branch {
                            let pre_else = self.state.clone();
                            let _ = self.visit_block(eb);
                            // `else` diverges, so restore pre-else state before binding `ls.pat`
                            self.state = pre_else;
                        }
                        origins
                    } else {
                        Vec::new()
                    };

                    if ls.init.is_some() {
                        // Check T0203: borrow in `init` cannot outlive owner scope relative to `ls.pat`
                        self.check_outlives_scope(&init_origins, block_scope, ls.span);
                        self.bind_pat(&ls.pat, init_origins.clone(), block_scope);
                        // Register active borrows for newly bound ref variables
                        let mut bound_vars = Vec::new();
                        Self::pat_var_ids(&ls.pat, &mut bound_vars);
                        if !init_origins.is_empty() {
                            for vid in bound_vars {
                                let end = self.var_end_seq(vid);
                                if let Some(info) = self.state.locals.get_mut(&vid) {
                                    info.borrows_held = init_origins.clone();
                                }
                                for orig in &init_origins {
                                    self.state.active_borrows.push(ActiveBorrow {
                                        holder: Some(vid),
                                        origin: orig.clone(),
                                        end_seq: end,
                                        reserved: false,
                                    });
                                }
                            }
                        }
                    } else {
                        // Uninitialized `let x;`
                        let mut bound_vars = Vec::new();
                        Self::pat_var_ids(&ls.pat, &mut bound_vars);
                        for vid in bound_vars {
                            if let Some(info) = self.state.locals.get_mut(&vid) {
                                info.scope_depth = block_scope;
                                info.init = InitState::Uninit;
                            }
                        }
                    }
                }
                CheckedStmt::Expr { expr, .. } => {
                    let _ = self.visit_expr(expr, false);
                }
            }
        }

        if let Some(tail) = &block.tail_expr {
            tail_origins = self.visit_expr(tail, true);
            // If tail yields a borrow of a local created inside this block scope, check T0203!
            if block.ty.contains_ref()
                || (!tail_origins.is_empty() && matches!(block.ty, CheckedTy::Iterator { .. }))
            {
                self.check_outlives_scope(&tail_origins, block_scope.saturating_sub(1), block.span);
            }
        }

        // Clean up active borrows owned by or held by variables in `block_scope`
        self.state.active_borrows.retain(|b| b.origin.owner_scope < block_scope);
        self.scope_depth -= 1;
        tail_origins
    }

    fn check_outlives_scope(
        &mut self,
        origins: &[BorrowOrigin],
        target_scope: usize,
        span: Span,
    ) {
        for orig in origins {
            if orig.owner_scope > target_scope {
                let name = self
                    .state
                    .locals
                    .get(&orig.place.root)
                    .map(|l| l.name)
                    .unwrap_or("local");
                self.emit(
                    "T0203",
                    format!("`{name}` does not live long enough; borrowed value cannot outlive its owner scope"),
                    span,
                    "declare the owned value in an outer scope or return an owned clone instead of a reference",
                );
                break;
            }
        }
    }

    fn verify_self_rooted_return(&mut self, origins: &[BorrowOrigin], span: Span) {
        for orig in origins {
            if !orig.is_self_rooted {
                let name = self
                    .state
                    .locals
                    .get(&orig.place.root)
                    .map(|l| l.name)
                    .unwrap_or("local");
                self.emit(
                    "T0205",
                    format!(
                        "`&self`/`&mut self` method cannot return reference derived from `{name}`"
                    ),
                    span,
                    "returned references from `&self`/`&mut self` methods must borrow a field or projection of `self`",
                );
                break;
            }
        }
    }

    fn check_place_readable(&mut self, place: &Place, span: Span) {
        let Some(info) = self.state.locals.get(&place.root).cloned() else {
            return;
        };
        match &info.init {
            InitState::Uninit | InitState::MaybeInit => {
                self.emit(
                    "T0201",
                    format!("use of possibly-uninitialized variable `{}`", info.name),
                    span,
                    format!("initialize `{}` before reading it", info.name),
                );
                return;
            }
            InitState::Moved(_) | InitState::MaybeMoved(_) => {
                self.emit(
                    "T0201",
                    format!("use of moved value `{}`", info.name),
                    span,
                    format!("clone `{}` before moving it, or borrow with `&{}`", info.name, info.name),
                );
                return;
            }
            InitState::PartialMoved(fields) => {
                if place.proj.is_empty() {
                    self.emit(
                        "T0201",
                        format!("use of partially moved value `{}`", info.name),
                        span,
                        format!("clone fields of `{}` instead of moving them", info.name),
                    );
                    return;
                }
                if let Some(PlaceElem::Field(f)) = place.proj.first()
                    && fields.contains_key(f)
                {
                    self.emit(
                        "T0201",
                        format!("use of moved field `{}.{}`", info.name, f),
                        span,
                        "clone the field value instead of moving it",
                    );
                    return;
                }
            }
            InitState::Init => {}
        }

        // Reading `place` conflicts with any active `&mut` borrow overlapping `place`.
        for b in &self.state.active_borrows {
            if !b.reserved && b.origin.is_mut && b.origin.place.overlaps(place) {
                self.emit(
                    "T0202",
                    format!(
                        "cannot use `{}` because it is mutably borrowed",
                        info.name
                    ),
                    span,
                    "finish using the `&mut` borrow before reading the value again",
                );
                break;
            }
        }
    }

    fn check_borrow_conflict(&mut self, place: &Place, is_mut: bool, span: Span) {
        let name = self
            .state
            .locals
            .get(&place.root)
            .map(|l| l.name)
            .unwrap_or("value");

        for b in &self.state.active_borrows {
            if b.reserved && !is_mut {
                continue;
            }
            if !b.origin.place.overlaps(place) {
                continue;
            }
            if is_mut && b.origin.is_mut {
                self.emit(
                    "T0202",
                    format!("cannot borrow `{name}` as mutable more than once at a time"),
                    span,
                    "ensure the previous mutable borrow is no longer used before taking another `&mut` borrow",
                );
                break;
            } else if is_mut && !b.origin.is_mut {
                self.emit(
                    "T0202",
                    format!("cannot borrow `{name}` as mutable because it is also borrowed as immutable"),
                    span,
                    "drop or finish using the immutable borrow before borrowing mutably",
                );
                break;
            } else if !is_mut && b.origin.is_mut {
                self.emit(
                    "T0202",
                    format!("cannot borrow `{name}` as immutable because it is also borrowed as mutable"),
                    span,
                    "finish using the mutable borrow before borrowing immutably",
                );
                break;
            }
        }
    }

    fn check_place_mutable(&mut self, place: &Place, span: Span, allow_uninit_assign: bool) {
        let Some(info) = self.state.locals.get(&place.root).cloned() else {
            return;
        };
        if allow_uninit_assign && place.proj.is_empty() && matches!(info.init, InitState::Uninit) {
            return;
        }
        let mut mut_ok = info.is_mut;
        let mut cur_ty = info.ty.clone();
        for elem in &place.proj {
            match elem {
                PlaceElem::Deref => match cur_ty {
                    CheckedTy::Ref { is_mut, inner } => {
                        mut_ok = is_mut;
                        cur_ty = *inner;
                    }
                    CheckedTy::RefGuard { mut_borrow, inner } => {
                        if !mut_borrow {
                            mut_ok = false;
                        }
                        cur_ty = *inner;
                    }
                    CheckedTy::Rc(inner) => {
                        mut_ok = false;
                        cur_ty = *inner;
                    }
                    CheckedTy::Box(inner) => {
                        cur_ty = *inner;
                    }
                    _ => {}
                },
                PlaceElem::Field(name) => {
                    loop {
                        match cur_ty {
                            CheckedTy::Ref { is_mut, inner } => {
                                mut_ok = is_mut;
                                cur_ty = *inner;
                            }
                            CheckedTy::RefGuard { mut_borrow, inner } => {
                                if !mut_borrow {
                                    mut_ok = false;
                                }
                                cur_ty = *inner;
                            }
                            CheckedTy::Rc(inner) => {
                                mut_ok = false;
                                cur_ty = *inner;
                            }
                            CheckedTy::Box(inner) => {
                                cur_ty = *inner;
                            }
                            _ => break,
                        }
                    }
                    cur_ty = field_ty_of(&cur_ty, name, self.checker.structs);
                }
                PlaceElem::Index => {
                    loop {
                        match cur_ty {
                            CheckedTy::Ref { is_mut, inner } => {
                                mut_ok = is_mut;
                                cur_ty = *inner;
                            }
                            CheckedTy::RefGuard { mut_borrow, inner } => {
                                if !mut_borrow {
                                    mut_ok = false;
                                }
                                cur_ty = *inner;
                            }
                            CheckedTy::Rc(inner) => {
                                mut_ok = false;
                                cur_ty = *inner;
                            }
                            CheckedTy::Box(inner) => {
                                cur_ty = *inner;
                            }
                            _ => break,
                        }
                    }
                    cur_ty = index_elem_ty(&cur_ty);
                }
            }
        }
        if !mut_ok {
            let reason = if matches!(info.ty, CheckedTy::Ref { is_mut: false, .. }) {
                format!("cannot mutate through immutable reference `{}`", info.name)
            } else {
                format!("cannot mutate immutable binding `{}`", info.name)
            };
            self.emit(
                "T0204",
                reason,
                span,
                format!("declare `{}` as `let mut` or use `&mut`", info.name),
            );
        }
    }

    fn move_place(&mut self, place: &Place, ty: &CheckedTy, span: Span) {
        if is_checked_ty_copy(ty, self.checker.structs, self.checker.enums) {
            self.check_place_readable(place, span);
            return;
        }
        if self.capture_vars.contains(&place.root) {
            self.moved_non_copy_capture = true;
        }
        // Moving behind Deref or Index of non-Copy value is invalid unless moving out of Box
        let Some(info) = self.state.locals.get(&place.root).cloned() else {
            return;
        };
        if !place.proj.is_empty() {
            let mut cur_ty = info.ty;
            let mut behind_ref_or_index = false;
            for elem in &place.proj {
                match elem {
                    PlaceElem::Deref => {
                        if matches!(
                            cur_ty,
                            CheckedTy::Ref { .. }
                                | CheckedTy::Rc(_)
                                | CheckedTy::RefGuard { .. }
                        ) {
                            behind_ref_or_index = true;
                            break;
                        }
                        if let CheckedTy::Box(inner) = cur_ty {
                            cur_ty = inner;
                        }
                    }
                    PlaceElem::Index => {
                        behind_ref_or_index = true;
                        break;
                    }
                    PlaceElem::Field(_) => {}
                }
            }
            if behind_ref_or_index {
                self.emit(
                    "T0201",
                    format!("cannot move out of `{}` which is behind a reference or index", info.name),
                    span,
                    "clone the element or borrow it with `&` instead of moving",
                );
                return;
            }
        }

        self.check_place_readable(place, span);
        // Cannot move while borrowed!
        for b in &self.state.active_borrows {
            if b.origin.place.overlaps(place) {
                self.emit(
                    "T0202",
                    format!("cannot move out of `{}` because it is borrowed", info.name),
                    span,
                    "stop using the reference before moving the value, or `.clone()` instead",
                );
                break;
            }
        }

        if let Some(info_mut) = self.state.locals.get_mut(&place.root) {
            if place.proj.is_empty() {
                info_mut.init = InitState::Moved(span);
            } else if let Some(PlaceElem::Field(fname)) = place.proj.first() {
                match &mut info_mut.init {
                    InitState::Init => {
                        let mut m = BTreeMap::new();
                        m.insert(fname.clone(), span);
                        info_mut.init = InitState::PartialMoved(m);
                    }
                    InitState::PartialMoved(m) => {
                        m.insert(fname.clone(), span);
                    }
                    _ => {}
                }
            }
        }
    }

    fn borrow_place_origin(&mut self, expr: &CheckedExpr) -> Vec<BorrowOrigin> {
        match &expr.kind {
            CheckedExprKind::Var(vid) => {
                if let Some(info) = self.state.locals.get(vid) {
                    if !info.borrows_held.is_empty() {
                        return info.borrows_held.clone();
                    }
                    let is_self = self.self_var == Some(*vid);
                    if is_self {
                        return vec![BorrowOrigin {
                            place: Place {
                                root: *vid,
                                proj: Vec::new(),
                            },
                            is_mut: matches!(info.ty, CheckedTy::Ref { is_mut: true, .. }),
                            owner_scope: info.scope_depth,
                            is_self_rooted: true,
                        }];
                    }
                }
                Vec::new()
            }
            CheckedExprKind::Ref { is_mut, expr: inner }
            | CheckedExprKind::AutoRef { is_mut, expr: inner } => {
                if !*is_mut
                    && let CheckedExprKind::AutoDeref(base) = &inner.kind
                    && matches!(base.ty, CheckedTy::Ref { is_mut: false, .. })
                {
                    let base_origins = self.visit_expr(base, false);
                    if !base_origins.is_empty() {
                        return base_origins;
                    }
                }
                if let Some(place) = extract_place(inner) {
                    let scope = self
                        .state
                        .locals
                        .get(&place.root)
                        .map(|l| l.scope_depth)
                        .unwrap_or(self.scope_depth);
                    let is_self_rooted = self.is_place_self_rooted(&place);
                    return vec![BorrowOrigin {
                        place,
                        is_mut: *is_mut,
                        owner_scope: scope,
                        is_self_rooted,
                    }];
                }
                self.borrow_place_origin(inner)
            }
            CheckedExprKind::Field { base, .. }
            | CheckedExprKind::Index { base, .. }
            | CheckedExprKind::AutoDeref(base)
            | CheckedExprKind::Unsize { expr: base, .. }
            | CheckedExprKind::Try { expr: base, .. } => self.borrow_place_origin(base),
            _ => Vec::new(),
        }
    }

    fn is_place_self_rooted(&self, place: &Place) -> bool {
        if self.self_var == Some(place.root) {
            return true;
        }
        if let Some(info) = self.state.locals.get(&place.root) {
            return !info.borrows_held.is_empty()
                && info.borrows_held.iter().all(|b| b.is_self_rooted);
        }
        false
    }

    /// Visits `expr`, returning borrow origins if the expression yields a reference value.
    /// `consume_by_value` indicates whether the caller moves/reads the expression as an owned rvalue.
    fn visit_expr(&mut self, expr: &CheckedExpr, consume_by_value: bool) -> Vec<BorrowOrigin> {
        let _cur_seq = self.advance_seq_for(expr);
        match &expr.kind {
            CheckedExprKind::Lit(_)
            | CheckedExprKind::Const(_)
            | CheckedExprKind::FnRef(_)
            | CheckedExprKind::BuiltinFnRef { .. } => Vec::new(),

            CheckedExprKind::Var(vid) => {
                let place = Place {
                    root: *vid,
                    proj: Vec::new(),
                };
                if consume_by_value {
                    self.move_place(&place, &expr.ty, expr.span);
                } else {
                    self.check_place_readable(&place, expr.span);
                }
                self.state
                    .locals
                    .get(vid)
                    .map(|l| l.borrows_held.clone())
                    .unwrap_or_default()
            }

            CheckedExprKind::Tuple(elems) | CheckedExprKind::Array(elems) | CheckedExprKind::VecLit(elems) => {
                let mut origins = Vec::new();
                for e in elems {
                    origins.extend(self.visit_expr(e, true));
                }
                origins
            }

            CheckedExprKind::ArrayRepeat { value, count } => {
                let _ = self.visit_expr(value, true);
                let _ = count;
                Vec::new()
            }

            CheckedExprKind::VecRepeat { value, count } => {
                let _ = self.visit_expr(value, true);
                let _ = self.visit_expr(count, true);
                Vec::new()
            }

            CheckedExprKind::StructLit { fields, rest, .. } => {
                for (_, v) in fields {
                    let _ = self.visit_expr(v, true);
                }
                if let Some(r) = rest {
                    // Partial move for fields not listed in `fields`, or whole move if any non-Copy omitted.
                    if let Some(place) = extract_place(r) {
                        self.check_place_readable(&place, r.span);
                        if !is_checked_ty_copy(&r.ty, self.checker.structs, self.checker.enums) {
                            let _ = self.visit_expr(r, false);
                        }
                    } else {
                        let _ = self.visit_expr(r, true);
                    }
                }
                Vec::new()
            }

            CheckedExprKind::CapStructLit { fields, .. } => {
                for (_, v) in fields {
                    let _ = self.visit_expr(v, true);
                }
                Vec::new()
            }

            CheckedExprKind::EnumVariantLit { fields, .. } => {
                let mut origins = Vec::new();
                for (_, v) in fields {
                    origins.extend(self.visit_expr(v, true));
                }
                origins
            }

            CheckedExprKind::BuiltinVariantLit { fields, .. } => {
                let mut origins = Vec::new();
                for (_, v) in fields {
                    origins.extend(self.visit_expr(v, true));
                }
                origins
            }

            CheckedExprKind::Field { base, .. } => {
                if let Some(place) = extract_place(expr) {
                    let is_copy = is_checked_ty_copy(&expr.ty, self.checker.structs, self.checker.enums);
                    if consume_by_value && !is_copy {
                        self.move_place(&place, &expr.ty, expr.span);
                        return Vec::new();
                    }
                    self.check_place_readable(&place, expr.span);
                    if consume_by_value && is_copy && !expr.ty.contains_ref() {
                        return Vec::new();
                    }
                    return self.borrow_place_origin(expr);
                }
                self.visit_expr(base, false)
            }

            CheckedExprKind::Index { base, index, .. } => {
                let is_copy = is_checked_ty_copy(&expr.ty, self.checker.structs, self.checker.enums);
                if consume_by_value
                    && !is_copy
                    && let Some(place) = extract_place(expr)
                {
                    let _ = self.visit_expr(index, true);
                    self.move_place(&place, &expr.ty, expr.span);
                    return Vec::new();
                }
                let origins = self.visit_expr(base, false);
                let _ = self.visit_expr(index, true);
                if consume_by_value && is_copy && !expr.ty.contains_ref() {
                    Vec::new()
                } else {
                    origins
                }
            }

            CheckedExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Deref => {
                    let is_copy = is_checked_ty_copy(&expr.ty, self.checker.structs, self.checker.enums);
                    if consume_by_value
                        && !is_copy
                        && let Some(place) = extract_place(expr)
                    {
                        self.move_place(&place, &expr.ty, expr.span);
                        return Vec::new();
                    }
                    let origins = self.visit_expr(inner, false);
                    if consume_by_value && is_copy && !expr.ty.contains_ref() {
                        Vec::new()
                    } else {
                        origins
                    }
                }
                UnaryOp::Neg | UnaryOp::Not => {
                    let _ = self.visit_expr(inner, false);
                    Vec::new()
                }
            },

            CheckedExprKind::Ref { is_mut, expr: inner }
            | CheckedExprKind::AutoRef { is_mut, expr: inner } => {
                if !*is_mut
                    && let CheckedExprKind::AutoDeref(base) = &inner.kind
                    && matches!(base.ty, CheckedTy::Ref { is_mut: false, .. })
                {
                    let base_origins = self.visit_expr(base, false);
                    if !base_origins.is_empty() {
                        return base_origins;
                    }
                }
                if let Some(place) = extract_place(inner) {
                    self.check_place_readable(&place, inner.span);
                    if *is_mut {
                        self.check_place_mutable(&place, expr.span, false);
                    }
                    self.check_borrow_conflict(&place, *is_mut, expr.span);
                    let owner_scope = self
                        .state
                        .locals
                        .get(&place.root)
                        .map(|l| l.scope_depth)
                        .unwrap_or(self.scope_depth);
                    let is_self_rooted = self.is_place_self_rooted(&place);
                    vec![BorrowOrigin {
                        place,
                        is_mut: *is_mut,
                        owner_scope,
                        is_self_rooted,
                    }]
                } else {
                    self.visit_expr(inner, false)
                }
            }

            CheckedExprKind::AutoDeref(inner) => {
                if matches!(inner.ty, CheckedTy::Ref { .. }) {
                    let is_copy =
                        is_checked_ty_copy(&expr.ty, self.checker.structs, self.checker.enums);
                    if consume_by_value
                        && !is_copy
                        && let Some(place) = extract_place(expr)
                    {
                        self.move_place(&place, &expr.ty, expr.span);
                        return Vec::new();
                    }
                    let origins = self.visit_expr(inner, false);
                    if consume_by_value && is_copy && !expr.ty.contains_ref() {
                        Vec::new()
                    } else {
                        origins
                    }
                } else {
                    self.visit_expr(inner, consume_by_value)
                }
            }
            CheckedExprKind::Unsize { expr: inner, kind } => {
                let origins = self.visit_expr(inner, consume_by_value);
                if matches!(kind, UnsizeKind::BoxToDyn { .. })
                    && let CheckedTy::Box(inner_box) = &expr.ty
                    && let CheckedTy::DynTrait(tid) = &**inner_box
                    && let Some(target_kind) =
                        self.checker.traits.get(tid.0).and_then(|t| t.fn_trait_kind)
                    && let CheckedTy::Box(concrete_box) = &inner.ty
                    && let CheckedTy::Closure { id: cid, .. } = &**concrete_box
                {
                    if let Some(bad_caps) = self.checker.closure_non_static_captures.get(cid)
                        && let Some(first_cap) = bad_caps.first()
                    {
                        self.emit(
                            "T0202",
                            format!(
                                "closure may outlive the current function, but it borrows `{first_cap}` which does not live for `'static`"
                            ),
                            expr.span,
                            "capture owned values with `move || ...` instead of borrowing local references",
                        );
                    }
                    let actual_kind = self
                        .checker
                        .closure_actual_kind
                        .get(cid)
                        .copied()
                        .unwrap_or_else(|| self.checker.closures[cid.0].kind);
                    if !actual_kind.can_upcast_to(target_kind) {
                        self.emit(
                            "T0105",
                            format!(
                                "expected a closure that implements `{}`, but this closure only implements `{}`",
                                target_kind.trait_name(),
                                actual_kind.trait_name()
                            ),
                            expr.span,
                            "use `Box<dyn FnOnce(...)>` for closures that move out captured values, or `Box<dyn FnMut(...)>` for closures that mutate captures",
                        );
                    }
                }
                origins
            }
            CheckedExprKind::Await(inner) => self.visit_expr(inner, consume_by_value),

            CheckedExprKind::Try { expr: inner, .. } => {
                let origins = self.visit_expr(inner, consume_by_value);
                if self.check_self_return && expr.ty.contains_ref() {
                    // ? propagates Ok/Some inner reference
                    return origins;
                }
                origins
            }

            CheckedExprKind::Cast { expr: inner, .. } => {
                let _ = self.visit_expr(inner, true);
                Vec::new()
            }

            CheckedExprKind::Binary { op, lhs, rhs } => {
                let _ = self.visit_expr(lhs, !op.is_comparison());
                let _ = self.visit_expr(rhs, !op.is_comparison());
                Vec::new()
            }

            CheckedExprKind::Assign { target, op, value } => {
                let val_origins = self.visit_expr(value, true);
                if let Some(place) = extract_place(target) {
                    self.visit_place_indices(target);
                    let is_reinit = op.is_none() && place.proj.is_empty();
                    if !is_reinit {
                        if op.is_some()
                            || place.proj.is_empty()
                            || !matches!(place.proj[0], PlaceElem::Field(_))
                        {
                            self.check_place_readable(&place, target.span);
                        } else if let Some(info) = self.state.locals.get(&place.root)
                            && !matches!(info.init, InitState::PartialMoved(_))
                        {
                            let base_place = Place {
                                root: place.root,
                                proj: Vec::new(),
                            };
                            self.check_place_readable(&base_place, target.span);
                        }
                    }
                    self.check_place_mutable(&place, target.span, is_reinit);
                    // Cannot assign while `place` is actively borrowed!
                    for b in &self.state.active_borrows {
                        if b.origin.place.overlaps(&place) {
                            let name = self
                                .state
                                .locals
                                .get(&place.root)
                                .map(|l| l.name)
                                .unwrap_or("value");
                            self.emit(
                                "T0202",
                                format!("cannot assign to `{name}` because it is borrowed"),
                                target.span,
                                "finish using the borrow before reassigning",
                            );
                            break;
                        }
                    }
                    if is_reinit {
                        let target_scope = self
                            .state
                            .locals
                            .get(&place.root)
                            .map(|l| l.scope_depth)
                            .unwrap_or(self.scope_depth);
                        self.check_outlives_scope(&val_origins, target_scope, expr.span);
                        if let Some(info) = self.state.locals.get_mut(&place.root) {
                            info.init = InitState::Init;
                            info.borrows_held = val_origins.clone();
                        }
                        self.state
                            .active_borrows
                            .retain(|b| b.holder != Some(place.root));
                        if !val_origins.is_empty() {
                            let end = self.var_end_seq(place.root);
                            for orig in &val_origins {
                                self.state.active_borrows.push(ActiveBorrow {
                                    holder: Some(place.root),
                                    origin: orig.clone(),
                                    end_seq: end,
                                    reserved: false,
                                });
                            }
                        }
                    }
                } else {
                    let _ = self.visit_expr(target, false);
                }
                Vec::new()
            }

            CheckedExprKind::CallFn { args, .. } | CheckedExprKind::CallBuiltin { args, .. } => {
                let mut pop_count = 0usize;
                let mut out_origins = Vec::new();
                for arg in args {
                    let origins = self.visit_expr(arg, true);
                    let ref_mut_override = match arg.ty {
                        CheckedTy::Ref { is_mut, .. } => Some(is_mut),
                        _ => None,
                    };
                    for orig in &origins {
                        let is_mut = ref_mut_override.unwrap_or(orig.is_mut);
                        let ab = ActiveBorrow {
                            holder: None,
                            origin: BorrowOrigin {
                                place: orig.place.clone(),
                                is_mut,
                                owner_scope: orig.owner_scope,
                                is_self_rooted: orig.is_self_rooted,
                            },
                            end_seq: usize::MAX,
                            reserved: false,
                        };
                        self.state.active_borrows.push(ab);
                        pop_count += 1;
                    }
                    out_origins.extend(origins);
                }
                let new_len = self.state.active_borrows.len().saturating_sub(pop_count);
                self.state.active_borrows.truncate(new_len);
                let is_box_or_cell_wrap = matches!(
                    &expr.kind,
                    CheckedExprKind::CallBuiltin { path, .. }
                        if matches!(
                            path.as_str(),
                            "Box::new" | "Rc::new" | "RefCell::new" | "Cell::new"
                        )
                );
                if is_box_or_cell_wrap || ty_may_hold_borrowed_values(&expr.ty) {
                    out_origins
                } else {
                    Vec::new()
                }
            }

            CheckedExprKind::CallMethod {
                receiver,
                receiver_kind,
                target,
                args,
            } => {
                // Two-phase borrow: check receiver readability/mutability (reserving two-phase &mut
                // against other &mut borrows across args), evaluate args, then activate receiver borrow!
                let direct_recv_place = extract_place(receiver);
                let mut_recv_place = direct_recv_place.clone().or_else(|| match &receiver.kind {
                    CheckedExprKind::AutoRef { expr: inner, .. }
                    | CheckedExprKind::Ref { expr: inner, .. } => extract_place(inner),
                    _ => None,
                });
                let recv_origins = match receiver_kind {
                    MethodReceiverKind::Value => {
                        if matches!(
                            target,
                            MethodTarget::Builtin { method, .. } if method == "clone"
                        ) {
                            self.visit_expr(receiver, false)
                        } else {
                            self.visit_expr(receiver, true)
                        }
                    }
                    MethodReceiverKind::Ref => self.visit_expr(receiver, false),
                    MethodReceiverKind::RefMut => {
                        if let Some(p) = &mut_recv_place {
                            self.check_place_readable(p, receiver.span);
                            self.check_place_mutable(p, receiver.span, false);
                            self.check_borrow_conflict(p, true, receiver.span);
                            let owner_scope = self
                                .state
                                .locals
                                .get(&p.root)
                                .map(|l| l.scope_depth)
                                .unwrap_or(self.scope_depth);
                            let is_self_rooted = self.is_place_self_rooted(p);
                            let mut origs = self.borrow_place_origin(receiver);
                            if origs.is_empty() {
                                origs.push(BorrowOrigin {
                                    place: p.clone(),
                                    is_mut: true,
                                    owner_scope,
                                    is_self_rooted,
                                });
                            }
                            origs
                        } else {
                            self.visit_expr(receiver, false)
                        }
                    }
                    MethodReceiverKind::None => Vec::new(),
                };

                let mut pushed_reserved_mut = 0usize;
                if *receiver_kind == MethodReceiverKind::RefMut
                    && let Some(p) = &mut_recv_place
                {
                    let owner_scope = self
                        .state
                        .locals
                        .get(&p.root)
                        .map(|l| l.scope_depth)
                        .unwrap_or(self.scope_depth);
                    let is_self_rooted = self.is_place_self_rooted(p);
                    self.state.active_borrows.push(ActiveBorrow {
                        holder: None,
                        origin: BorrowOrigin {
                            place: p.clone(),
                            is_mut: true,
                            owner_scope,
                            is_self_rooted,
                        },
                        end_seq: usize::MAX,
                        reserved: true,
                    });
                    pushed_reserved_mut = 1;
                }

                let mut pushed_arg_borrows = 0usize;
                let mut all_arg_origins = Vec::new();
                for arg in args {
                    let origs = self.visit_expr(arg, true);
                    let ref_mut_override = match arg.ty {
                        CheckedTy::Ref { is_mut, .. } => Some(is_mut),
                        _ => None,
                    };
                    for orig in &origs {
                        let is_mut = ref_mut_override.unwrap_or(orig.is_mut);
                        self.state.active_borrows.push(ActiveBorrow {
                            holder: None,
                            origin: BorrowOrigin {
                                place: orig.place.clone(),
                                is_mut,
                                owner_scope: orig.owner_scope,
                                is_self_rooted: orig.is_self_rooted,
                            },
                            end_seq: usize::MAX,
                            reserved: false,
                        });
                        pushed_arg_borrows += 1;
                    }
                    all_arg_origins.extend(origs);
                }

                let new_len = self
                    .state
                    .active_borrows
                    .len()
                    .saturating_sub(pushed_arg_borrows + pushed_reserved_mut);
                self.state.active_borrows.truncate(new_len);

                if *receiver_kind == MethodReceiverKind::RefMut
                    && let Some(p) = &mut_recv_place
                {
                    // Prune borrows whose last use happened inside `args` (e.g. `v.push(r.len())`)
                    self.state.prune_expired(self.cur_seq + 1);
                    self.check_borrow_conflict(p, true, receiver.span);
                }

                let is_container_store = matches!(
                    target,
                    MethodTarget::Builtin { owner, method, .. }
                        if (owner == "Vec" && matches!(method.as_str(), "push" | "insert" | "extend" | "resize"))
                            || (matches!(owner.as_str(), "BTreeMap" | "HashMap" | "BTreeSet" | "HashSet")
                                && matches!(method.as_str(), "insert" | "extend"))
                            || (owner == "MapEntry"
                                && matches!(method.as_str(), "or_insert" | "or_insert_with"))
                            || (owner == "Option"
                                && matches!(method.as_str(), "insert" | "get_or_insert" | "get_or_insert_with"))
                            || (owner == "RefCell" && matches!(method.as_str(), "replace" | "swap"))
                            || (owner == "Cell" && matches!(method.as_str(), "set" | "replace"))
                );
                if is_container_store && !all_arg_origins.is_empty() {
                    if let Some(p) = &mut_recv_place {
                        let recv_scope = self
                            .state
                            .locals
                            .get(&p.root)
                            .map(|l| l.scope_depth)
                            .unwrap_or(self.scope_depth);
                        self.check_outlives_scope(&all_arg_origins, recv_scope, expr.span);
                        let end = self.var_end_seq(p.root);
                        if let Some(info) = self.state.locals.get_mut(&p.root) {
                            info.borrows_held.extend(all_arg_origins.clone());
                        }
                        for orig in &all_arg_origins {
                            self.state.active_borrows.push(ActiveBorrow {
                                holder: Some(p.root),
                                origin: orig.clone(),
                                end_seq: end,
                                reserved: false,
                            });
                        }
                    } else if let Some(min_scope) =
                        recv_origins.iter().map(|o| o.owner_scope).min()
                    {
                        self.check_outlives_scope(&all_arg_origins, min_scope, expr.span);
                    }
                }

                let is_dual_borrow_iter = matches!(
                    target,
                    MethodTarget::Builtin { owner, method, .. }
                        if (matches!(owner.as_str(), "BTreeSet" | "HashSet")
                            && matches!(
                                method.as_str(),
                                "union" | "intersection" | "difference" | "symmetric_difference"
                            ))
                            || (owner == "Iterator" && matches!(method.as_str(), "chain" | "zip"))
                );

                if ty_may_hold_borrowed_values(&expr.ty) {
                    let mut out = if let Some(p) = direct_recv_place {
                        if matches!(receiver.ty, CheckedTy::Ref { .. }) && !recv_origins.is_empty()
                        {
                            recv_origins
                        } else {
                            let owner_scope = self
                                .state
                                .locals
                                .get(&p.root)
                                .map(|l| l.scope_depth)
                                .unwrap_or(self.scope_depth);
                            let is_self_rooted = self.is_place_self_rooted(&p);
                            vec![BorrowOrigin {
                                place: p,
                                is_mut: *receiver_kind == MethodReceiverKind::RefMut,
                                owner_scope,
                                is_self_rooted,
                            }]
                        }
                    } else {
                        recv_origins
                    };
                    if is_dual_borrow_iter {
                        out.extend(all_arg_origins);
                    }
                    out
                } else {
                    Vec::new()
                }
            }

            CheckedExprKind::CallClosure { callee, args, kind } => {
                let effective_kind = match &callee.ty {
                    CheckedTy::Closure { id, .. } => self
                        .checker
                        .closure_actual_kind
                        .get(id)
                        .copied()
                        .unwrap_or(*kind),
                    _ => *kind,
                };
                let mut pushed_borrows = 0usize;
                let mut out_origins = Vec::new();
                let callee_origins = match effective_kind {
                    ClosureKind::FnOnce => self.visit_expr(callee, true),
                    ClosureKind::FnMut => {
                        if let Some(p) = extract_place(callee) {
                            self.visit_place_indices(callee);
                            self.check_place_readable(&p, callee.span);
                            self.check_place_mutable(&p, callee.span, false);
                            self.check_borrow_conflict(&p, true, callee.span);
                            let owner_scope = self
                                .state
                                .locals
                                .get(&p.root)
                                .map(|l| l.scope_depth)
                                .unwrap_or(self.scope_depth);
                            let is_self_rooted = self.is_place_self_rooted(&p);
                            self.state.active_borrows.push(ActiveBorrow {
                                holder: None,
                                origin: BorrowOrigin {
                                    place: p,
                                    is_mut: true,
                                    owner_scope,
                                    is_self_rooted,
                                },
                                end_seq: usize::MAX,
                                reserved: false,
                            });
                            pushed_borrows += 1;
                            self.borrow_place_origin(callee)
                        } else {
                            self.visit_expr(callee, false)
                        }
                    }
                    ClosureKind::Fn => {
                        let origs = self.visit_expr(callee, false);
                        if let Some(p) = extract_place(callee) {
                            let owner_scope = self
                                .state
                                .locals
                                .get(&p.root)
                                .map(|l| l.scope_depth)
                                .unwrap_or(self.scope_depth);
                            let is_self_rooted = self.is_place_self_rooted(&p);
                            self.state.active_borrows.push(ActiveBorrow {
                                holder: None,
                                origin: BorrowOrigin {
                                    place: p,
                                    is_mut: false,
                                    owner_scope,
                                    is_self_rooted,
                                },
                                end_seq: usize::MAX,
                                reserved: false,
                            });
                            pushed_borrows += 1;
                        }
                        origs
                    }
                };
                for orig in &callee_origins {
                    self.state.active_borrows.push(ActiveBorrow {
                        holder: None,
                        origin: orig.clone(),
                        end_seq: usize::MAX,
                        reserved: false,
                    });
                    pushed_borrows += 1;
                }
                out_origins.extend(callee_origins);
                for arg in args {
                    let origs = self.visit_expr(arg, true);
                    let ref_mut_override = match arg.ty {
                        CheckedTy::Ref { is_mut, .. } => Some(is_mut),
                        _ => None,
                    };
                    for orig in &origs {
                        let is_mut = ref_mut_override.unwrap_or(orig.is_mut);
                        self.state.active_borrows.push(ActiveBorrow {
                            holder: None,
                            origin: BorrowOrigin {
                                place: orig.place.clone(),
                                is_mut,
                                owner_scope: orig.owner_scope,
                                is_self_rooted: orig.is_self_rooted,
                            },
                            end_seq: usize::MAX,
                            reserved: false,
                        });
                        pushed_borrows += 1;
                    }
                    out_origins.extend(origs);
                }
                let new_len = self.state.active_borrows.len().saturating_sub(pushed_borrows);
                self.state.active_borrows.truncate(new_len);
                if ty_may_hold_borrowed_values(&expr.ty) {
                    out_origins
                } else {
                    Vec::new()
                }
            }

            CheckedExprKind::Closure(cid) | CheckedExprKind::AsyncBlock(cid) => {
                let mut capture_origins = Vec::new();
                let mut non_static_caps = Vec::new();
                let mut by_value_mut = BTreeSet::new();
                let closures = self.checker.closures;
                if let Some(cl) = closures.get(cid.0) {
                    for cap in &cl.captures {
                        let place = Place {
                            root: cap.outer_var,
                            proj: Vec::new(),
                        };
                        let outer_info = self.state.locals.get(&cap.outer_var);
                        let owner_scope = outer_info
                            .map(|l| l.scope_depth)
                            .unwrap_or(self.scope_depth);
                        let outer_is_mut = outer_info.is_some_and(|l| l.is_mut);
                        let outer_has_borrows = outer_info.is_some_and(|l| !l.borrows_held.is_empty());
                        let is_self_rooted = self.is_place_self_rooted(&place);
                        match cap.mode {
                            CaptureMode::ByValue => {
                                if outer_is_mut {
                                    by_value_mut.insert(cap.outer_var);
                                }
                                let inner_non_static = if let CheckedTy::Closure { id: icid, .. } = &cap.ty {
                                    self.checker
                                        .closure_non_static_captures
                                        .get(icid)
                                        .is_some_and(|v| !v.is_empty())
                                } else {
                                    false
                                };
                                if outer_has_borrows || inner_non_static {
                                    non_static_caps.push(cap.name.clone());
                                }
                                self.move_place(&place, &cap.ty, cap.span);
                            }
                            CaptureMode::ByRef => {
                                non_static_caps.push(cap.name.clone());
                                self.check_place_readable(&place, cap.span);
                                self.check_borrow_conflict(&place, false, cap.span);
                                capture_origins.push(BorrowOrigin {
                                    place,
                                    is_mut: false,
                                    owner_scope,
                                    is_self_rooted,
                                });
                            }
                            CaptureMode::ByRefMut => {
                                non_static_caps.push(cap.name.clone());
                                self.check_place_readable(&place, cap.span);
                                self.check_place_mutable(&place, cap.span, false);
                                self.check_borrow_conflict(&place, true, cap.span);
                                capture_origins.push(BorrowOrigin {
                                    place,
                                    is_mut: true,
                                    owner_scope,
                                    is_self_rooted,
                                });
                            }
                        }
                    }
                    self.checker
                        .closure_non_static_captures
                        .insert(*cid, non_static_caps);
                    // Recursively borrow-check closure body!
                    self.checker.check_closure(cl, &by_value_mut);
                }
                capture_origins
            }

            CheckedExprKind::Range { start, end, .. } => {
                if let Some(s) = start {
                    let _ = self.visit_expr(s, true);
                }
                if let Some(e) = end {
                    let _ = self.visit_expr(e, true);
                }
                Vec::new()
            }

            CheckedExprKind::Block(b) => self.visit_block(b),

            CheckedExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let _ = self.visit_expr(cond, false);
                let pre = self.state.clone();
                let then_origins = self.visit_block(then_branch);
                if let Some(eb) = else_branch {
                    let then_state = std::mem::replace(&mut self.state, pre);
                    let else_origins = self.visit_expr(eb, consume_by_value);
                    join_flow_states_into(&mut self.state, &then_state);
                    let mut all = then_origins;
                    all.extend(else_origins);
                    all
                } else {
                    join_flow_states_into(&mut self.state, &pre);
                    Vec::new()
                }
            }

            CheckedExprKind::Let { pat, scrutinee } => {
                let scrut_place = extract_place(scrutinee);
                let origins = self.visit_expr(scrutinee, scrut_requires_move(pat, &scrutinee.ty));
                self.check_pat_conflicts(pat, scrut_place.as_ref());
                self.bind_pat(pat, origins, self.scope_depth + 1);
                Vec::new()
            }

            CheckedExprKind::IfLet {
                pat,
                scrutinee,
                then_branch,
                else_branch,
            } => {
                let scrut_place = extract_place(scrutinee);
                let origins = self.visit_expr(scrutinee, scrut_requires_move(pat, &scrutinee.ty));
                self.check_pat_conflicts(pat, scrut_place.as_ref());
                let pre = self.state.clone();
                self.bind_pat(pat, origins, self.scope_depth + 1);
                let then_origins = self.visit_block(then_branch);
                if let Some(eb) = else_branch {
                    let then_state = std::mem::replace(&mut self.state, pre);
                    let else_origins = self.visit_expr(eb, consume_by_value);
                    join_flow_states_into(&mut self.state, &then_state);
                    let mut all = then_origins;
                    all.extend(else_origins);
                    all
                } else {
                    join_flow_states_into(&mut self.state, &pre);
                    Vec::new()
                }
            }

            CheckedExprKind::Match { scrutinee, arms } => {
                let scrut_place = extract_place(scrutinee);
                let needs_move = arms
                    .iter()
                    .any(|a| scrut_requires_move(&a.pat, &scrutinee.ty));
                let scrut_origins = self.visit_expr(scrutinee, needs_move);
                let pre = self.state.clone();
                let mut joined: Option<FlowState<'b>> = None;
                let mut out_origins = Vec::new();
                for arm in arms {
                    self.state = pre.clone();
                    self.check_pat_conflicts(&arm.pat, scrut_place.as_ref());
                    self.bind_pat(&arm.pat, scrut_origins.clone(), self.scope_depth + 1);
                    if let Some(g) = &arm.guard {
                        let _ = self.visit_expr(g, false);
                    }
                    out_origins.extend(self.visit_expr(&arm.body, consume_by_value));
                    if let Some(ref mut j) = joined {
                        join_flow_states_into(j, &self.state);
                    } else {
                        joined = Some(std::mem::replace(
                            &mut self.state,
                            FlowState {
                                locals: BTreeMap::new(),
                                active_borrows: Vec::new(),
                                diverged: false,
                            },
                        ));
                    }
                }
                if let Some(j) = joined {
                    self.state = j;
                }
                out_origins
            }

            CheckedExprKind::Loop { label, body } => {
                self.enter_loop(label.clone());
                let _ = self.visit_block(body);
                self.exit_loop();
                Vec::new()
            }

            CheckedExprKind::While { label, cond, body } => {
                let _ = self.visit_expr(cond, false);
                self.enter_loop(label.clone());
                let pre = self.state.clone();
                let _ = self.visit_block(body);
                self.exit_loop();
                join_flow_states_into(&mut self.state, &pre);
                Vec::new()
            }

            CheckedExprKind::WhileLet {
                label,
                pat,
                scrutinee,
                body,
            } => {
                let origins = self.visit_expr(scrutinee, scrut_requires_move(pat, &scrutinee.ty));
                self.enter_loop(label.clone());
                let pre = self.state.clone();
                self.bind_pat(pat, origins, self.scope_depth + 1);
                let _ = self.visit_block(body);
                self.exit_loop();
                join_flow_states_into(&mut self.state, &pre);
                Vec::new()
            }

            CheckedExprKind::For {
                label,
                pat,
                iter,
                body,
            } => {
                let iter_origins = self.visit_expr(iter, true);
                let mut pat_vars = Vec::new();
                Self::pat_var_ids(pat, &mut pat_vars);
                // If iterating over `&coll` / `&mut coll`, keep borrow active across loop!
                for orig in &iter_origins {
                    self.state.active_borrows.push(ActiveBorrow {
                        holder: None,
                        origin: orig.clone(),
                        end_seq: usize::MAX,
                        reserved: false,
                    });
                }
                self.enter_loop(label.clone());
                let pre = self.state.clone();
                self.bind_pat(pat, iter_origins.clone(), self.scope_depth + 1);
                let _ = self.visit_block(body);
                self.exit_loop();
                join_flow_states_into(&mut self.state, &pre);
                self.state
                    .active_borrows
                    .retain(|b| !b.holder.is_some_and(|h| pat_vars.contains(&h)));
                for orig in &iter_origins {
                    if let Some(pos) = self.state.active_borrows.iter().rposition(|b| {
                        b.holder.is_none()
                            && b.origin.place == orig.place
                            && b.origin.is_mut == orig.is_mut
                            && b.end_seq == usize::MAX
                    }) {
                        self.state.active_borrows.remove(pos);
                    }
                }
                Vec::new()
            }

            CheckedExprKind::Break { label: _, value } => {
                if let Some(v) = value {
                    let _ = self.visit_expr(v, true);
                }
                self.state.diverged = true;
                Vec::new()
            }

            CheckedExprKind::Continue { label } => {
                let target_idx = if let Some(lbl) = label {
                    self.loop_stack
                        .iter()
                        .rposition(|l| l.label.as_ref() == Some(lbl))
                } else {
                    self.loop_stack.len().checked_sub(1)
                };
                if let Some(idx) = target_idx {
                    let outer = self.loop_stack[idx].outer_vars.clone();
                    for vid in outer {
                        if let Some(info) = self.state.locals.get(&vid)
                            && let InitState::Moved(sp) | InitState::MaybeMoved(sp) = info.init
                        {
                            self.loop_stack[idx].continue_moved.insert(vid, sp);
                        }
                    }
                }
                self.state.diverged = true;
                Vec::new()
            }

            CheckedExprKind::Return { value } => {
                if let Some(v) = value {
                    let origins = self.visit_expr(v, true);
                    if self.check_self_return {
                        self.verify_self_rooted_return(&origins, expr.span);
                    } else if v.ty.contains_ref() {
                        // Non-self-rooted local reference returned from method
                        self.check_outlives_scope(&origins, 0, expr.span);
                    }
                }
                self.state.diverged = true;
                Vec::new()
            }

            CheckedExprKind::Matches { expr: e, pat, guard } => {
                let _ = self.visit_expr(e, false);
                let pre = self.state.clone();
                self.bind_pat(pat, Vec::new(), self.scope_depth + 1);
                if let Some(g) = guard {
                    let _ = self.visit_expr(g, false);
                }
                self.state = pre;
                Vec::new()
            }

            CheckedExprKind::FormatCall { writer, args, .. } => {
                if let Some(w) = writer {
                    let _ = self.visit_expr(w, false);
                }
                for a in args {
                    let _ = self.visit_expr(&a.expr, false);
                }
                Vec::new()
            }

            CheckedExprKind::Assert { cond, message } => {
                let _ = self.visit_expr(cond, false);
                if let Some((_, args)) = message {
                    for a in args {
                        let _ = self.visit_expr(&a.expr, false);
                    }
                }
                Vec::new()
            }

            CheckedExprKind::AssertEq {
                left,
                right,
                message,
                ..
            } => {
                let _ = self.visit_expr(left, false);
                let _ = self.visit_expr(right, false);
                if let Some((_, args)) = message {
                    for a in args {
                        let _ = self.visit_expr(&a.expr, false);
                    }
                }
                Vec::new()
            }

            CheckedExprKind::AssertMatches {
                expr: e,
                pat,
                guard,
                message,
                ..
            } => {
                let _ = self.visit_expr(e, false);
                let pre = self.state.clone();
                self.bind_pat(pat, Vec::new(), self.scope_depth + 1);
                if let Some(g) = guard {
                    let _ = self.visit_expr(g, false);
                }
                self.state = pre;
                if let Some((_, args)) = message {
                    for a in args {
                        let _ = self.visit_expr(&a.expr, false);
                    }
                }
                Vec::new()
            }

            CheckedExprKind::Panic { message, .. } => {
                if let Some((_, args)) = message {
                    for a in args {
                        let _ = self.visit_expr(&a.expr, false);
                    }
                }
                self.state.diverged = true;
                Vec::new()
            }
        }
    }

    fn enter_loop(&mut self, label: Option<String>) {
        let mut outer_vars = BTreeSet::new();
        for (vid, info) in &self.state.locals {
            if matches!(info.init, InitState::Init) && !info.is_copy {
                outer_vars.insert(*vid);
            }
        }
        self.loop_stack.push(LoopEnv {
            label,
            outer_vars,
            continue_moved: BTreeMap::new(),
        });
    }

    fn exit_loop(&mut self) {
        let Some(env) = self.loop_stack.pop() else {
            return;
        };
        let mut moved_in_loop = env.continue_moved;
        if !self.state.diverged {
            for vid in &env.outer_vars {
                if let Some(info) = self.state.locals.get(vid)
                    && let InitState::Moved(sp) | InitState::MaybeMoved(sp) = info.init
                {
                    moved_in_loop.entry(*vid).or_insert(sp);
                }
            }
        }
        for (vid, sp) in moved_in_loop {
            if let Some(info) = self.state.locals.get(&vid) {
                let name = info.name;
                self.emit(
                    "T0201",
                    format!("use of moved value `{name}` in previous iteration of loop"),
                    sp,
                    format!("clone `{name}` or borrow `&{name}` inside the loop"),
                );
            }
        }
    }

    fn visit_place_indices(&mut self, expr: &CheckedExpr) {
        match &expr.kind {
            CheckedExprKind::Index { base, index, .. } => {
                self.visit_place_indices(base);
                let _ = self.visit_expr(index, true);
            }
            CheckedExprKind::Field { base, .. }
            | CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: base,
            }
            | CheckedExprKind::AutoDeref(base) => {
                self.visit_place_indices(base);
            }
            _ => {}
        }
    }
}

impl<'a> BorrowChecker<'a> {
    fn check_closure(&mut self, cl: &'a CheckedClosure, by_value_mut: &BTreeSet<VarId>) {
        let mut last_use = BTreeMap::new();
        let mut expr_seq = BTreeMap::new();
        let mut declared = BTreeSet::new();
        let mut capture_vars = BTreeSet::new();
        for cap in &cl.captures {
            declared.insert(cap.inner_var);
            capture_vars.insert(cap.inner_var);
        }
        for p in &cl.params {
            declared.insert(p.var_id);
        }
        let mut seq_counter = 0usize;
        compute_expr_last_use(
            &cl.body,
            self.closures,
            &mut seq_counter,
            &mut expr_seq,
            &mut last_use,
            &mut declared,
        );

        let mut locals = BTreeMap::new();
        for cap in &cl.captures {
            let is_copy = is_checked_ty_copy(&cap.ty, self.structs, self.enums);
            let cap_is_mut = match cap.mode {
                CaptureMode::ByRefMut => true,
                CaptureMode::ByValue => by_value_mut.contains(&cap.outer_var),
                CaptureMode::ByRef => false,
            };
            let cap_scope = if cap.mode == CaptureMode::ByValue && !cap.ty.contains_ref() {
                1
            } else {
                0
            };
            locals.insert(
                cap.inner_var,
                LocalInfo {
                    name: cap.name.as_str(),
                    ty: &cap.ty,
                    is_mut: cap_is_mut,
                    scope_depth: cap_scope,
                    is_copy,
                    init: InitState::Init,
                    borrows_held: Vec::new(),
                },
            );
        }
        for p in &cl.params {
            let is_copy = is_checked_ty_copy(&p.ty, self.structs, self.enums);
            locals.insert(
                p.var_id,
                LocalInfo {
                    name: p.name.as_str(),
                    ty: &p.ty,
                    is_mut: p.is_mut,
                    scope_depth: 1,
                    is_copy,
                    init: InitState::Init,
                    borrows_held: Vec::new(),
                },
            );
        }
        for l in &cl.locals {
            if locals.contains_key(&l.id) {
                continue;
            }
            let is_copy = is_checked_ty_copy(&l.ty, self.structs, self.enums);
            locals.insert(
                l.id,
                LocalInfo {
                    name: l.name.as_str(),
                    ty: &l.ty,
                    is_mut: l.is_mut,
                    scope_depth: 1,
                    is_copy,
                    init: InitState::Uninit,
                    borrows_held: Vec::new(),
                },
            );
        }

        let mut ctx = FnBorrowCtx {
            checker: self,
            state: FlowState {
                locals,
                active_borrows: Vec::new(),
                diverged: false,
            },
            last_use,
            expr_seq,
            cur_seq: 0,
            scope_depth: 1,
            self_var: None,
            check_self_return: false,
            loop_stack: Vec::new(),
            capture_vars,
            moved_non_copy_capture: false,
        };

        for p in &cl.params {
            let init_origin = if p.ty.contains_ref() {
                vec![BorrowOrigin {
                    place: Place {
                        root: p.var_id,
                        proj: Vec::new(),
                    },
                    is_mut: matches!(p.ty, CheckedTy::Ref { is_mut: true, .. }),
                    owner_scope: 0,
                    is_self_rooted: false,
                }]
            } else {
                Vec::new()
            };
            ctx.bind_pat(&p.pat, init_origin, 1);
        }
        let body_origins = ctx.visit_expr(&cl.body, true);
        if cl.ret_ty.contains_ref()
            || (!body_origins.is_empty() && matches!(cl.ret_ty, CheckedTy::Iterator { .. }))
        {
            ctx.check_outlives_scope(&body_origins, 0, cl.body.span);
        }
        let actual_kind = if ctx.moved_non_copy_capture {
            ClosureKind::FnOnce
        } else {
            cl.kind
        };
        self.closure_actual_kind.insert(cl.id, actual_kind);
    }
}

fn join_flow_states_into<'a>(a: &mut FlowState<'a>, b: &FlowState<'a>) {
    if a.diverged && !b.diverged {
        *a = b.clone();
        return;
    }
    if b.diverged && !a.diverged {
        return;
    }
    for (vid, l_a) in &mut a.locals {
        if let Some(l_b) = b.locals.get(vid) {
            match (&mut l_a.init, &l_b.init) {
                (InitState::Init, InitState::Init) => {}
                (InitState::Uninit, InitState::Uninit) => {}
                (InitState::Moved(sp), _) => {
                    let s = *sp;
                    l_a.init = InitState::MaybeMoved(s);
                }
                (_, InitState::Moved(sp)) => {
                    l_a.init = InitState::MaybeMoved(*sp);
                }
                (InitState::MaybeMoved(_), _) => {}
                (_, InitState::MaybeMoved(sp)) => {
                    l_a.init = InitState::MaybeMoved(*sp);
                }
                (InitState::PartialMoved(m1), InitState::PartialMoved(m2)) => {
                    for (k, sp) in m2 {
                        m1.entry(k.clone()).or_insert(*sp);
                    }
                }
                (InitState::PartialMoved(_), InitState::Uninit)
                | (InitState::Uninit, InitState::PartialMoved(_))
                | (InitState::PartialMoved(_), InitState::MaybeInit)
                | (InitState::MaybeInit, InitState::PartialMoved(_)) => {
                    l_a.init = InitState::MaybeInit;
                }
                (InitState::PartialMoved(_), _) => {}
                (_, InitState::PartialMoved(m)) => {
                    l_a.init = InitState::PartialMoved(m.clone());
                }
                (InitState::MaybeInit, _)
                | (_, InitState::MaybeInit)
                | (InitState::Uninit, InitState::Init)
                | (InitState::Init, InitState::Uninit) => {
                    l_a.init = InitState::MaybeInit;
                }
            }
        }
    }
    for ab in &b.active_borrows {
        if !a
            .active_borrows
            .iter()
            .any(|x| x.origin.place == ab.origin.place && x.origin.is_mut == ab.origin.is_mut)
        {
            a.active_borrows.push(ab.clone());
        }
    }
    a.diverged = a.diverged && b.diverged;
}

fn scrut_requires_move(pat: &CheckedPat, scrut_ty: &CheckedTy) -> bool {
    if matches!(scrut_ty, CheckedTy::Ref { .. }) {
        return false;
    }
    match &pat.kind {
        CheckedPatKind::Wildcard | CheckedPatKind::Rest => false,
        CheckedPatKind::Binding { by_ref, subpat, .. } => {
            if by_ref.is_some() {
                false
            } else {
                subpat.as_ref().is_none_or(|sp| scrut_requires_move(sp, scrut_ty))
            }
        }
        CheckedPatKind::Ref { .. } => false,
        _ => true,
    }
}

fn pat_binds_by_ref(pat: &CheckedPat) -> Option<bool> {
    match &pat.kind {
        CheckedPatKind::Binding { by_ref: Some(m), .. } => Some(*m),
        CheckedPatKind::Ref { is_mut, .. } => Some(*is_mut),
        CheckedPatKind::Tuple(elems) | CheckedPatKind::Slice(elems) => {
            elems.iter().find_map(pat_binds_by_ref)
        }
        CheckedPatKind::Struct { fields, .. } | CheckedPatKind::EnumVariant { fields, .. } => {
            fields.iter().find_map(|(_, p)| pat_binds_by_ref(p))
        }
        CheckedPatKind::BuiltinVariant { fields, .. } => {
            fields.iter().find_map(|(_, p)| pat_binds_by_ref(p))
        }
        CheckedPatKind::CapStruct { fields, .. } => {
            fields.iter().find_map(|(_, p)| pat_binds_by_ref(p))
        }
        CheckedPatKind::Or(alts) => alts.iter().find_map(pat_binds_by_ref),
        _ => None,
    }
}

fn extract_place(expr: &CheckedExpr) -> Option<Place> {
    match &expr.kind {
        CheckedExprKind::Var(vid) => Some(Place {
            root: *vid,
            proj: Vec::new(),
        }),
        CheckedExprKind::Field { base, field_name, .. } => {
            let mut p = extract_place(base)?;
            p.proj.push(PlaceElem::Field(field_name.clone()));
            Some(p)
        }
        CheckedExprKind::Index { base, .. } => {
            let mut p = extract_place(base)?;
            p.proj.push(PlaceElem::Index);
            Some(p)
        }
        CheckedExprKind::Unary {
            op: UnaryOp::Deref,
            expr: inner,
        }
        | CheckedExprKind::AutoDeref(inner) => {
            let mut p = extract_place(inner)?;
            p.proj.push(PlaceElem::Deref);
            Some(p)
        }
        _ => None,
    }
}

fn field_ty_of(ty: &CheckedTy, field_name: &str, structs: &[CheckedStruct]) -> CheckedTy {
    if let CheckedTy::Struct(sid) = ty
        && let Some(s) = structs.get(sid.0)
    {
        match &s.kind {
            crate::hir::CheckedStructKind::Named(fields) => {
                if let Some(f) = fields.iter().find(|f| f.name == field_name) {
                    return f.ty.clone();
                }
            }
            crate::hir::CheckedStructKind::Tuple(elems) => {
                if let Ok(idx) = field_name.parse::<usize>()
                    && let Some(t) = elems.get(idx)
                {
                    return t.clone();
                }
            }
            _ => {}
        }
    }
    if let CheckedTy::Tuple(elems) = ty
        && let Ok(idx) = field_name.parse::<usize>()
        && let Some(t) = elems.get(idx)
    {
        return t.clone();
    }
    CheckedTy::Unit
}

fn index_elem_ty(ty: &CheckedTy) -> CheckedTy {
    match ty {
        CheckedTy::Vec(t) | CheckedTy::Slice(t) | CheckedTy::Array { elem: t, .. } => (**t).clone(),
        CheckedTy::BTreeMap { val, .. } | CheckedTy::HashMap { val, .. } => (**val).clone(),
        CheckedTy::JsonValue => CheckedTy::JsonValue,
        _ => CheckedTy::Unit,
    }
}

fn compute_block_last_use(
    block: &CheckedBlock,
    closures: &[CheckedClosure],
    seq: &mut usize,
    expr_seq: &mut BTreeMap<usize, usize>,
    last_use: &mut BTreeMap<VarId, usize>,
    declared: &mut BTreeSet<VarId>,
) {
    for stmt in &block.stmts {
        match stmt {
            CheckedStmt::Let(ls) => {
                if let Some(init) = &ls.init {
                    compute_expr_last_use(init, closures, seq, expr_seq, last_use, declared);
                }
                if let Some(eb) = &ls.else_branch {
                    compute_block_last_use(eb, closures, seq, expr_seq, last_use, declared);
                }
                let mut ids = Vec::new();
                FnBorrowCtx::pat_var_ids(&ls.pat, &mut ids);
                declared.extend(ids);
            }
            CheckedStmt::Expr { expr, .. } => {
                compute_expr_last_use(expr, closures, seq, expr_seq, last_use, declared);
            }
        }
    }
    if let Some(tail) = &block.tail_expr {
        compute_expr_last_use(tail, closures, seq, expr_seq, last_use, declared);
    }
}

fn extend_outer_loop_uses(
    outer_vars_snapshot: &BTreeSet<VarId>,
    start_seq: usize,
    end_seq: usize,
    last_use: &mut BTreeMap<VarId, usize>,
) {
    for (vid, lu) in last_use.iter_mut() {
        if outer_vars_snapshot.contains(vid) && *lu >= start_seq && *lu <= end_seq {
            *lu = end_seq;
        }
    }
}

fn compute_expr_last_use(
    expr: &CheckedExpr,
    closures: &[CheckedClosure],
    seq: &mut usize,
    expr_seq: &mut BTreeMap<usize, usize>,
    last_use: &mut BTreeMap<VarId, usize>,
    declared: &mut BTreeSet<VarId>,
) {
    let cur = *seq;
    *seq += 1;
    expr_seq.insert(expr as *const CheckedExpr as usize, cur);
    match &expr.kind {
        CheckedExprKind::Var(vid) => {
            last_use.insert(*vid, cur);
        }
        CheckedExprKind::Closure(cid) | CheckedExprKind::AsyncBlock(cid) => {
            if let Some(cl) = closures.get(cid.0) {
                for cap in &cl.captures {
                    last_use.insert(cap.outer_var, cur);
                }
            }
        }
        CheckedExprKind::Tuple(elems) | CheckedExprKind::Array(elems) | CheckedExprKind::VecLit(elems) => {
            for e in elems {
                compute_expr_last_use(e, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::ArrayRepeat { value, .. } => {
            compute_expr_last_use(value, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::VecRepeat { value, count } => {
            compute_expr_last_use(value, closures, seq, expr_seq, last_use, declared);
            compute_expr_last_use(count, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::StructLit { fields, rest, .. } => {
            for (_, v) in fields {
                compute_expr_last_use(v, closures, seq, expr_seq, last_use, declared);
            }
            if let Some(r) = rest {
                compute_expr_last_use(r, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::CapStructLit { fields, .. } => {
            for (_, v) in fields {
                compute_expr_last_use(v, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::EnumVariantLit { fields, .. } => {
            for (_, v) in fields {
                compute_expr_last_use(v, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::BuiltinVariantLit { fields, .. } => {
            for (_, v) in fields {
                compute_expr_last_use(v, closures, seq, expr_seq, last_use, declared);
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
        | CheckedExprKind::Await(base) => {
            compute_expr_last_use(base, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::Index { base, index, .. } => {
            compute_expr_last_use(base, closures, seq, expr_seq, last_use, declared);
            compute_expr_last_use(index, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::Binary { lhs, rhs, .. } => {
            compute_expr_last_use(lhs, closures, seq, expr_seq, last_use, declared);
            compute_expr_last_use(rhs, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::Assign { target, value, .. } => {
            compute_expr_last_use(value, closures, seq, expr_seq, last_use, declared);
            compute_expr_last_use(target, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::CallFn { args, .. } | CheckedExprKind::CallBuiltin { args, .. } => {
            for a in args {
                compute_expr_last_use(a, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::CallMethod { receiver, args, .. } => {
            compute_expr_last_use(receiver, closures, seq, expr_seq, last_use, declared);
            for a in args {
                compute_expr_last_use(a, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::CallClosure { callee, args, .. } => {
            compute_expr_last_use(callee, closures, seq, expr_seq, last_use, declared);
            for a in args {
                compute_expr_last_use(a, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::Range { start, end, .. } => {
            if let Some(s) = start {
                compute_expr_last_use(s, closures, seq, expr_seq, last_use, declared);
            }
            if let Some(e) = end {
                compute_expr_last_use(e, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::Block(b) => {
            compute_block_last_use(b, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::If {
            cond,
            then_branch,
            else_branch,
        } => {
            compute_expr_last_use(cond, closures, seq, expr_seq, last_use, declared);
            compute_block_last_use(then_branch, closures, seq, expr_seq, last_use, declared);
            if let Some(eb) = else_branch {
                compute_expr_last_use(eb, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::IfLet {
            pat,
            scrutinee,
            then_branch,
            else_branch,
        } => {
            compute_expr_last_use(scrutinee, closures, seq, expr_seq, last_use, declared);
            let mut ids = Vec::new();
            FnBorrowCtx::pat_var_ids(pat, &mut ids);
            declared.extend(ids);
            compute_block_last_use(then_branch, closures, seq, expr_seq, last_use, declared);
            if let Some(eb) = else_branch {
                compute_expr_last_use(eb, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::Let { pat, scrutinee } => {
            compute_expr_last_use(scrutinee, closures, seq, expr_seq, last_use, declared);
            let mut ids = Vec::new();
            FnBorrowCtx::pat_var_ids(pat, &mut ids);
            declared.extend(ids);
        }
        CheckedExprKind::Match { scrutinee, arms } => {
            compute_expr_last_use(scrutinee, closures, seq, expr_seq, last_use, declared);
            for arm in arms {
                let mut ids = Vec::new();
                FnBorrowCtx::pat_var_ids(&arm.pat, &mut ids);
                declared.extend(ids);
                if let Some(g) = &arm.guard {
                    compute_expr_last_use(g, closures, seq, expr_seq, last_use, declared);
                }
                compute_expr_last_use(&arm.body, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::Loop { body, .. } => {
            let outer_snap = declared.clone();
            let start_seq = cur;
            compute_block_last_use(body, closures, seq, expr_seq, last_use, declared);
            extend_outer_loop_uses(&outer_snap, start_seq, *seq, last_use);
        }
        CheckedExprKind::While { cond, body, .. } => {
            let outer_snap = declared.clone();
            let start_seq = cur;
            compute_expr_last_use(cond, closures, seq, expr_seq, last_use, declared);
            compute_block_last_use(body, closures, seq, expr_seq, last_use, declared);
            extend_outer_loop_uses(&outer_snap, start_seq, *seq, last_use);
        }
        CheckedExprKind::WhileLet {
            pat,
            scrutinee,
            body,
            ..
        } => {
            let outer_snap = declared.clone();
            let start_seq = cur;
            compute_expr_last_use(scrutinee, closures, seq, expr_seq, last_use, declared);
            let mut ids = Vec::new();
            FnBorrowCtx::pat_var_ids(pat, &mut ids);
            declared.extend(ids);
            compute_block_last_use(body, closures, seq, expr_seq, last_use, declared);
            extend_outer_loop_uses(&outer_snap, start_seq, *seq, last_use);
        }
        CheckedExprKind::For { pat, iter, body, .. } => {
            let outer_snap = declared.clone();
            let start_seq = cur;
            compute_expr_last_use(iter, closures, seq, expr_seq, last_use, declared);
            let mut ids = Vec::new();
            FnBorrowCtx::pat_var_ids(pat, &mut ids);
            declared.extend(ids);
            compute_block_last_use(body, closures, seq, expr_seq, last_use, declared);
            extend_outer_loop_uses(&outer_snap, start_seq, *seq, last_use);
        }
        CheckedExprKind::Break { value: Some(v), .. }
        | CheckedExprKind::Return { value: Some(v) } => {
            compute_expr_last_use(v, closures, seq, expr_seq, last_use, declared);
        }
        CheckedExprKind::Matches { expr: e, guard, .. } => {
            compute_expr_last_use(e, closures, seq, expr_seq, last_use, declared);
            if let Some(g) = guard {
                compute_expr_last_use(g, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::FormatCall { writer, args, .. } => {
            if let Some(w) = writer {
                compute_expr_last_use(w, closures, seq, expr_seq, last_use, declared);
            }
            for a in args {
                compute_expr_last_use(&a.expr, closures, seq, expr_seq, last_use, declared);
            }
        }
        CheckedExprKind::Assert { cond, message } => {
            compute_expr_last_use(cond, closures, seq, expr_seq, last_use, declared);
            if let Some((_, args)) = message {
                for a in args {
                    compute_expr_last_use(&a.expr, closures, seq, expr_seq, last_use, declared);
                }
            }
        }
        CheckedExprKind::AssertEq {
            left,
            right,
            message,
            ..
        } => {
            compute_expr_last_use(left, closures, seq, expr_seq, last_use, declared);
            compute_expr_last_use(right, closures, seq, expr_seq, last_use, declared);
            if let Some((_, args)) = message {
                for a in args {
                    compute_expr_last_use(&a.expr, closures, seq, expr_seq, last_use, declared);
                }
            }
        }
        CheckedExprKind::AssertMatches {
            expr: e,
            guard,
            message,
            ..
        } => {
            compute_expr_last_use(e, closures, seq, expr_seq, last_use, declared);
            if let Some(g) = guard {
                compute_expr_last_use(g, closures, seq, expr_seq, last_use, declared);
            }
            if let Some((_, args)) = message {
                for a in args {
                    compute_expr_last_use(&a.expr, closures, seq, expr_seq, last_use, declared);
                }
            }
        }
        CheckedExprKind::Panic {
            message: Some((_, args)),
            ..
        } => {
            for a in args {
                compute_expr_last_use(&a.expr, closures, seq, expr_seq, last_use, declared);
            }
        }
        _ => {}
    }
}

fn ty_may_hold_borrowed_values(ty: &CheckedTy) -> bool {
    if ty.contains_ref() {
        return true;
    }
    match ty {
        CheckedTy::Closure { .. }
        | CheckedTy::DynTrait(_)
        | CheckedTy::Iterator { .. }
        | CheckedTy::Future(_) => true,
        CheckedTy::Box(inner)
        | CheckedTy::Rc(inner)
        | CheckedTy::Weak(inner)
        | CheckedTy::RefCell(inner)
        | CheckedTy::Cell(inner)
        | CheckedTy::Option(inner)
        | CheckedTy::Vec(inner)
        | CheckedTy::Slice(inner)
        | CheckedTy::Array { elem: inner, .. } => ty_may_hold_borrowed_values(inner),
        CheckedTy::Tuple(elems) => elems.iter().any(ty_may_hold_borrowed_values),
        CheckedTy::Result { ok, err } => {
            ty_may_hold_borrowed_values(ok) || ty_may_hold_borrowed_values(err)
        }
        _ => false,
    }
}
